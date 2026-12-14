package sshd_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/sshd"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

func mkSSHD(t *testing.T, files map[string]string) snapshotfs.SnapshotFS {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(strings.TrimLeft(rel, "/")))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sfs, err := snapshotfs.NewDirFS(root, "sshd-unit", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return sfs
}

func TestSSHDEvaluator_IncludeDropInAndEdgeSyntax(t *testing.T) {
	// Include at top of sshd_config sets PermitRootLogin without-password first (wins over later yes!).
	// Also tests case-insensitive keywords, '=' syntax, and multi-pattern Include.
	sfs := mkSSHD(t, map[string]string{
		"/etc/ssh/sshd_config": `Include sshd_config.d/*.conf extra.conf
permitrootlogin=yes
PasswordAuthentication yes
`,
		"/etc/ssh/sshd_config.d/01-hardening.conf": `PermitRootLogin=without-password`,
		"/etc/ssh/extra.conf":                      `passwordauthentication no`,
	})
	atom, err := sshd.Evaluate(ledger.New(nil), sfs, sshd.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	pr, _ := atom.FindFact("sshd.permit_root_login")
	if pr.Value != "without-password" || pr.Polarity != ir.TruthFalse {
		t.Fatalf("expected without-password/FALSE from 01-hardening.conf, got %+v", pr)
	}
	pa, _ := atom.FindFact("sshd.password_authentication")
	if pa.Value != false || pa.Polarity != ir.TruthFalse {
		t.Fatalf("expected false/FALSE from extra.conf, got %+v", pa)
	}

	// Cyclic Include detected cleanly
	cycFS := mkSSHD(t, map[string]string{
		"/etc/ssh/sshd_config": "Include a.conf\n",
		"/etc/ssh/a.conf":      "Include sshd_config\n",
	})
	cycAtom, err := sshd.Evaluate(ledger.New(nil), cycFS, sshd.Options{})
	if err != nil {
		t.Fatalf("Evaluate cycle failed: %v", err)
	}
	if len(cycAtom.CoverageGaps) == 0 || cycAtom.CoverageGaps[0].Code != "INCLUDE_CYCLE" {
		t.Fatalf("expected INCLUDE_CYCLE gap, got %+v", cycAtom.CoverageGaps)
	}
}

func TestSSHDEvaluator_MatchScopingAcrossIncludeMatchAllAndQuotes(t *testing.T) {
	// 1. Match block inside an included drop-in MUST NOT leak conditional state back to parent sshd_config!
	// 2. Quoted path with spaces in Include must work cleanly!
	// 3. "Match all" in parent returns to unconditional mode!
	sfs := mkSSHD(t, map[string]string{
		"/etc/ssh/sshd_config": `Include "/etc/ssh/my dir/01-match.conf"
PermitRootLogin no
Match User "john doe"
    PasswordAuthentication yes
Match all
PasswordAuthentication no
`,
		"/etc/ssh/my dir/01-match.conf": `Match Address 198.51.100.0/24
    PermitRootLogin yes
`,
	})
	atom, err := sshd.Evaluate(ledger.New(nil), sfs, sshd.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	// PermitRootLogin no in parent MUST be captured as unconditional global baseline (NOT lost to leaked Match from 01-match.conf)!
	pr, _ := atom.FindFact("sshd.permit_root_login")
	if pr.Value != "no" || len(pr.OverrideChain) == 0 || !strings.Contains(pr.OverrideChain[0], "/etc/ssh/sshd_config:2") {
		t.Fatalf("Match in included file leaked into parent! got %+v", pr)
	}
	// PasswordAuthentication no after "Match all" MUST be captured as unconditional global baseline!
	pa, _ := atom.FindFact("sshd.password_authentication")
	if pa.Value != false || len(pa.OverrideChain) == 0 || !strings.Contains(pa.OverrideChain[0], "/etc/ssh/sshd_config:6") {
		t.Fatalf("Match all failed to restore unconditional parsing! got %+v", pa)
	}
	// Both Match blocks recorded in SymbolicUnknown symbol and both overridden keys degraded!
	if len(atom.SymbolicUnknowns) != 1 {
		t.Fatalf("expected 1 aggregated SymbolicUnknown for Match blocks, got %+v", atom.SymbolicUnknowns)
	}
	u := atom.SymbolicUnknowns[0]
	if !strings.Contains(u.Symbol, "198.51.100.0/24") || !strings.Contains(u.Symbol, "john doe") {
		t.Fatalf("expected both Match criteria preserved, got %q", u.Symbol)
	}
}
