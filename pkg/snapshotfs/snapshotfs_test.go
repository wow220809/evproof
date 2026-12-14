package snapshotfs_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

func setupTestTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("etc/nginx/nginx.conf", "http {\n  include conf.d/*.conf;\n}\n")
	mustWrite("etc/nginx/conf.d/b.conf", "server { listen 80; }\n")
	mustWrite("etc/nginx/conf.d/a.conf", "server { listen 443; }\n")
	mustWrite("opt/app/start.sh", "#!/bin/sh\nexport API_TOKEN=supersecret123\nexec /usr/bin/custom-gw --port 8080\nline4\nline5\n")
	mustWrite("opt/app/.env.prod", "DB_PASS=secret\n")
	mustWrite("opt/app/bin.dat", "hello\x00world")
	mustWrite("opt/app/empty.txt", "")

	// Symlinks (leaf and intermediate directory) pointing outside root
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE_HOST_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "opt/app/escape.conf")); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "host.conf"), []byte("HOST"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "etc/nginx/linked_dir")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestDirFS_ConfinementSymlinksGlobAndQuotas(t *testing.T) {
	root := setupTestTree(t)

	// Reject non-artifact plane
	if _, err := snapshotfs.NewDirFS(root, "snap-1", ir.PlaneHostRuntime, snapshotfs.Limits{}); err == nil {
		t.Fatal("expected NewDirFS to reject host_runtime plane")
	}

	sfs, err := snapshotfs.NewDirFS(root, "snap-1", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:   1024,
		MaxTotalBytes:  4096,
		MaxFiles:       10,
		MaxGlobMatches: 10,
	})
	if err != nil {
		t.Fatalf("NewDirFS failed: %v", err)
	}

	// Normal read works
	data, sha, err := sfs.ReadFile("/etc/nginx/nginx.conf")
	if err != nil || len(data) == 0 || sha == "" {
		t.Fatalf("ReadFile valid file failed: err=%v len=%d sha=%q", err, len(data), sha)
	}

	// Traversal, backslash, NUL, leaf symlink, intermediate symlink MUST all fail closed
	for _, bad := range []string{
		"",
		"/etc/nginx/../../etc/passwd",
		`/etc\nginx\nginx.conf`,
		"/etc/nginx/nginx.conf\x00.txt",
		"/opt/app/escape.conf",
		"/etc/nginx/linked_dir/host.conf",
	} {
		if _, _, err := sfs.ReadFile(bad); err == nil {
			t.Fatalf("expected ReadFile(%q) to fail closed", bad)
		}
	}

	// Glob returns deterministic lexicographical order and ignores symlinks
	matches, err := sfs.Glob("/etc/nginx/conf.d/*.conf")
	if err != nil {
		t.Fatalf("Glob failed: %v", err)
	}
	if len(matches) != 2 || matches[0] != "/etc/nginx/conf.d/a.conf" || matches[1] != "/etc/nginx/conf.d/b.conf" {
		t.Fatalf("expected sorted [a.conf b.conf], got %v", matches)
	}

	// Glob through symlinked directory must NOT traverse outside root
	symMatches, err := sfs.Glob("/etc/nginx/linked_dir/*.conf")
	if err != nil {
		t.Fatalf("Glob through symlinked dir unexpected error: %v", err)
	}
	if len(symMatches) != 0 {
		t.Fatalf("expected 0 matches through symlinked dir, got %v", symMatches)
	}

	// Quota exhaustion test
	tinyFS, err := snapshotfs.NewDirFS(root, "snap-tiny", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:  10,
		MaxTotalBytes: 20,
		MaxFiles:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tinyFS.ReadFile("/etc/nginx/nginx.conf"); err == nil {
		t.Fatal("expected MaxFileBytes cap to reject file")
	}

	// Concurrent -race safety on ReadFile / Glob
	raceFS, err := snapshotfs.NewDirFS(root, "snap-race", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:   1 << 20,
		MaxTotalBytes:  16 << 20,
		MaxFiles:       256,
		MaxGlobMatches: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = raceFS.ReadFile("/etc/nginx/conf.d/a.conf")
			_, _ = raceFS.Glob("/etc/nginx/conf.d/*.conf")
		}()
	}
	wg.Wait()
}

func TestObserveRawExcerpt_RedactionTruncationSensitiveRefusalAndVerify(t *testing.T) {
	root := setupTestTree(t)
	sfs, err := snapshotfs.NewDirFS(root, "snap-obs", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(nil)

	// 1. Sensitive path refused (.env.prod)
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/.env.prod", 1, 10); err == nil {
		t.Fatal("expected sensitive path .env.prod to be refused")
	}
	// 2. Binary file with NUL bytes refused
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/bin.dat", 1, 10); err == nil {
		t.Fatal("expected binary file to be refused")
	}
	// 3. Invalid line bounds rejected
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 0, 10); err == nil {
		t.Fatal("expected startLine=0 to fail")
	}

	// 4. Truncated observation (first 3 of 5 lines): inline secret redacted, gap-excerpt-truncated emitted!
	atom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 1, 3)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt failed: %v", err)
	}
	if atom.Strength != ir.StrengthObservedRawExcerpt {
		t.Fatalf("expected observed_raw_excerpt, got %s", atom.Strength)
	}
	rawAtomJSON, _ := json.Marshal(atom)
	if strings.Contains(string(rawAtomJSON), "supersecret123") {
		t.Fatal("inline secret leaked unredacted into EvidenceAtom")
	}
	if len(atom.CoverageGaps) == 0 || atom.CoverageGaps[0].Code != "EXCERPT_TRUNCATED" {
		t.Fatalf("expected EXCERPT_TRUNCATED gap, got %+v", atom.CoverageGaps)
	}

	// 5. Accepted by core.ai_assisted_finding when gap acknowledged!
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "obs-1",
		ClaimType:        verifier.ClaimAIAssistedFinding,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{atom.ID},
		AcknowledgedGaps: []string{atom.CoverageGaps[0].ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{atom.ID}, FactKey: "fs.excerpt.observed"},
	}, reg)
	if !rep.Accepted {
		t.Fatalf("expected core.ai_assisted_finding to accept anchored excerpt, got %+v", rep.Violations)
	}

	// 6. Empty file handled cleanly without panic -> fs.excerpt.observed MUST be FALSE!
	emptyAtom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/empty.txt", 1, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt on empty file failed: %v", err)
	}
	emptyObs, _ := emptyAtom.FindFact("fs.excerpt.observed")
	if emptyObs.Value != false || emptyObs.Polarity != ir.TruthFalse {
		t.Fatalf("expected fs.excerpt.observed=false/FALSE on empty file, got %+v", emptyObs)
	}

	// 7. startLine > totalLines must NOT emit fs.excerpt.observed=TRUE!
	oobAtom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 999, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt out-of-range failed: %v", err)
	}
	oobObs, _ := oobAtom.FindFact("fs.excerpt.observed")
	if oobObs.Value != false || oobObs.Polarity != ir.TruthUnknown {
		t.Fatalf("expected fs.excerpt.observed=false/UNKNOWN when startLine>totalLines, got %+v", oobObs)
	}
}

func TestObserveRawExcerpt_BearerCookieURIRedactionAndBcryptRefusal(t *testing.T) {
	root := t.TempDir()
	mustW := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustW("opt/app/headers.conf", strings.Join([]string{
		"proxy_set_header Authorization Bearer eyJhbGciOiJIUzI1NiJ9.REAL_JWT_SECRET;",
		"Cookie: session=abc; auth=SUPER_COOKIE_SECRET",
		"REDIS_URL=rediss://admin:REDIS_PASS_99@198.51.100.5:6379/0",
		"PG_URL=postgres://user:PG_PASS_88@198.51.100.6:5432/db",
	}, "\n"))
	mustW("opt/app/bcrypt.txt", "alice:$2b$12$abcdefghijklmnopqrstuv1234567890")
	mustW("opt/app/pem.txt", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...")

	sfs, err := snapshotfs.NewDirFS(root, "snap-red", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(nil)

	atom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/headers.conf", 1, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt failed: %v", err)
	}
	blob, _ := json.Marshal(atom)
	s := string(blob)
	for _, leak := range []string{"REAL_JWT_SECRET", "SUPER_COOKIE_SECRET", "REDIS_PASS_99", "PG_PASS_88"} {
		if strings.Contains(s, leak) {
			t.Fatalf("secret %q leaked unredacted in %s", leak, s)
		}
	}

	// Bcrypt shadow-style hash and PEM private key content must be refused!
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/bcrypt.txt", 1, 10); err == nil {
		t.Fatal("expected bcrypt hash file to be refused")
	}
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/pem.txt", 1, 10); err == nil {
		t.Fatal("expected PRIVATE KEY content file to be refused")
	}
}

func TestValidateVirtualPathAndHostPathSanitization(t *testing.T) {
	// ValidateVirtualPath accepts valid paths and normalizes them.
	clean, err := snapshotfs.ValidateVirtualPath("/etc/nginx/./nginx.conf")
	if err != nil || clean != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected /etc/nginx/nginx.conf, got %q err=%v", clean, err)
	}
	for _, bad := range []string{
		"",
		"   ",
		"/etc/../etc/passwd",
		`C:\Windows\win.ini`,
		"/etc/nginx/nginx.conf\x00",
		"/" + strings.Repeat("a", 4097),
	} {
		if _, err := snapshotfs.ValidateVirtualPath(bad); err == nil {
			t.Errorf("expected ValidateVirtualPath(%q) to fail", bad)
		}
	}

	// DirFS errors MUST preserve os.ErrNotExist AND NEVER leak host temp dir path.
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	sfs, err := snapshotfs.NewDirFS(root, "snap-san", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = sfs.ReadFile("/etc/does-not-exist.conf")
	if err == nil {
		t.Fatal("expected error reading missing file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected errors.Is(err, os.ErrNotExist), got %v", err)
	}
	if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Errorf("ReadFile error leaked host path: %v", err)
	}

	_, err = sfs.ListDir("/etc/no-such-dir")
	if err == nil {
		t.Fatal("expected error listing missing dir")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected errors.Is(err, os.ErrNotExist), got %v", err)
	}
	if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Errorf("ListDir error leaked host path: %v", err)
	}
}
