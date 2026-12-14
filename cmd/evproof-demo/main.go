package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/wow220809/evproof/pkg/evaluator/nginx"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func main() {
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		panic(err)
	}
	if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
		panic(err)
	}
	catalog, err := verifier.NewDefaultCatalog()
	if err != nil {
		panic(err)
	}

	// Build a minimal read-only SnapshotFS tree demonstrating Nginx add_header inheritance reset.
	tmpRoot, err := os.MkdirTemp("", "evproof-demo-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpRoot)

	cfgPath := filepath.Join(tmpRoot, "etc", "nginx", "nginx.conf")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		panic(err)
	}
	sampleNginx := `http {
    server {
        listen 443 ssl;
        server_name app.example.test;
        add_header Strict-Transport-Security "max-age=31536000";

        location /api/ {
            # Defining a local add_header resets all inherited server-level add_header directives!
            add_header X-Trace-Id "demo";
            proxy_pass http://198.51.100.10:8080;
        }
    }
}
`
	if err := os.WriteFile(cfgPath, []byte(sampleNginx), 0o644); err != nil {
		panic(err)
	}

	sfs, err := snapshotfs.NewDirFS(tmpRoot, "demo-host-snapshot", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		panic(err)
	}
	l := ledger.New([]byte("demo-session-key"))

	ev, err := nginx.Evaluate(l, sfs, nginx.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "evaluate nginx failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=== Scenario 1: AI tries to claim core.effective_runtime_cfg=CONFIRMED from offline SnapshotFS ===")
	r1 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "demo-1",
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.security_header.hsts_effective",
		},
		Summary: "HSTS is missing in runtime Nginx config (overreach: only offline disk config was inspected)",
	}, reg)
	r1 = verifier.EnrichRemediation(r1, catalog)
	printJSON(r1)

	fmt.Println("\n=== Scenario 2: AI follows Remediation -> downgrades to core.static_config_intent (INTENT_ONLY) ===")
	r2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "demo-2",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.security_header.hsts_effective",
		},
		Summary: "Static Nginx AST shows location /api/ resets server-level HSTS header; runtime confirmation requires HIDS",
	}, reg)
	r2 = verifier.EnrichRemediation(r2, catalog)
	printJSON(r2)
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
