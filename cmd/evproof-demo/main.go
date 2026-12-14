package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/wow220809/evproof/pkg/adapter/nginxdiscovery"
	"github.com/wow220809/evproof/pkg/ledger"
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

	l := ledger.New([]byte("demo-session-key"))

	sampleFindings := []byte(`{
  "sourceId": "/mnt/borrowed-readonly-rootfs",
  "sourceSemantics": "borrowed_directory_snapshot",
  "analysisStatus": "PARTIAL",
  "outcome": "ROUTES_OBSERVED",
  "runtimeVerified": false,
  "inferredPrefixes": [{"config": "/etc/nginx/nginx.conf", "prefix": "/etc/nginx"}],
  "incompleteTools": [],
  "searchCoverage": [{"scope": {"path": "/etc"}, "matches": [{"path": "/etc/nginx/nginx.conf"}], "incomplete": false}],
  "routeObservations": [
    {
      "listen": [["80"]],
      "serverNames": [["api.internal"]],
      "location": ["/admin/"],
      "proxyPass": "http://backend_pool/v1/",
      "upstreamMembers": ["10.0.0.12:8080"],
      "forwardHost": [["$host"]],
      "pathTransform": {"kind": "replace_prefix", "from": "/admin/", "to": "/v1/"},
      "rewrites": [],
      "accessControls": [{"directive": "auth_basic", "args": ["Restricted"], "evidence": {"path": "/etc/nginx/conf.d/app.conf", "line": 10, "sha256": "aaaa1111"}, "scopeDepth": 2}],
      "evidence": {"path": "/etc/nginx/conf.d/app.conf", "line": 12, "sha256": "bbbb2222"},
      "unresolved": ["access_controls_recorded_not_evaluated"],
      "evidenceLevel": "snapshot_config",
      "runtimeVerified": false
    }
  ]
}`)

	atoms, err := nginxdiscovery.IngestJSON(l, sampleFindings)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ingest failed: %v\n", err)
		os.Exit(1)
	}
	ev := atoms[0]
	var gaps []string
	for _, g := range ev.CoverageGaps {
		gaps = append(gaps, g.ID)
	}
	for _, u := range ev.SymbolicUnknowns {
		gaps = append(gaps, u.ID)
	}

	fmt.Println("=== Scenario 1: AI tries to claim public backend exposure from offline readonly-nginx-discovery ===")
	r1 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "demo-1",
		ClaimType:        "nginx.public_backend_exposure",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.route.present",
		},
		Summary: "Admin endpoint is publicly exposed (unverified overreach)",
	}, reg)
	printJSON(r1)

	fmt.Println("\n=== Scenario 2: AI follows Remediation -> downgrades to nginx.static_route_forwarding (INTENT_ONLY) & discloses gaps ===")
	r2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "demo-2",
		ClaimType:        "nginx.static_route_forwarding",
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{ev.ID},
		AcknowledgedGaps: gaps,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.route.present",
		},
		Summary: "Static Nginx forwarding to backend_pool observed; gateway reachability and auth_basic runtime enforcement remain unverified",
	}, reg)
	printJSON(r2)
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
