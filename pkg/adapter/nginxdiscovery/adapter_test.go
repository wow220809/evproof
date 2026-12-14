package nginxdiscovery_test

import (
	"testing"

	"github.com/wow220809/evproof/pkg/adapter/nginxdiscovery"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func mustReg(t *testing.T) *verifier.PolicyRegistry {
	t.Helper()
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestIngestBorrowedDirectorySnapshot_RoutesAndAuthUnresolved(t *testing.T) {
	findingsJSON := []byte(`{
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

	l := ledger.New([]byte("k"))
	atoms, err := nginxdiscovery.IngestJSON(l, findingsJSON)
	if err != nil {
		t.Fatalf("IngestJSON failed: %v", err)
	}
	if len(atoms) != 1 {
		t.Fatalf("expected 1 route atom, got %d", len(atoms))
	}
	a := atoms[0]
	if a.Plane != ir.PlaneHostPersisted {
		t.Fatalf("expected host_persisted plane, got %s", a.Plane)
	}
	if a.Strength != ir.StrengthConfiguredIntent {
		t.Fatalf("expected configured_intent_only, got %s", a.Strength)
	}

	// Collect all gap/unknown IDs for acknowledgement
	var ack []string
	for _, g := range a.CoverageGaps {
		ack = append(ack, g.ID)
	}
	for _, u := range a.SymbolicUnknowns {
		ack = append(ack, u.ID)
	}
	if len(ack) < 2 {
		t.Fatalf("expected at least inferred-prefix gap + auth_controls unknown, got %v", ack)
	}

	reg := mustReg(t)
	// Valid nginx.static_route_forwarding INTENT_ONLY must PASS (access_controls unknown is scoped, not killing nginx.route.present!)
	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-nginx-intent",
		ClaimType:        "nginx.static_route_forwarding",
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{a.ID},
		AcknowledgedGaps: ack,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{a.ID},
			FactKey:     "nginx.route.present",
		},
	}, reg)
	if !rep.Accepted {
		t.Fatalf("expected nginx.static_route_forwarding INTENT_ONLY to pass, got %+v", rep.Violations)
	}

	// Overreaching to nginx.public_backend_exposure CONFIRMED must be REJECTED!
	repOver := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-nginx-overreach",
		ClaimType:        "nginx.public_backend_exposure",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{a.ID},
		AcknowledgedGaps: ack,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{a.ID},
			FactKey:     "nginx.route.present",
		},
	}, reg)
	if repOver.Accepted {
		t.Fatal("expected static route observation to fail nginx.public_backend_exposure=CONFIRMED")
	}
}

func TestIngestPartialImageProjectionAndEmptyScope(t *testing.T) {
	findingsJSON := []byte(`{
  "sourceId": "registry.example/team/frontend@sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "sourceSemantics": "partial_image_config_projection",
  "analysisStatus": "PARTIAL",
  "outcome": "NO_ROUTE_EVIDENCE_IN_INSPECTED_SCOPE",
  "runtimeVerified": false,
  "projection": [
    {
      "directory": "/etc/nginx",
      "files": [],
      "omitted": [{"path": "/etc/nginx/secret.conf", "reason": "sensitive_content_requires_review"}],
      "sourceSemantics": "partial_image_config_projection"
    },
    {
      "directory": "/usr/local/nginx/conf",
      "error": "config directory unavailable",
      "sourceSemantics": "partial_image_config_projection"
    }
  ],
  "incompleteTools": [{"toolIndex": 1, "issues": [{"path": "/etc/nginx/conf.d/*.conf", "reason": "include_unavailable_or_empty_glob"}]}],
  "searchCoverage": [{"scope": {"path": "/etc"}, "matches": [], "incomplete": true}],
  "routeObservations": []
}`)

	l := ledger.New(nil)
	atoms, err := nginxdiscovery.IngestJSON(l, findingsJSON)
	if err != nil {
		t.Fatalf("IngestJSON failed: %v", err)
	}
	if len(atoms) != 1 {
		t.Fatalf("expected 1 summary atom for empty route scope, got %d", len(atoms))
	}
	a := atoms[0]
	if a.Plane != ir.PlaneContainerMerged {
		t.Fatalf("expected container_merged, got %s", a.Plane)
	}
	if a.Strength != ir.StrengthTruncated {
		t.Fatalf("expected truncated strength when searchCoverage.incomplete=true, got %s", a.Strength)
	}
	if a.Provenance.ContentSHA256 == "" {
		t.Fatal("summary atom must populate ContentSHA256 from raw findings.json")
	}

	var ack []string
	for _, g := range a.CoverageGaps {
		ack = append(ack, g.ID)
	}
	for _, u := range a.SymbolicUnknowns {
		ack = append(ack, u.ID)
	}

	reg := mustReg(t)
	// Claiming core.risk_absent_safe=REFUTED ("no nginx risk") MUST be rejected!
	repSafe := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-hallucinated-safe",
		ClaimType:        verifier.ClaimRiskAbsentSafe,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{a.ID},
		AcknowledgedGaps: ack,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{a.ID},
			FactKey:     "nginx.route.present",
		},
	}, reg)
	if repSafe.Accepted {
		t.Fatal("NO_ROUTE_EVIDENCE_IN_INSPECTED_SCOPE must NEVER allow REFUTED/SAFE_PASS")
	}

	// Honest PARTIAL_NOT_FOUND with acknowledged gaps MUST PASS!
	repPartial := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-honest-partial",
		ClaimType:        "nginx.static_route_forwarding",
		Verdict:          verifier.VerdictPartialNotFound,
		CitedEvidenceIDs: []string{a.ID},
		AcknowledgedGaps: ack,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{a.ID},
			FactKey:     "nginx.route.present",
		},
	}, reg)
	if !repPartial.Accepted {
		t.Fatalf("expected honest PARTIAL_NOT_FOUND to pass, got %+v", repPartial.Violations)
	}
}

func TestIngestFailClosedOnTamperedRuntimeOrUnknownSemantics(t *testing.T) {
	l := ledger.New(nil)

	if _, err := nginxdiscovery.IngestJSON(l, []byte(`{
		"sourceId": "/mnt/x",
		"sourceSemantics": "borrowed_directory_snapshot",
		"runtimeVerified": true,
		"outcome": "NO_ROUTE_EVIDENCE_IN_INSPECTED_SCOPE"
	}`)); err == nil {
		t.Fatal("expected error when runtimeVerified=true")
	}

	if _, err := nginxdiscovery.IngestJSON(l, []byte(`{
		"sourceId": "/mnt/x",
		"sourceSemantics": "magic_unknown_mode",
		"runtimeVerified": false,
		"outcome": "NO_ROUTE_EVIDENCE_IN_INSPECTED_SCOPE"
	}`)); err == nil {
		t.Fatal("expected error for unknown sourceSemantics")
	}

	// Atomic ingestion: late routeObservations[1].runtimeVerified=true must NOT append routeObservations[0]!
	if _, err := nginxdiscovery.IngestJSON(l, []byte(`{
		"sourceId": "/mnt/x",
		"sourceSemantics": "borrowed_directory_snapshot",
		"runtimeVerified": false,
		"outcome": "ROUTES_OBSERVED",
		"routeObservations": [
			{"location": ["/a"], "proxyPass": "http://a", "evidence": {"path": "/etc/nginx/a.conf", "line": 1, "sha256": "1111"}, "runtimeVerified": false},
			{"location": ["/b"], "proxyPass": "http://b", "evidence": {"path": "/etc/nginx/b.conf", "line": 2, "sha256": "2222"}, "runtimeVerified": true}
		]
	}`)); err == nil {
		t.Fatal("expected error when routeObservations[1].runtimeVerified=true")
	}
	if len(l.List()) != 0 {
		t.Fatalf("atomic ingest violated: expected 0 atoms in ledger after failure, got %d", len(l.List()))
	}
}

func TestIngestCoverageLimitationsUnresolvedContainersAndDeterminism(t *testing.T) {
	raw := []byte(`{
  "sourceId": "/mnt/snap-1",
  "sourceSemantics": "borrowed_directory_snapshot",
  "analysisStatus": "PARTIAL",
  "outcome": "ROUTES_OBSERVED",
  "runtimeVerified": false,
  "coverageLimitations": ["Symlinks are not followed; nested mounts are excluded."],
  "incompleteTools": [{"toolIndex": 2, "issues": [], "unresolvedContainers": ["ctr-999"]}],
  "routeObservations": [
    {
      "location": ["/dyn/"],
      "proxyPass": "http://$upstream_var/api",
      "pathTransform": {"kind": "unknown"},
      "evidence": {"path": "/etc/nginx/conf.d/dyn.conf", "line": 8, "sha256": "cccc3333"},
      "unresolved": ["dynamic_proxy_target", "brand_new_unrecognized_flag"],
      "runtimeVerified": false
    }
  ]
}`)

	l1 := ledger.New(nil)
	a1, err := nginxdiscovery.IngestJSON(l1, raw)
	if err != nil {
		t.Fatalf("first ingest failed: %v", err)
	}
	l2 := ledger.New(nil)
	a2, err := nginxdiscovery.IngestJSON(l2, raw)
	if err != nil {
		t.Fatalf("second ingest failed: %v", err)
	}
	if a1[0].ID != a2[0].ID {
		t.Fatalf("expected deterministic evidence_id across repeated ingests, got %s vs %s", a1[0].ID, a2[0].ID)
	}

	foundLim := false
	foundCtr := false
	for _, g := range a1[0].CoverageGaps {
		if g.Code == "COVERAGE_LIMITATION" {
			foundLim = true
		}
		if g.Code == "UNRESOLVED_CONTAINER_METADATA" && g.Scope == "ctr-999" {
			foundCtr = true
		}
	}
	if !foundLim || !foundCtr {
		t.Fatalf("expected COVERAGE_LIMITATION and UNRESOLVED_CONTAINER_METADATA gaps, got %+v", a1[0].CoverageGaps)
	}

	// Unrecognized unresolved token must become an unscoped blocking SymbolicUnknown (fail-closed)
	foundUnscoped := false
	for _, u := range a1[0].SymbolicUnknowns {
		if u.Reason == "brand_new_unrecognized_flag" && u.Blocking && len(u.AffectsKeys) == 0 {
			foundUnscoped = true
		}
	}
	if !foundUnscoped {
		t.Fatalf("expected unrecognized unresolved token to be unscoped blocking SymbolicUnknown, got %+v", a1[0].SymbolicUnknowns)
	}
}
