package verifier_test

import (
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func TestObservedRawExcerpt_TwoTierIsolation(t *testing.T) {
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New(nil)

	rawEv := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthObservedRawExcerpt,
		Facts: []ir.Fact{
			{Key: "fs.excerpt.observed", Value: true, Polarity: ir.TruthTrue},
			{Key: "secret.detected", Value: true, Polarity: ir.TruthTrue},
			{Key: "secret.class", Value: "secret", Polarity: ir.TruthTrue},
			{Key: "risk.present", Value: false, Polarity: ir.TruthFalse},
		},
	})

	// 1. Accepted by core.ai_assisted_finding=CONFIRMED!
	repAI := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "v03-ai-ok",
		ClaimType:        verifier.ClaimAIAssistedFinding,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{rawEv.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{rawEv.ID}, FactKey: "fs.excerpt.observed"},
	}, reg)
	if !repAI.Accepted {
		t.Fatalf("expected observed_raw_excerpt to pass core.ai_assisted_finding, got %+v", repAI.Violations)
	}

	// 2. MUST BE REJECTED by deterministic rules (core.secret_exposure=CONFIRMED, core.binary_artifact=REFUTED, core.public_exploitability=CONFIRMED)!
	repSec := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "v03-raw-sec",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{rawEv.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{rawEv.ID}, FactKey: "secret.detected"},
	}, reg)
	if repSec.Accepted {
		t.Fatal("observed_raw_excerpt must NOT pass deterministic core.secret_exposure=CONFIRMED")
	}

	repClosed := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "v03-raw-closed",
		ClaimType:        verifier.ClaimBinaryArtifact,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{rawEv.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{rawEv.ID}, FactKey: "risk.present"},
	}, reg)
	if repClosed.Accepted {
		t.Fatal("observed_raw_excerpt must NEVER satisfy closed-world REFUTED")
	}
}

func TestCapabilityCatalog_EnrichRemediationSortingRollbackAndAirgapDowngrade(t *testing.T) {
	cat, err := verifier.NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog failed: %v", err)
	}

	// Verify deep-clone isolation on List()
	listed := cat.List()
	if len(listed) < 7 {
		t.Fatalf("expected >=7 default capabilities, got %d", len(listed))
	}
	listed[0].ProvidesPlanes[0] = ir.PlaneNetworkLive
	listed2 := cat.List()
	if listed2[0].ProvidesPlanes[0] == ir.PlaneNetworkLive && listed2[0].ToolName == "cspm_query_cloud" {
		t.Fatal("mutation of List() leaked into CapabilityCatalog")
	}

	// Atomic rollback on invalid pack (valid first cap, invalid second cap)
	if err := cat.RegisterPack(verifier.CapabilityPack{
		CatalogID: "bad-cat",
		Version:   "0.1",
		Capabilities: []verifier.Capability{
			{ToolName: "temp_valid_tool", DataSource: "x", ProvidesPlanes: []ir.Plane{ir.PlaneHostRuntime}, CostTier: verifier.CostLow},
			{ToolName: "temp_bad_tool", DataSource: "x", ProvidesPlanes: []ir.Plane{"bogus_plane"}, CostTier: verifier.CostLow},
		},
	}); err == nil {
		t.Fatal("expected invalid capability pack to fail")
	}
	for _, c := range cat.List() {
		if c.ToolName == "temp_valid_tool" {
			t.Fatal("atomic rollback failed: temp_valid_tool leaked into catalog")
		}
	}

	// Enrich an offline public_exploitability rejection -> should suggest low-cost hids_query_runtime & aspm_query_exposure BEFORE high-cost disk tools!
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New(nil)
	ev := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "nginx.cve_affected", Polarity: ir.TruthTrue}},
	})
	rawRep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cat-enrich-1",
		ClaimType:        verifier.ClaimPublicExploitability,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{ev.ID}, FactKey: "nginx.cve_affected"},
	}, reg)

	enriched := verifier.EnrichRemediation(rawRep, cat)
	var foundSugg []verifier.ProducerSuggestion
	for _, v := range enriched.Violations {
		if v.Code == verifier.ErrMissingRequiredPlane && v.Remediation != nil {
			foundSugg = v.Remediation.SuggestedProducers
		}
	}
	if len(foundSugg) < 2 {
		t.Fatalf("expected >=2 suggested producers, got %+v", foundSugg)
	}
	if foundSugg[0].CostTier != verifier.CostLow {
		t.Fatalf("expected low-cost producer first, got %+v", foundSugg[0])
	}

	// Airgapped catalog with ONLY disk_read_range -> missing host_runtime & control_plane have NO producer -> Action must switch to DOWNGRADE_VERDICT!
	airgapCat := verifier.NewCatalog()
	if err := airgapCat.RegisterPack(verifier.CapabilityPack{
		CatalogID: "airgap",
		Version:   "0.1",
		Capabilities: []verifier.Capability{
			{ToolName: "disk_only", DataSource: "disk", ProvidesPlanes: []ir.Plane{ir.PlaneHostPersisted}, CostTier: verifier.CostHigh, RequiresApproval: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	airgapRep := verifier.EnrichRemediation(rawRep, airgapCat)
	for _, v := range airgapRep.Violations {
		if v.Code == verifier.ErrMissingRequiredPlane {
			if v.Remediation.Action != verifier.ActionDowngradeVerdict {
				t.Fatalf("expected airgapped missing planes to force DOWNGRADE_VERDICT, got %s", v.Remediation.Action)
			}
			if len(v.Remediation.UnavailablePlanes) == 0 {
				t.Fatal("expected UnavailablePlanes populated in airgapped catalog")
			}
		}
	}

	// Nil catalog must not panic and must preserve report cleanly while deep-cloning slices.
	nilRep := verifier.EnrichRemediation(enriched, nil)
	if nilRep.Accepted != enriched.Accepted || len(nilRep.Violations) != len(enriched.Violations) {
		t.Fatal("EnrichRemediation with nil catalog altered report unexpectedly")
	}
	// Mutating nilRep's SuggestedProducers must not leak back into enriched!
	for i := range nilRep.Violations {
		if nilRep.Violations[i].Remediation != nil && len(nilRep.Violations[i].Remediation.SuggestedProducers) > 0 {
			nilRep.Violations[i].Remediation.SuggestedProducers[0].ToolName = "mutated"
			if enriched.Violations[i].Remediation.SuggestedProducers[0].ToolName == "mutated" {
				t.Fatal("EnrichRemediation failed to deep-clone pre-existing SuggestedProducers")
			}
		}
	}

	// Trailing JSON and duplicate tool_name rejected
	if err := cat.LoadPackJSON([]byte(`{"catalog_id":"t","capabilities":[{"tool_name":"u1","data_source":"d","provides_planes":["host_runtime"],"cost_tier":"low"}]} {}`)); err == nil {
		t.Fatal("expected trailing JSON in CapabilityCatalog.LoadPackJSON to fail")
	}
	if err := cat.RegisterPack(verifier.CapabilityPack{
		CatalogID: "dup-tool",
		Capabilities: []verifier.Capability{
			{ToolName: "hids_query_runtime", DataSource: "hids", ProvidesPlanes: []ir.Plane{ir.PlaneHostRuntime}, CostTier: verifier.CostLow},
		},
	}); err == nil {
		t.Fatal("expected duplicate tool_name registration to fail")
	}
}
