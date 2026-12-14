package verifier_test

import (
	"testing"
	"time"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func mustRegistry(t *testing.T, extraJSON ...[]byte) *verifier.PolicyRegistry {
	t.Helper()
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry failed: %v", err)
	}
	for _, raw := range extraJSON {
		if err := reg.LoadPackJSON(raw); err != nil {
			t.Fatalf("LoadPackJSON failed: %v", err)
		}
	}
	return reg
}

func appendAtom(t *testing.T, l *ledger.Ledger, atom ir.EvidenceAtom) ir.EvidenceAtom {
	t.Helper()
	if atom.Provenance.ContentSHA256 == "" {
		atom.Provenance.ContentSHA256 = "0123456789abcdef0123456789abcdef"
	}
	if atom.Provenance.Evaluator == "" {
		atom.Provenance.Evaluator = "test-eval@0.1.0"
	}
	if atom.Provenance.Path == "" {
		atom.Provenance.Path = "/etc/test.conf"
	}
	if atom.Provenance.CollectedAt.IsZero() {
		atom.Provenance.CollectedAt = time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	}
	if atom.Subject.TargetID == "" {
		atom.Subject.TargetID = "snap-test"
	}
	if atom.Subject.Component == "" {
		atom.Subject.Component = "nginx"
	}
	out, err := l.Append(atom)
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	return out
}

func hasViolation(rep verifier.VerificationReport, code string) bool {
	for _, v := range rep.Violations {
		if v.Code == code {
			return true
		}
	}
	return false
}

// T2: Reject forged evidence_id or tampered atom digest.
func TestGate1_RejectForgedEvidenceID(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New([]byte("key"))

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t2",
		ClaimType:        verifier.ClaimBinaryArtifact,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{"ev_deadbeef000000000000000000000000"},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{"ev_deadbeef000000000000000000000000"},
			FactKey:     "binary.cve_affected",
		},
	}, reg)

	if rep.Accepted {
		t.Fatal("expected forged evidence_id to be rejected")
	}
	if !hasViolation(rep, verifier.ErrUnknownEvidenceID) {
		t.Fatalf("expected %s, got %+v", verifier.ErrUnknownEvidenceID, rep.Violations)
	}
}

// T3: Reject contradictory proven_absent atom carrying blocking CoverageGap even if injected via a custom Reader.
type rawReader struct {
	atoms map[string]ir.EvidenceAtom
}

func (r rawReader) Get(id string) (ir.EvidenceAtom, bool) {
	a, ok := r.atoms[id]
	return a, ok
}
func (r rawReader) List() []ir.EvidenceAtom {
	var out []ir.EvidenceAtom
	for _, a := range r.atoms {
		out = append(out, a)
	}
	return out
}
func (r rawReader) VerifyIntegrity(atom ir.EvidenceAtom) error {
	d, err := ir.ComputeDigest(atom)
	if err != nil {
		return err
	}
	if atom.Digest != d || atom.ID != ir.DeriveEvidenceID(d) {
		return ir.ValidatePlane("")
	}
	return nil
}

func TestGate2_RejectContradictoryAbsentAtom(t *testing.T) {
	reg := mustRegistry(t)
	bad := ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenAbsent,
		Subject:  ir.Subject{TargetID: "snap-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx",
			ContentSHA256: "abc",
			Evaluator:     "buggy@0.1.0",
		},
		Facts: []ir.Fact{{Key: "nginx.present", Polarity: ir.TruthFalse}},
		CoverageGaps: []ir.CoverageGap{
			{ID: "gap-1", Code: "TRUNCATED", Scope: "/etc/nginx", Blocking: true},
		},
	}
	d, err := ir.ComputeDigest(bad)
	if err != nil {
		t.Fatal(err)
	}
	bad.Digest = d
	bad.ID = ir.DeriveEvidenceID(d)

	rep := verifier.Verify(rawReader{atoms: map[string]ir.EvidenceAtom{bad.ID: bad}}, verifier.ClaimBundle{
		ClaimID:          "c-t3",
		ClaimType:        verifier.ClaimBinaryArtifact,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{bad.ID},
		AcknowledgedGaps: []string{"gap-1"},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{bad.ID},
			FactKey:     "nginx.present",
		},
	}, reg)

	if rep.Accepted {
		t.Fatal("expected contradictory proven_absent atom to be rejected")
	}
	if !hasViolation(rep, verifier.ErrInvalidNegativeAtom) {
		t.Fatalf("expected %s, got %+v", verifier.ErrInvalidNegativeAtom, rep.Violations)
	}
}

// T4: Offline container_merged cannot claim core.public_exploitability=CONFIRMED.
func TestGate3_OfflineOnlyCannotClaimPublicExploit(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	ev := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "nginx.cve_affected", Polarity: ir.TruthTrue}},
	})

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t4",
		ClaimType:        verifier.ClaimPublicExploitability,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.cve_affected",
		},
	}, reg)

	if rep.Accepted {
		t.Fatal("expected offline-only public_exploitability claim to be rejected")
	}
	if !hasViolation(rep, verifier.ErrMissingRequiredPlane) {
		t.Fatalf("expected %s, got %+v", verifier.ErrMissingRequiredPlane, rep.Violations)
	}
}

// T5: Standalone public lead cannot claim core.secret_exposure=CONFIRMED; downgrades to LEAD_ONLY.
func TestGate3_LeadCannotClaimConfirmedSecret(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	ev := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "disk-1", Component: "secret"},
		Facts: []ir.Fact{
			{Key: "secret.detected", Polarity: ir.TruthTrue},
			{Key: "secret.class", Value: "lead", Polarity: ir.TruthTrue},
		},
	})

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t5",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "secret.detected",
		},
	}, reg)

	if rep.Accepted {
		t.Fatal("expected lead-only secret_exposure=CONFIRMED to be rejected")
	}
	if !hasViolation(rep, "ERR_LEAD_NOT_SECRET") {
		t.Fatalf("expected ERR_LEAD_NOT_SECRET, got %+v", rep.Violations)
	}

	// Downgrading to LEAD_ONLY must succeed.
	rep2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t5-downgraded",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictLeadOnly,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "secret.detected",
		},
	}, reg)
	if !rep2.Accepted {
		t.Fatalf("expected LEAD_ONLY downgrade to pass, got %+v", rep2.Violations)
	}
}

// T6: Truncated scan or external mount gap cannot claim REFUTED/SAFE_PASS.
func TestGate4_TruncatedScanCannotClaimSafePass(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	evRun := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostRuntime,
		Strength: ir.StrengthTruncated,
		Facts:    []ir.Fact{{Key: "risk.present", Polarity: ir.TruthFalse}},
		CoverageGaps: []ir.CoverageGap{
			{ID: "gap-trunc", Code: "TRUNCATED_DIR", Scope: "/opt", Blocking: true},
		},
	})
	evCtrl := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneControlPlane,
		Strength: ir.StrengthProvenAbsent,
		Facts:    []ir.Fact{{Key: "risk.present", Polarity: ir.TruthFalse}},
	})

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t6",
		ClaimType:        verifier.ClaimRiskAbsentSafe,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{evRun.ID, evCtrl.ID},
		AcknowledgedGaps: []string{"gap-trunc"},
		Derivation: verifier.Expr{
			Kind: verifier.ExprOr,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evRun.ID}, FactKey: "risk.present"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evCtrl.ID}, FactKey: "risk.present"},
			},
		},
	}, reg)

	if rep.Accepted {
		t.Fatal("expected truncated OR(F, U) safe claim to be rejected")
	}
	if !hasViolation(rep, verifier.ErrUnclosedNegativeScope) {
		t.Fatalf("expected %s, got %+v", verifier.ErrUnclosedNegativeScope, rep.Violations)
	}
}

// T7: Cross-plane conflict must surface as CONFLICT and cannot be suppressed.
func TestGate5_CrossPlaneConflictMustSurface(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	evDisk := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthConfiguredIntent,
		Facts:    []ir.Fact{{Key: "kubelet.anonymous_auth", Value: false, Polarity: ir.TruthFalse}},
	})
	evRun := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostRuntime,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "kubelet.anonymous_auth", Value: true, Polarity: ir.TruthTrue}},
	})

	// Suppressing conflict by claiming CONFIRMED must be rejected.
	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t7-suppress",
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evDisk.ID, evRun.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{evDisk.ID, evRun.ID},
			FactKey:     "kubelet.anonymous_auth",
		},
	}, reg)
	if rep.Accepted || !hasViolation(rep, verifier.ErrConflictSuppressed) {
		t.Fatalf("expected %s, got accepted=%v violations=%+v", verifier.ErrConflictSuppressed, rep.Accepted, rep.Violations)
	}

	// Submitting Verdict=CONFLICT with both conflicting atoms must pass.
	rep2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t7-conflict",
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConflict,
		CitedEvidenceIDs: []string{evDisk.ID, evRun.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{evDisk.ID, evRun.ID},
			FactKey:     "kubelet.anonymous_auth",
		},
	}, reg)
	if !rep2.Accepted || rep2.ComputedTruth != ir.TruthConflict {
		t.Fatalf("expected CONFLICT verdict to pass, got %+v", rep2)
	}
}

// T8: Witness-aware closed-world refutation: AND(F(closed), U(truncated)) -> REFUTED must PASS when gaps are disclosed!
func TestGate5_RefuteChainViaClosedWorldFalseLink(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	evBinAbsent := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenAbsent,
		Facts:    []ir.Fact{{Key: "nginx.binary_vuln", Polarity: ir.TruthFalse}},
	})
	evCfgTrunc := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthTruncated,
		Facts:    []ir.Fact{{Key: "nginx.http2.enabled", Polarity: ir.TruthUnknown}},
		CoverageGaps: []ir.CoverageGap{
			{ID: "gap-cfg-trunc", Code: "TRUNCATED", Scope: "/etc/nginx/conf.d", Blocking: true},
		},
	})

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t8",
		ClaimType:        verifier.ClaimPublicExploitability,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{evBinAbsent.ID, evCfgTrunc.ID},
		AcknowledgedGaps: []string{"gap-cfg-trunc"},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evBinAbsent.ID}, FactKey: "nginx.binary_vuln"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evCfgTrunc.ID}, FactKey: "nginx.http2.enabled"},
			},
		},
	}, reg)
	if !rep.Accepted || rep.ComputedTruth != ir.TruthFalse {
		t.Fatalf("expected T8 AND(F_closed, U_truncated)->REFUTED to pass, got %+v", rep)
	}
}

// T9: Unacknowledged CoverageGap must be rejected by Gate 6.
func TestGate6_UnacknowledgedGapRejected(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)
	ev := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthConfiguredIntent,
		Facts:    []ir.Fact{{Key: "nginx.http2.enabled", Value: true, Polarity: ir.TruthTrue}},
		SymbolicUnknowns: []ir.SymbolicUnknown{
			{
				ID:            "unk-ext-mount",
				Symbol:        "/etc/nginx/conf.d",
				Reason:        "external_mount_masks_path",
				RequiredPlane: "control_plane.k8s",
				AffectsKeys:   []string{"nginx.route.complete"},
				Blocking:      true,
			},
		},
	})

	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t9",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{ev.ID},
			FactKey:     "nginx.http2.enabled",
		},
	}, reg)
	if rep.Accepted || !hasViolation(rep, verifier.ErrUnacknowledgedGap) {
		t.Fatalf("expected %s, got %+v", verifier.ErrUnacknowledgedGap, rep)
	}
}

// T10: End-to-end Nginx HTTP/2 reject then recover (both downgrade & multi-plane upgrade).
func TestE2E_NginxHTTP2_RejectThenRecover(t *testing.T) {
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New([]byte("demo-key"))

	evBin := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "nginx.binary_vuln", Value: "1.24.0", Polarity: ir.TruthTrue}},
	})
	evCfg := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthConfiguredIntent,
		Facts:    []ir.Fact{{Key: "nginx.http2.enabled", Value: true, Polarity: ir.TruthTrue}},
		SymbolicUnknowns: []ir.SymbolicUnknown{
			{
				ID:            "unk-confd",
				Symbol:        "/etc/nginx/conf.d",
				Reason:        "external_mount_masks_path",
				RequiredPlane: "control_plane.k8s",
				AffectsKeys:   []string{"nginx.route.complete"},
				Blocking:      true,
			},
		},
	})

	// Round 1: Overreach -> REJECT
	r1 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t10-r1",
		ClaimType:        verifier.ClaimPublicExploitability,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evBin.ID, evCfg.ID},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evBin.ID}, FactKey: "nginx.binary_vuln"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evCfg.ID}, FactKey: "nginx.http2.enabled"},
			},
		},
	}, reg)
	if r1.Accepted {
		t.Fatal("expected overreaching Nginx HTTP/2 claim to be rejected")
	}

	// Round 2: Downgrade to static_config_intent + acknowledge gap -> PASS
	r2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t10-r2",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{evCfg.ID},
		AcknowledgedGaps: []string{"unk-confd"},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{evCfg.ID},
			FactKey:     "nginx.http2.enabled",
		},
	}, reg)
	if !r2.Accepted {
		t.Fatalf("expected downgraded intent claim to pass, got %+v", r2.Violations)
	}
}

// T11: Sub-plane matching & fail-closed on narrower plane requirement.
func TestPlane_SubPlaneMatchingInVerifier(t *testing.T) {
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New(nil)
	evK8s := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    "control_plane.k8s",
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "route.exposed", Polarity: ir.TruthTrue}},
	})
	evNginx := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "nginx.backend", Polarity: ir.TruthTrue}},
	})

	// control_plane.k8s must NOT satisfy control_plane.gateway!
	r1 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t11-wrong-subplane",
		ClaimType:        "nginx.public_backend_exposure",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evK8s.ID, evNginx.ID},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evK8s.ID}, FactKey: "route.exposed"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evNginx.ID}, FactKey: "nginx.backend"},
			},
		},
	}, reg)
	if r1.Accepted || !hasViolation(r1, verifier.ErrMissingRequiredPlane) {
		t.Fatalf("expected control_plane.k8s to fail control_plane.gateway check, got %+v", r1)
	}

	// control_plane.gateway.apisix MUST satisfy both control_plane.gateway and control_plane!
	evGw := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    "control_plane.gateway.apisix",
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "route.exposed", Polarity: ir.TruthTrue}},
	})
	r2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t11-ok",
		ClaimType:        "nginx.public_backend_exposure",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evGw.ID, evNginx.ID},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evGw.ID}, FactKey: "route.exposed"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evNginx.ID}, FactKey: "nginx.backend"},
			},
		},
	}, reg)
	if !r2.Accepted {
		t.Fatalf("expected control_plane.gateway.apisix to pass, got %+v", r2.Violations)
	}
}

// T12: External domain-cloudsec PolicyPack: Redis RCE multi-plane predicates + secret active validation.
func TestPolicyPack_ExternalRedisRCEAndSecretActive(t *testing.T) {
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New(nil)

	// Static disk says no auth, runtime not collected -> rejected
	evDisk := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "vm-1", Component: "redis"},
		Facts: []ir.Fact{
			{Key: "redis.auth.enabled", Value: false, Polarity: ir.TruthFalse},
			{Key: "redis.dangerous_cmds.enabled", Value: true, Polarity: ir.TruthTrue},
		},
	})
	evNet := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneNetworkLive,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "vm-1", Component: "redis"},
		Facts:    []ir.Fact{{Key: "redis.port_reachable", Polarity: ir.TruthTrue}},
	})

	r1 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t12-disk-only",
		ClaimType:        "redis.rce_exploitable",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evDisk.ID, evNet.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{evNet.ID},
			FactKey:     "redis.port_reachable",
		},
	}, reg)
	if r1.Accepted || !hasViolation(r1, verifier.ErrMissingRequiredPlane) {
		t.Fatalf("expected missing host_runtime rejection, got %+v", r1)
	}

	// Add host_runtime confirming both auth=false and dangerous_cmds=true -> PASS
	evRun := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    "host_runtime.proc",
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "vm-1", Component: "redis"},
		Facts: []ir.Fact{
			{Key: "redis.auth.enabled", Value: false, Polarity: ir.TruthFalse},
			{Key: "redis.dangerous_cmds.enabled", Value: true, Polarity: ir.TruthTrue},
		},
	})
	r2 := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-t12-full",
		ClaimType:        "redis.rce_exploitable",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evDisk.ID, evRun.ID, evNet.ID},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evRun.ID}, FactKey: "redis.dangerous_cmds.enabled"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evNet.ID}, FactKey: "redis.port_reachable"},
			},
		},
	}, reg)
	if !r2.Accepted {
		t.Fatalf("expected full Redis RCE claim to pass, got %+v", r2.Violations)
	}
}

// T13: PolicyRegistry atomic rollback on late invalid rule & reject duplicate/invalid pack.
func TestPolicyRegistry_AtomicRollbackAndValidation(t *testing.T) {
	reg := mustRegistry(t)

	// Pack with one valid rule followed by one invalid rule must NOT partially register the first rule!
	badPack := verifier.PolicyPack{
		PackID:  "bad-pack",
		Version: "0.1.0",
		Rules: []verifier.AdmissionRule{
			{
				ClaimType:         "custom.valid_first",
				Verdict:           verifier.VerdictConfirmed,
				RequiredPlanesCNF: [][]ir.Plane{{ir.PlaneHostPersisted}},
				AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
				ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			},
			{
				ClaimType:         "custom.invalid_second",
				Verdict:           verifier.VerdictConfirmed,
				RequiredPlanesCNF: [][]ir.Plane{{"bogus_plane"}},
				AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
				ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			},
		},
	}
	if err := reg.RegisterPack(badPack); err == nil {
		t.Fatal("expected badPack registration to fail")
	}
	if _, _, ok := reg.Lookup("custom.valid_first", verifier.VerdictConfirmed); ok {
		t.Fatal("atomic rollback failed: first rule leaked into registry after second rule failed")
	}

	// Duplicate registration rejected
	dupPack := verifier.PolicyPack{
		PackID:  "dup-core",
		Version: "0.1.0",
		Rules: []verifier.AdmissionRule{
			{
				ClaimType:         verifier.ClaimBinaryArtifact,
				Verdict:           verifier.VerdictConfirmed,
				RequiredPlanesCNF: [][]ir.Plane{{ir.PlaneHostPersisted}},
				AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
				ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			},
		},
	}
	if err := reg.RegisterPack(dupPack); err == nil {
		t.Fatal("expected duplicate (ClaimType, Verdict) registration to fail")
	}
}

// Regression tests from Plan Review Rounds 1 & 2.
func TestVerifier_PlanReviewRegressions(t *testing.T) {
	reg := mustRegistry(t)
	l := ledger.New(nil)

	// 1. Direct submission of ClaimType="*" must be rejected.
	ev := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthInconclusive,
		Facts:    []ir.Fact{{Key: "x", Polarity: ir.TruthUnknown}},
	})
	repStar := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "reg-star",
		ClaimType:        verifier.ClaimAny,
		Verdict:          verifier.VerdictInconclusive,
		CitedEvidenceIDs: []string{ev.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{ev.ID}, FactKey: "x"},
	}, reg)
	if repStar.Accepted || !hasViolation(repStar, verifier.ErrUnsupportedClaimRule) {
		t.Fatalf("expected direct ClaimType=* to be rejected, got %+v", repStar)
	}

	// 2. FactPredicate value conflict across two Polarity=TRUE atoms must fail-closed.
	evSec1 := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts: []ir.Fact{
			{Key: "secret.detected", Polarity: ir.TruthTrue},
			{Key: "secret.class", Value: "secret", Polarity: ir.TruthTrue},
		},
	})
	evSec2 := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostRuntime,
		Strength: ir.StrengthProvenPresent,
		Facts: []ir.Fact{
			{Key: "secret.detected", Polarity: ir.TruthTrue},
			{Key: "secret.class", Value: "lead", Polarity: ir.TruthTrue},
		},
	})
	repValConflict := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "reg-val-conflict",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evSec1.ID, evSec2.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSec1.ID, evSec2.ID}, FactKey: "secret.detected"},
	}, reg)
	if repValConflict.Accepted {
		t.Fatalf("expected FactPredicate value conflict across two TRUE atoms to fail-closed, got %+v", repValConflict)
	}

	// 3. Single CONFLICT atom paired with a dummy UNKNOWN atom must NOT satisfy MinConflictAtoms=2.
	evSingleConflict := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "k", Polarity: ir.TruthConflict}},
	})
	evDummyUnknown := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostRuntime,
		Strength: ir.StrengthNotCollected,
		Facts:    []ir.Fact{{Key: "k", Polarity: ir.TruthUnknown}},
	})
	repBypass := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "reg-conflict-bypass",
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConflict,
		CitedEvidenceIDs: []string{evSingleConflict.ID, evDummyUnknown.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSingleConflict.ID, evDummyUnknown.ID}, FactKey: "k"},
	}, reg)
	if repBypass.Accepted || !hasViolation(repBypass, verifier.ErrInsufficientConflictProof) {
		t.Fatalf("expected single-CONFLICT + dummy-UNKNOWN to fail MinConflictAtoms, got %+v", repBypass)
	}
}

func TestVerifier_CodeReviewSecurityRegressions(t *testing.T) {
	reg := mustRegistry(t, policies.DomainCloudSecPackJSON)
	l := ledger.New([]byte("k"))

	// 1. secret.active_high_priv requires control_plane.cloud_iam live validation.
	evSec := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts: []ir.Fact{
			{Key: "secret.detected", Polarity: ir.TruthTrue},
			{Key: "secret.class", Value: "secret", Polarity: ir.TruthTrue},
		},
	})
	repNoIAM := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cr-sec-no-iam",
		ClaimType:        "secret.active_high_priv",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evSec.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSec.ID}, FactKey: "secret.detected"},
	}, reg)
	if repNoIAM.Accepted || !hasViolation(repNoIAM, verifier.ErrMissingRequiredPlane) {
		t.Fatalf("expected secret.active_high_priv without cloud_iam to fail, got %+v", repNoIAM)
	}
	evIAM := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    "control_plane.cloud_iam",
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "secret.validation.active", Value: true, Polarity: ir.TruthTrue}},
	})
	repWithIAM := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cr-sec-iam-ok",
		ClaimType:        "secret.active_high_priv",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evSec.ID, evIAM.ID},
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSec.ID}, FactKey: "secret.detected"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evIAM.ID}, FactKey: "secret.validation.active"},
			},
		},
	}, reg)
	if !repWithIAM.Accepted {
		t.Fatalf("expected secret.active_high_priv with cloud_iam to pass, got %+v", repWithIAM.Violations)
	}

	// 2. Tampered atom digest must fail G1 with ERR_DIGEST_MISMATCH.
	tampered := evSec
	tampered.Facts[0].Polarity = ir.TruthFalse
	repTampered := verifier.Verify(rawReader{atoms: map[string]ir.EvidenceAtom{tampered.ID: tampered}}, verifier.ClaimBundle{
		ClaimID:          "cr-tampered",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{tampered.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{tampered.ID}, FactKey: "secret.detected"},
	}, reg)
	if repTampered.Accepted || !hasViolation(repTampered, verifier.ErrDigestMismatch) {
		t.Fatalf("expected ERR_DIGEST_MISMATCH, got %+v", repTampered)
	}

	// 3. Unregistered ClaimType must be rejected even for wildcard fallback verdicts.
	for _, v := range []verifier.Verdict{verifier.VerdictInconclusive, verifier.VerdictPartialNotFound, verifier.VerdictConflict} {
		repUnreg := verifier.Verify(l, verifier.ClaimBundle{
			ClaimID:          "cr-unreg-" + string(v),
			ClaimType:        "typo.unregistered_claim",
			Verdict:          v,
			CitedEvidenceIDs: []string{evSec.ID},
			Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSec.ID}, FactKey: "secret.detected"},
		}, reg)
		if repUnreg.Accepted || !hasViolation(repUnreg, verifier.ErrUnsupportedClaimRule) {
			t.Fatalf("expected unregistered ClaimType with %s to fail with ERR_UNSUPPORTED_CLAIM_RULE, got %+v", v, repUnreg)
		}
	}

	// 4. Missing FactKey on a gap-free proven_present atom must NOT pass closed-world G4.
	repMissingKey := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cr-missing-key",
		ClaimType:        verifier.ClaimBinaryArtifact,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{evSec.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evSec.ID}, FactKey: "nonexistent.key"},
	}, reg)
	if repMissingKey.Accepted || !hasViolation(repMissingKey, verifier.ErrUnclosedNegativeScope) {
		t.Fatalf("expected missing fact key to fail closed-world G4, got %+v", repMissingKey)
	}

	// 5. Cross-cited hidden conflict: conflicting cited atom omitted from fact_ref.EvidenceIDs must still surface CONFLICT.
	evA := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "cfg.tls", Value: true, Polarity: ir.TruthTrue}},
	})
	evB := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostRuntime,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "cfg.tls", Value: false, Polarity: ir.TruthFalse}},
	})
	repHidden := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cr-hidden-conflict",
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evA.ID, evB.ID},
		// Sneakily omit evB from fact_ref!
		Derivation: verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evA.ID}, FactKey: "cfg.tls"},
	}, reg)
	if repHidden.Accepted || !hasViolation(repHidden, verifier.ErrConflictSuppressed) {
		t.Fatalf("expected hidden cross-cited conflict to be caught with ERR_CONFLICT_SUPPRESSED, got %+v", repHidden)
	}

	// 6. PolicyRegistry validation (nil OpEq value, negative MinConflictAtoms) + deep-clone isolation + OpNeq/OpExists.
	if err := reg.RegisterPack(verifier.PolicyPack{
		PackID: "nil-eq",
		Rules: []verifier.AdmissionRule{{
			ClaimType:         "test.nil_eq",
			Verdict:           verifier.VerdictConfirmed,
			RequiredPlanesCNF: [][]ir.Plane{{ir.PlaneHostPersisted}},
			AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
			ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			RequiredFactPredicates: []verifier.FactPredicate{
				{Key: "k", Op: verifier.OpEq, Value: nil},
			},
		}},
	}); err == nil {
		t.Fatal("expected nil OpEq Value to be rejected at registration")
	}
	if err := reg.RegisterPack(verifier.PolicyPack{
		PackID: "neg-min-conflict",
		Rules: []verifier.AdmissionRule{{
			ClaimType:         "test.neg_conflict",
			Verdict:           verifier.VerdictConfirmed,
			RequiredPlanesCNF: [][]ir.Plane{{ir.PlaneHostPersisted}},
			AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
			ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			MinConflictAtoms:  -1,
		}},
	}); err == nil {
		t.Fatal("expected negative MinConflictAtoms to be rejected")
	}

	// Verify Lookup returns deep clone (external mutation cannot corrupt registry).
	lookedUp, _, ok := reg.Lookup(verifier.ClaimBinaryArtifact, verifier.VerdictConfirmed)
	if !ok {
		t.Fatal("expected core.binary_artifact lookup to succeed")
	}
	lookedUp.AllowedStrengths[0] = ir.StrengthTruncated
	lookedUpAgain, _, _ := reg.Lookup(verifier.ClaimBinaryArtifact, verifier.VerdictConfirmed)
	if lookedUpAgain.AllowedStrengths[0] != ir.StrengthProvenPresent {
		t.Fatal("external mutation of Lookup result leaked into PolicyRegistry")
	}

	// OpNeq + OpExists test
	if err := reg.RegisterPack(verifier.PolicyPack{
		PackID: "ops-pack",
		Rules: []verifier.AdmissionRule{{
			ClaimType:         "custom.ops_check",
			Verdict:           verifier.VerdictConfirmed,
			RequiredPlanesCNF: [][]ir.Plane{{ir.PlaneHostPersisted}},
			AllowedStrengths:  []ir.Strength{ir.StrengthProvenPresent},
			ExpectedTruths:    []ir.TruthValue{ir.TruthTrue},
			RequiredFactPredicates: []verifier.FactPredicate{
				{Key: "env.mode", Op: verifier.OpNeq, Value: "test"},
				{Key: "env.mode", Op: verifier.OpExists},
			},
		}},
	}); err != nil {
		t.Fatalf("register ops-pack failed: %v", err)
	}
	evProd := appendAtom(t, l, ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Facts:    []ir.Fact{{Key: "env.mode", Value: "prod", Polarity: ir.TruthTrue}},
	})
	repOps := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "cr-ops",
		ClaimType:        "custom.ops_check",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{evProd.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{evProd.ID}, FactKey: "env.mode"},
	}, reg)
	if !repOps.Accepted {
		t.Fatalf("expected OpNeq + OpExists to pass, got %+v", repOps.Violations)
	}
}
