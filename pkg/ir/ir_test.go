package ir_test

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/wow220809/evproof/pkg/ir"
)

func TestValidatePlaneAndMatching(t *testing.T) {
	valid := []ir.Plane{
		ir.PlaneHostPersisted,
		ir.PlaneContainerMerged,
		ir.PlaneHostRuntime,
		ir.PlaneControlPlane,
		ir.PlaneNetworkLive,
		"control_plane.k8s",
		"control_plane.gateway.apisix",
		"host_runtime.proc_v2",
	}
	for _, p := range valid {
		if err := ir.ValidatePlane(p); err != nil {
			t.Errorf("ValidatePlane(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []ir.Plane{
		"",
		"unknown_root",
		"control_plane.",
		".control_plane",
		"control_plane..k8s",
		"control_plane.K8S",
		"control_plane.k8s-api",
		"control_plane.1abc",
	}
	for _, p := range invalid {
		if err := ir.ValidatePlane(p); err == nil {
			t.Errorf("ValidatePlane(%q) expected error, got nil", p)
		}
	}

	if !ir.PlaneMatches("control_plane.gateway", "control_plane") {
		t.Error("expected control_plane.gateway to match control_plane")
	}
	if !ir.PlaneMatches("control_plane.gateway.apisix", "control_plane.gateway") {
		t.Error("expected control_plane.gateway.apisix to match control_plane.gateway")
	}
	if ir.PlaneMatches("control_plane.k8s", "control_plane.gateway") {
		t.Error("control_plane.k8s must not match control_plane.gateway")
	}
	if ir.PlaneMatches("control_plane", "control_plane.gateway") {
		t.Error("control_plane must not match narrower control_plane.gateway")
	}
	if ir.PlaneMatches("control_plane_extra", "control_plane") {
		t.Error("prefix without dot boundary must not match")
	}
}

func TestCanonicalDigestDeterminismAndTamper(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 13, 22, 0, 0, 123456000, loc)

	a1 := ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "snap-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx/nginx.conf",
			ByteRange:     &[2]int64{10, 50},
			ContentSHA256: "abc123",
			Evaluator:     "nginx-ast@0.1.0",
			CollectedAt:   ts,
		},
		Facts: []ir.Fact{
			{
				Key:      "nginx.worker_connections",
				Value:    int(1024),
				Polarity: ir.TruthTrue,
			},
			{
				Key: "nginx.meta",
				Value: map[string]any{
					"b": json.Number("42"),
					"a": "hello",
				},
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps:     nil,
		SymbolicUnknowns: []ir.SymbolicUnknown{},
	}

	// Same logical atom with UTC time, int64/float64 integral values, different map insertion order,
	// and pre-populated ID/Digest/Signature (must be excluded from canonical hash).
	a2 := ir.EvidenceAtom{
		ID:        "ev_stale",
		Digest:    "stale",
		Signature: "stale",
		Plane:     ir.PlaneHostPersisted,
		Strength:  ir.StrengthProvenPresent,
		Subject:   ir.Subject{TargetID: "snap-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx/nginx.conf",
			ByteRange:     &[2]int64{10, 50},
			ContentSHA256: "abc123",
			Evaluator:     "nginx-ast@0.1.0",
			CollectedAt:   ts.UTC(),
		},
		Facts: []ir.Fact{
			{
				Key:      "nginx.worker_connections",
				Value:    float64(1024),
				Polarity: ir.TruthTrue,
			},
			{
				Key: "nginx.meta",
				Value: map[string]any{
					"a": "hello",
					"b": int64(42),
				},
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps:     []ir.CoverageGap{},
		SymbolicUnknowns: nil,
	}

	d1, err := ir.ComputeDigest(a1)
	if err != nil {
		t.Fatalf("ComputeDigest(a1) failed: %v", err)
	}
	d2, err := ir.ComputeDigest(a2)
	if err != nil {
		t.Fatalf("ComputeDigest(a2) failed: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("canonical digest mismatch:\nd1=%s\nd2=%s", d1, d2)
	}

	// Reject NaN/Inf and overflowing uint64
	badAtom := a1
	badAtom.Facts = []ir.Fact{{Key: "k", Value: math.NaN(), Polarity: ir.TruthTrue}}
	if _, err := ir.ComputeDigest(badAtom); err == nil {
		t.Error("expected error for NaN value")
	}
	badAtom.Facts = []ir.Fact{{Key: "k", Value: uint64(math.MaxUint64), Polarity: ir.TruthTrue}}
	if _, err := ir.ComputeDigest(badAtom); err == nil {
		t.Error("expected error for uint64 > MaxInt64")
	}
}

func TestValidateAtomFieldsAndCloneIsolation(t *testing.T) {
	base := ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "snap-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx/nginx.conf",
			ByteRange:     &[2]int64{0, 100},
			ContentSHA256: "deadbeef",
			Evaluator:     "nginx-ast@0.1.0",
		},
		Facts: []ir.Fact{{Key: "k", Value: map[string]any{"x": int64(1)}, Polarity: ir.TruthTrue}},
	}
	if err := ir.ValidateAtomFields(base); err != nil {
		t.Fatalf("valid atom failed validation: %v", err)
	}

	// Duplicate Fact.Key rejected
	dup := ir.CloneAtom(base)
	dup.Facts = append(dup.Facts, ir.Fact{Key: "k", Polarity: ir.TruthFalse})
	if err := ir.ValidateAtomFields(dup); err == nil {
		t.Error("expected error for duplicate Fact.Key")
	}

	// Invalid ByteRange rejected
	badRange := ir.CloneAtom(base)
	badRange.Provenance.ByteRange = &[2]int64{50, 10}
	if err := ir.ValidateAtomFields(badRange); err == nil {
		t.Error("expected error for invalid ByteRange start > end")
	}

	// Empty CoverageGap ID rejected
	emptyGap := ir.CloneAtom(base)
	emptyGap.CoverageGaps = []ir.CoverageGap{{ID: "", Code: "TRUNC", Blocking: true}}
	if err := ir.ValidateAtomFields(emptyGap); err == nil {
		t.Error("expected error for empty CoverageGap.ID")
	}

	// proven_absent with blocking gap rejected
	badAbsent := ir.CloneAtom(base)
	badAbsent.Strength = ir.StrengthProvenAbsent
	badAbsent.CoverageGaps = []ir.CoverageGap{{ID: "gap-1", Code: "TRUNC", Blocking: true}}
	if err := ir.ValidateAtomFields(badAbsent); err == nil {
		t.Error("expected error for proven_absent with blocking gap")
	}

	// Deep clone isolation (ByteRange + nested map)
	cloned := ir.CloneAtom(base)
	cloned.Provenance.ByteRange[0] = 999
	cloned.Facts[0].Value.(map[string]any)["x"] = int64(999)
	if base.Provenance.ByteRange[0] != 0 {
		t.Error("ByteRange mutation leaked into original atom")
	}
	if base.Facts[0].Value.(map[string]any)["x"] != int64(1) {
		t.Error("Fact.Value map mutation leaked into original atom")
	}
}
