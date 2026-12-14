package logic_test

import (
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/logic"
)

func TestTruthTable_DeMorganAndAlgebraExhaustive(t *testing.T) {
	vals := []ir.TruthValue{ir.TruthTrue, ir.TruthFalse, ir.TruthUnknown, ir.TruthConflict}

	for _, a := range vals {
		// Double negation
		if logic.Not(logic.Not(a)) != a {
			t.Errorf("Not(Not(%s)) != %s", a, a)
		}
		// Idempotence
		if logic.And(a, a) != a {
			t.Errorf("And(%s, %s) != %s", a, a, a)
		}
		if logic.Or(a, a) != a {
			t.Errorf("Or(%s, %s) != %s", a, a, a)
		}
		if logic.Join(a, a) != a {
			t.Errorf("Join(%s, %s) != %s", a, a, a)
		}
		// Conflict dominance
		if logic.And(a, ir.TruthConflict) != ir.TruthConflict {
			t.Errorf("And(%s, CONFLICT) must be CONFLICT", a)
		}
		if logic.Or(a, ir.TruthConflict) != ir.TruthConflict {
			t.Errorf("Or(%s, CONFLICT) must be CONFLICT", a)
		}
		if logic.Join(a, ir.TruthConflict) != ir.TruthConflict {
			t.Errorf("Join(%s, CONFLICT) must be CONFLICT", a)
		}

		for _, b := range vals {
			// Commutativity
			if logic.And(a, b) != logic.And(b, a) {
				t.Errorf("And not commutative for (%s, %s)", a, b)
			}
			if logic.Or(a, b) != logic.Or(b, a) {
				t.Errorf("Or not commutative for (%s, %s)", a, b)
			}
			if logic.Join(a, b) != logic.Join(b, a) {
				t.Errorf("Join not commutative for (%s, %s)", a, b)
			}
			// De Morgan's Laws across all 16 combinations
			if logic.Not(logic.And(a, b)) != logic.Or(logic.Not(a), logic.Not(b)) {
				t.Errorf("De Morgan (AND) failed for (%s, %s)", a, b)
			}
			if logic.Not(logic.Or(a, b)) != logic.And(logic.Not(a), logic.Not(b)) {
				t.Errorf("De Morgan (OR) failed for (%s, %s)", a, b)
			}

			// Associativity across all 64 triples
			for _, c := range vals {
				if logic.And(logic.And(a, b), c) != logic.And(a, logic.And(b, c)) {
					t.Errorf("And not associative for (%s, %s, %s)", a, b, c)
				}
				if logic.Or(logic.Or(a, b), c) != logic.Or(a, logic.Or(b, c)) {
					t.Errorf("Or not associative for (%s, %s, %s)", a, b, c)
				}
				if logic.Join(logic.Join(a, b), c) != logic.Join(a, logic.Join(b, c)) {
					t.Errorf("Join not associative for (%s, %s, %s)", a, b, c)
				}
			}
		}
	}

	// Security-critical spot checks
	if logic.Or(ir.TruthFalse, ir.TruthUnknown) != ir.TruthUnknown {
		t.Error("FALSE OR UNKNOWN must be UNKNOWN (uncollected is never safe)")
	}
	if logic.And(ir.TruthFalse, ir.TruthUnknown) != ir.TruthFalse {
		t.Error("FALSE AND UNKNOWN must be FALSE (closed falsification of necessary link)")
	}
	if logic.Join(ir.TruthTrue, ir.TruthFalse) != ir.TruthConflict {
		t.Error("TRUE JOIN FALSE must be CONFLICT")
	}
}

func TestLiftEdgeCases(t *testing.T) {
	atom := ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenPresent,
		Facts: []ir.Fact{
			{Key: "nginx.route.present", Polarity: ir.TruthTrue},
			{Key: "nginx.route.path_transform", Polarity: ir.TruthTrue},
		},
		SymbolicUnknowns: []ir.SymbolicUnknown{
			{
				ID:            "unk-1",
				Symbol:        "$backend",
				Reason:        "dynamic_proxy_target",
				RequiredPlane: ir.PlaneHostRuntime,
				AffectsKeys:   []string{"nginx.route.path_transform"},
				Blocking:      true,
			},
		},
	}

	// Unrelated fact key remains TRUE
	tv, ok := logic.Lift(atom, "nginx.route.present")
	if !ok || tv != ir.TruthTrue {
		t.Fatalf("expected (TRUE, true), got (%s, %v)", tv, ok)
	}
	// Affected fact key degrades to UNKNOWN
	tv, ok = logic.Lift(atom, "nginx.route.path_transform")
	if !ok || tv != ir.TruthUnknown {
		t.Fatalf("expected (UNKNOWN, true) for key affected by blocking SymbolicUnknown, got (%s, %v)", tv, ok)
	}
	// Truncated strength always degrades to UNKNOWN
	trunc := ir.CloneAtom(atom)
	trunc.Strength = ir.StrengthTruncated
	tv, ok = logic.Lift(trunc, "nginx.route.present")
	if !ok || tv != ir.TruthUnknown {
		t.Fatalf("expected (UNKNOWN, true) for truncated atom, got (%s, %v)", tv, ok)
	}

	// Unknown Strength and invalid TruthValue must fail closed to UNKNOWN
	badStrength := ir.CloneAtom(atom)
	badStrength.Strength = ir.Strength("bogus_strength")
	if tv, _ := logic.Lift(badStrength, "nginx.route.present"); tv != ir.TruthUnknown {
		t.Fatalf("expected UNKNOWN for unknown strength, got %s", tv)
	}
	if logic.And(ir.TruthValue(""), ir.TruthTrue) != ir.TruthUnknown {
		t.Error("And with invalid TruthValue must fail closed to UNKNOWN")
	}
	if logic.Or(ir.TruthValue("BOGUS"), ir.TruthFalse) != ir.TruthUnknown {
		t.Error("Or with invalid TruthValue must fail closed to UNKNOWN")
	}
}
