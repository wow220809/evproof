package logic

import "github.com/wow220809/evproof/pkg/ir"

func sanitizeTruth(tv ir.TruthValue) ir.TruthValue {
	switch tv {
	case ir.TruthTrue, ir.TruthFalse, ir.TruthUnknown, ir.TruthConflict:
		return tv
	default:
		return ir.TruthUnknown
	}
}

// Not negates a 4-valued truth value while preserving UNKNOWN and CONFLICT.
// Any unrecognized TruthValue fails closed to UNKNOWN.
func Not(a ir.TruthValue) ir.TruthValue {
	switch sanitizeTruth(a) {
	case ir.TruthTrue:
		return ir.TruthFalse
	case ir.TruthFalse:
		return ir.TruthTrue
	case ir.TruthConflict:
		return ir.TruthConflict
	default:
		return ir.TruthUnknown
	}
}

// And evaluates conjunction with strict priority C > F > U > T.
// De Morgan's Laws hold across all 16 combinations with Or and Not.
// Any unrecognized TruthValue fails closed to UNKNOWN.
func And(a, b ir.TruthValue) ir.TruthValue {
	a = sanitizeTruth(a)
	b = sanitizeTruth(b)
	if a == ir.TruthConflict || b == ir.TruthConflict {
		return ir.TruthConflict
	}
	if a == ir.TruthFalse || b == ir.TruthFalse {
		return ir.TruthFalse
	}
	if a == ir.TruthUnknown || b == ir.TruthUnknown {
		return ir.TruthUnknown
	}
	return ir.TruthTrue
}

// Or evaluates disjunction with strict priority C > T > U > F.
// Any unrecognized TruthValue fails closed to UNKNOWN.
func Or(a, b ir.TruthValue) ir.TruthValue {
	a = sanitizeTruth(a)
	b = sanitizeTruth(b)
	if a == ir.TruthConflict || b == ir.TruthConflict {
		return ir.TruthConflict
	}
	if a == ir.TruthTrue || b == ir.TruthTrue {
		return ir.TruthTrue
	}
	if a == ir.TruthUnknown || b == ir.TruthUnknown {
		return ir.TruthUnknown
	}
	return ir.TruthFalse
}

// Join merges observations for the SAME Fact.Key across planes on the information
// lattice: UNKNOWN < {TRUE, FALSE} < CONFLICT.
func Join(a, b ir.TruthValue) ir.TruthValue {
	a = sanitizeTruth(a)
	b = sanitizeTruth(b)
	if a == ir.TruthConflict || b == ir.TruthConflict {
		return ir.TruthConflict
	}
	if a == ir.TruthUnknown {
		return b
	}
	if b == ir.TruthUnknown {
		return a
	}
	if a == b {
		return a
	}
	return ir.TruthConflict
}

// Lift converts an (EvidenceAtom, factKey) observation into its epistemic TruthValue,
// applying fail-closed degradation for unknown/truncated/uncollected/blocked observations.
func Lift(atom ir.EvidenceAtom, factKey string) (ir.TruthValue, bool) {
	fact, ok := atom.FindFact(factKey)
	if !ok {
		return ir.TruthUnknown, false
	}
	switch atom.Strength {
	case ir.StrengthProvenPresent, ir.StrengthConfiguredIntent, ir.StrengthObservedRawExcerpt:
	case ir.StrengthProvenAbsent:
		if atom.HasBlockingGap(factKey) {
			return ir.TruthUnknown, true
		}
	default:
		// Includes not_collected, truncated, inconclusive, and any unknown strength (fail-closed).
		return ir.TruthUnknown, true
	}
	if atom.HasBlockingSymbolicUnknown(factKey) {
		return ir.TruthUnknown, true
	}
	return sanitizeTruth(fact.Polarity), true
}

// IsFactRefClosed reports whether (atom, factKey) satisfies closed-world completeness
// (closed strength AND zero blocking coverage gaps or symbolic unknowns for factKey).
func IsFactRefClosed(atom ir.EvidenceAtom, factKey string) bool {
	if atom.Strength != ir.StrengthProvenPresent && atom.Strength != ir.StrengthProvenAbsent {
		return false
	}
	return !atom.HasBlockingGap(factKey)
}
