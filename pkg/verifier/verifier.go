package verifier

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/logic"
)

const maxExprDepth = 32

var errUncitedDerivationRef = errors.New("uncited derivation reference")

// Verify runs the 6 deterministic verification gates (G1-G6) on bundle against
// the authoritative Ledger and PolicyRegistry, collecting all violations.
func Verify(reader ledger.Reader, bundle ClaimBundle, reg *PolicyRegistry) VerificationReport {
	report := VerificationReport{
		ComputedTruth: ir.TruthUnknown,
	}

	if reader == nil || reg == nil {
		report.Violations = append(report.Violations, Violation{
			Gate:    "G1",
			Code:    ErrNilDependency,
			Message: "ledger reader and policy registry must be non-nil",
		})
		return report
	}

	// Gate 1: Citation, derivation shape, existence, and cryptographic integrity.
	citedSet := make(map[string]struct{}, len(bundle.CitedEvidenceIDs))
	if len(bundle.CitedEvidenceIDs) == 0 {
		report.Violations = append(report.Violations, Violation{
			Gate:    "G1",
			Code:    ErrEmptyCitations,
			Message: "cited_evidence_ids must not be empty",
			Remediation: &Remediation{
				Action: ActionFixDerivation,
			},
		})
	}
	for _, id := range bundle.CitedEvidenceIDs {
		citedSet[id] = struct{}{}
	}

	derivationOK := true
	if err := validateExpr(bundle.Derivation, 0, citedSet); err != nil {
		derivationOK = false
		code := ErrMalformedDerivation
		if errors.Is(err, errUncitedDerivationRef) {
			code = ErrUncitedDerivationRef
		}
		report.Violations = append(report.Violations, Violation{
			Gate:    "G1",
			Code:    code,
			Message: err.Error(),
			Remediation: &Remediation{
				Action: ActionFixDerivation,
			},
		})
	}

	atomsByID := make(map[string]ir.EvidenceAtom, len(citedSet))
	allCitedValid := true
	for _, id := range bundle.CitedEvidenceIDs {
		if _, loaded := atomsByID[id]; loaded {
			continue
		}
		atom, ok := reader.Get(id)
		if !ok {
			allCitedValid = false
			report.Violations = append(report.Violations, Violation{
				Gate:    "G1",
				Code:    ErrUnknownEvidenceID,
				Message: fmt.Sprintf("cited evidence_id %q does not exist in ledger", id),
				Remediation: &Remediation{
					Action: ActionFixDerivation,
				},
			})
			continue
		}
		if err := reader.VerifyIntegrity(atom); err != nil {
			allCitedValid = false
			report.Violations = append(report.Violations, Violation{
				Gate:    "G1",
				Code:    ErrDigestMismatch,
				Message: fmt.Sprintf("evidence_id %q failed integrity check: %v", id, err),
				Remediation: &Remediation{
					Action: ActionFixDerivation,
				},
			})
			continue
		}
		atomsByID[id] = atom
	}

	report.ObservedPlanes = collectSortedPlanes(atomsByID)

	// Gate 2: Internal structural and epistemic invariants on every loaded atom.
	allAtomsWellFormed := true
	for _, id := range sortedAtomIDs(atomsByID) {
		atom := atomsByID[id]
		if err := ir.ValidateAtomFields(atom); err != nil {
			allAtomsWellFormed = false
			code := classifyAtomValidationError(err)
			report.Violations = append(report.Violations, Violation{
				Gate:    "G2",
				Code:    code,
				Message: fmt.Sprintf("evidence_id %q violates atom invariant: %v", id, err),
				Remediation: &Remediation{
					Action: ActionFixDerivation,
				},
			})
		}
	}

	// Evaluate derivation deterministically ONLY when G1 and G2 pass on cited atoms.
	var evalRes exprEval
	canEval := derivationOK && allCitedValid && allAtomsWellFormed && len(atomsByID) > 0
	if canEval {
		evalRes = evalExpr(bundle.Derivation, atomsByID)
		// Also check for suppressed same-key conflicts across ALL cited atoms for any FactKey
		// referenced in the derivation (prevents hiding a conflicting cited atom outside fact_ref).
		if evalRes.truth != ir.TruthConflict {
			if hiddenIDs := detectCrossCitedConflicts(bundle.Derivation, atomsByID); len(hiddenIDs) > 0 {
				evalRes.truth = ir.TruthConflict
				for id := range hiddenIDs {
					evalRes.conflictIDs[id] = struct{}{}
				}
			}
		}
		report.ComputedTruth = evalRes.truth
	}

	// Gate 3: Policy lookup, CNF plane admission, witness-aware strength, and declarative predicates.
	rule, packID, ruleFound := reg.Lookup(bundle.ClaimType, bundle.Verdict)
	if !ruleFound {
		report.Violations = append(report.Violations, Violation{
			Gate:    "G3",
			Code:    ErrUnsupportedClaimRule,
			Message: fmt.Sprintf("no admission rule registered for claim_type=%q verdict=%q", bundle.ClaimType, bundle.Verdict),
			Remediation: &Remediation{
				Action: ActionFixDerivation,
			},
		})
	} else {
		report.PolicyPackID = packID
		allowedSet := makeStrengthSet(rule.AllowedStrengths)

		// 3a. CNF plane admission (satisfied by atoms with allowed strengths).
		var missingPlanes []ir.Plane
		for _, clause := range rule.RequiredPlanesCNF {
			if !clauseSatisfied(atomsByID, clause, allowedSet) {
				missingPlanes = append(missingPlanes, clause...)
			}
		}
		if len(missingPlanes) > 0 {
			missingPlanes = dedupeSortPlanes(missingPlanes)
			rem := &Remediation{
				Action:        ActionCollectPlane,
				MissingPlanes: missingPlanes,
			}
			if rule.Downgrade != nil {
				rem.SuggestedClaim = rule.Downgrade.ClaimType
				rem.SuggestedVerdict = rule.Downgrade.Verdict
			}
			report.Violations = append(report.Violations, Violation{
				Gate:        "G3",
				Code:        ErrMissingRequiredPlane,
				Message:     fmt.Sprintf("required planes not satisfied with allowed strengths; missing candidate plane(s): %v", missingPlanes),
				Remediation: rem,
			})
		}

		// 3b. Witness-aware AllowedStrengths check on Derivation.
		if canEval && !isStrengthWitness(evalRes, atomsByID, allowedSet) {
			rem := &Remediation{Action: ActionDowngradeVerdict}
			if rule.Downgrade != nil {
				rem.SuggestedClaim = rule.Downgrade.ClaimType
				rem.SuggestedVerdict = rule.Downgrade.Verdict
			}
			report.Violations = append(report.Violations, Violation{
				Gate:        "G3",
				Code:        ErrStrengthInsufficient,
				Message:     fmt.Sprintf("decisive derivation witness does not satisfy allowed strengths %v", rule.AllowedStrengths),
				Remediation: rem,
			})
		}

		// 3c. Declarative RequiredFactPredicates.
		if allAtomsWellFormed {
			for _, pred := range rule.RequiredFactPredicates {
				if ok, reason := evalFactPredicate(pred, atomsByID, allowedSet); !ok {
					code := pred.FailCode
					if code == "" {
						code = ErrPredicateUnmet
					}
					msg := pred.FailMessage
					if msg == "" {
						msg = reason
					} else if reason != "" {
						msg = fmt.Sprintf("%s (%s)", msg, reason)
					}
					rem := &Remediation{Action: ActionDowngradeVerdict}
					if pred.OnFailDowngrade != nil {
						rem.SuggestedClaim = pred.OnFailDowngrade.ClaimType
						rem.SuggestedVerdict = pred.OnFailDowngrade.Verdict
					} else if rule.Downgrade != nil {
						rem.SuggestedClaim = rule.Downgrade.ClaimType
						rem.SuggestedVerdict = rule.Downgrade.Verdict
					}
					if pred.RequiredPlane != "" {
						rem.MissingPlanes = []ir.Plane{pred.RequiredPlane}
					}
					report.Violations = append(report.Violations, Violation{
						Gate:        "G3",
						Code:        code,
						Message:     msg,
						Remediation: rem,
					})
				}
			}
		}

		// Gate 4: Witness-aware closed-world guard.
		if rule.RequireClosedWorld && canEval {
			if !isClosedWitness(evalRes, atomsByID) {
				rem := &Remediation{
					Action:           ActionDowngradeVerdict,
					SuggestedClaim:   bundle.ClaimType,
					SuggestedVerdict: VerdictPartialNotFound,
				}
				if rule.Downgrade != nil {
					rem.SuggestedClaim = rule.Downgrade.ClaimType
					rem.SuggestedVerdict = rule.Downgrade.Verdict
				}
				report.Violations = append(report.Violations, Violation{
					Gate:        "G4",
					Code:        ErrUnclosedNegativeScope,
					Message:     "closed-world proof required, but decisive witness has blocking coverage gaps, symbolic unknowns, missing fact, or non-closed strength",
					Remediation: rem,
				})
			}
		}

		// Gate 5: Derivation truth vs verdict & conflict propagation.
		if canEval {
			if evalRes.truth == ir.TruthConflict && bundle.Verdict != VerdictConflict {
				report.Violations = append(report.Violations, Violation{
					Gate:    "G5",
					Code:    ErrConflictSuppressed,
					Message: "derivation evaluated to CONFLICT; suppressing cross-plane/source conflict is forbidden",
					Remediation: &Remediation{
						Action:           ActionDowngradeVerdict,
						SuggestedClaim:   bundle.ClaimType,
						SuggestedVerdict: VerdictConflict,
					},
				})
			} else if bundle.Verdict == VerdictConflict {
				minAtoms := rule.MinConflictAtoms
				if minAtoms <= 0 {
					minAtoms = 2
				}
				if len(evalRes.conflictIDs) < minAtoms {
					report.Violations = append(report.Violations, Violation{
						Gate:    "G5",
						Code:    ErrInsufficientConflictProof,
						Message: fmt.Sprintf("CONFLICT verdict requires at least %d distinct non-UNKNOWN conflicting evidence atoms, got %d", minAtoms, len(evalRes.conflictIDs)),
						Remediation: &Remediation{
							Action: ActionFixDerivation,
						},
					})
				}
			}

			if !containsTruth(rule.ExpectedTruths, evalRes.truth) {
				if !(evalRes.truth == ir.TruthConflict && bundle.Verdict != VerdictConflict) {
					rem := &Remediation{Action: ActionDowngradeVerdict}
					if evalRes.truth == ir.TruthUnknown {
						rem.SuggestedClaim = bundle.ClaimType
						rem.SuggestedVerdict = VerdictInconclusive
					} else if rule.Downgrade != nil {
						rem.SuggestedClaim = rule.Downgrade.ClaimType
						rem.SuggestedVerdict = rule.Downgrade.Verdict
					}
					report.Violations = append(report.Violations, Violation{
						Gate:        "G5",
						Code:        ErrVerdictTruthMismatch,
						Message:     fmt.Sprintf("derivation computed truth %s is not allowed for (%s, %s); expected one of %v", evalRes.truth, bundle.ClaimType, bundle.Verdict, rule.ExpectedTruths),
						Remediation: rem,
					})
				}
			}
		}
	}

	// Gate 6: Mandatory disclosure of all CoverageGaps and SymbolicUnknowns on all cited atoms.
	ackSet := make(map[string]struct{}, len(bundle.AcknowledgedGaps))
	for _, g := range bundle.AcknowledgedGaps {
		ackSet[g] = struct{}{}
	}
	missingGapSet := make(map[string]struct{})
	for _, atom := range atomsByID {
		for _, g := range atom.CoverageGaps {
			if g.ID != "" {
				if _, ok := ackSet[g.ID]; !ok {
					missingGapSet[g.ID] = struct{}{}
				}
			}
		}
		for _, u := range atom.SymbolicUnknowns {
			if u.ID != "" {
				if _, ok := ackSet[u.ID]; !ok {
					missingGapSet[u.ID] = struct{}{}
				}
			}
		}
	}
	if len(missingGapSet) > 0 {
		missing := make([]string, 0, len(missingGapSet))
		for id := range missingGapSet {
			missing = append(missing, id)
		}
		sort.Strings(missing)
		report.Violations = append(report.Violations, Violation{
			Gate:    "G6",
			Code:    ErrUnacknowledgedGap,
			Message: fmt.Sprintf("cited evidence carries unacknowledged gaps/unknowns: %v", missing),
			Remediation: &Remediation{
				Action:        ActionDiscloseGaps,
				MissingGapIDs: missing,
			},
		})
	}

	report.Accepted = len(report.Violations) == 0
	return report
}

func validateExpr(e Expr, depth int, citedSet map[string]struct{}) error {
	if depth > maxExprDepth {
		return fmt.Errorf("derivation expression exceeds max depth %d", maxExprDepth)
	}
	switch e.Kind {
	case ExprFactRef:
		if len(e.EvidenceIDs) == 0 {
			return fmt.Errorf("fact_ref requires at least one evidence_id")
		}
		if strings.TrimSpace(e.FactKey) == "" {
			return fmt.Errorf("fact_ref requires non-empty fact_key")
		}
		for _, id := range e.EvidenceIDs {
			if _, ok := citedSet[id]; !ok {
				return fmt.Errorf("%w: %q referenced in derivation", errUncitedDerivationRef, id)
			}
		}
		return nil
	case ExprNot:
		if len(e.Children) != 1 {
			return fmt.Errorf("not expression requires exactly 1 child, got %d", len(e.Children))
		}
		return validateExpr(e.Children[0], depth+1, citedSet)
	case ExprAnd, ExprOr:
		if len(e.Children) == 0 {
			return fmt.Errorf("%s expression requires at least 1 child", e.Kind)
		}
		for _, c := range e.Children {
			if err := validateExpr(c, depth+1, citedSet); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown derivation expr kind %q", e.Kind)
	}
}

func collectDerivationFactKeys(e Expr, out map[string]struct{}) {
	switch e.Kind {
	case ExprFactRef:
		out[e.FactKey] = struct{}{}
	case ExprNot, ExprAnd, ExprOr:
		for _, c := range e.Children {
			collectDerivationFactKeys(c, out)
		}
	}
}

func detectCrossCitedConflicts(e Expr, atoms map[string]ir.EvidenceAtom) map[string]struct{} {
	keys := make(map[string]struct{})
	collectDerivationFactKeys(e, keys)
	conflictIDs := make(map[string]struct{})
	for k := range keys {
		joined := ir.TruthUnknown
		var nonUnknown []string
		for _, id := range sortedAtomIDs(atoms) {
			tv, ok := logic.Lift(atoms[id], k)
			if !ok || tv == ir.TruthUnknown {
				continue
			}
			nonUnknown = append(nonUnknown, id)
			joined = logic.Join(joined, tv)
		}
		if joined == ir.TruthConflict {
			for _, id := range nonUnknown {
				conflictIDs[id] = struct{}{}
			}
		}
	}
	return conflictIDs
}

type exprEval struct {
	expr        Expr
	truth       ir.TruthValue
	children    []exprEval
	conflictIDs map[string]struct{}
}

func evalExpr(e Expr, atoms map[string]ir.EvidenceAtom) exprEval {
	res := exprEval{
		expr:        e,
		conflictIDs: make(map[string]struct{}),
	}
	switch e.Kind {
	case ExprFactRef:
		joined := ir.TruthUnknown
		nonUnknownIDs := make([]string, 0, len(e.EvidenceIDs))
		for _, id := range e.EvidenceIDs {
			atom := atoms[id]
			tv, ok := logic.Lift(atom, e.FactKey)
			if !ok {
				tv = ir.TruthUnknown
			}
			if tv != ir.TruthUnknown {
				nonUnknownIDs = append(nonUnknownIDs, id)
			}
			joined = logic.Join(joined, tv)
		}
		res.truth = joined
		if joined == ir.TruthConflict {
			for _, id := range nonUnknownIDs {
				res.conflictIDs[id] = struct{}{}
			}
		}
		return res
	case ExprNot:
		c := evalExpr(e.Children[0], atoms)
		res.children = []exprEval{c}
		res.truth = logic.Not(c.truth)
		for id := range c.conflictIDs {
			res.conflictIDs[id] = struct{}{}
		}
		return res
	case ExprAnd:
		res.children = make([]exprEval, len(e.Children))
		acc := ir.TruthTrue
		for i, ch := range e.Children {
			ce := evalExpr(ch, atoms)
			res.children[i] = ce
			acc = logic.And(acc, ce.truth)
			for id := range ce.conflictIDs {
				res.conflictIDs[id] = struct{}{}
			}
		}
		res.truth = acc
		return res
	case ExprOr:
		res.children = make([]exprEval, len(e.Children))
		acc := ir.TruthFalse
		for i, ch := range e.Children {
			ce := evalExpr(ch, atoms)
			res.children[i] = ce
			acc = logic.Or(acc, ce.truth)
			for id := range ce.conflictIDs {
				res.conflictIDs[id] = struct{}{}
			}
		}
		res.truth = acc
		return res
	default:
		res.truth = ir.TruthUnknown
		return res
	}
}

func isClosedWitness(ev exprEval, atoms map[string]ir.EvidenceAtom) bool {
	// UNKNOWN or CONFLICT can NEVER satisfy closed-world completeness.
	if ev.truth == ir.TruthUnknown || ev.truth == ir.TruthConflict {
		return false
	}
	switch ev.expr.Kind {
	case ExprFactRef:
		for _, id := range ev.expr.EvidenceIDs {
			if !logic.IsFactRefClosed(atoms[id], ev.expr.FactKey) {
				return false
			}
		}
		return true
	case ExprNot:
		return isClosedWitness(ev.children[0], atoms)
	case ExprAnd:
		if ev.truth == ir.TruthFalse {
			for _, c := range ev.children {
				if c.truth == ir.TruthConflict {
					return false
				}
			}
			for _, c := range ev.children {
				if c.truth == ir.TruthFalse && isClosedWitness(c, atoms) {
					return true
				}
			}
			return false
		}
		for _, c := range ev.children {
			if !isClosedWitness(c, atoms) {
				return false
			}
		}
		return true
	case ExprOr:
		if ev.truth == ir.TruthTrue {
			for _, c := range ev.children {
				if c.truth == ir.TruthConflict {
					return false
				}
			}
			for _, c := range ev.children {
				if c.truth == ir.TruthTrue && isClosedWitness(c, atoms) {
					return true
				}
			}
			return false
		}
		for _, c := range ev.children {
			if !isClosedWitness(c, atoms) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isStrengthWitness(ev exprEval, atoms map[string]ir.EvidenceAtom, allowed map[ir.Strength]struct{}) bool {
	switch ev.expr.Kind {
	case ExprFactRef:
		for _, id := range ev.expr.EvidenceIDs {
			if _, ok := allowed[atoms[id].Strength]; !ok {
				return false
			}
		}
		return true
	case ExprNot:
		return isStrengthWitness(ev.children[0], atoms, allowed)
	case ExprAnd:
		if ev.truth == ir.TruthFalse {
			for _, c := range ev.children {
				if c.truth == ir.TruthFalse && isStrengthWitness(c, atoms, allowed) {
					return true
				}
			}
			return false
		}
		for _, c := range ev.children {
			if !isStrengthWitness(c, atoms, allowed) {
				return false
			}
		}
		return true
	case ExprOr:
		if ev.truth == ir.TruthTrue {
			for _, c := range ev.children {
				if c.truth == ir.TruthTrue && isStrengthWitness(c, atoms, allowed) {
					return true
				}
			}
			return false
		}
		for _, c := range ev.children {
			if !isStrengthWitness(c, atoms, allowed) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func evalFactPredicate(pred FactPredicate, atoms map[string]ir.EvidenceAtom, allowed map[ir.Strength]struct{}) (bool, string) {
	joined := ir.TruthUnknown
	matchedCount := 0
	var nonUnknownValues []any

	for _, id := range sortedAtomIDs(atoms) {
		atom := atoms[id]
		if _, ok := allowed[atom.Strength]; !ok {
			continue
		}
		if pred.RequiredPlane != "" && !ir.PlaneMatches(atom.Plane, pred.RequiredPlane) {
			continue
		}
		fact, found := atom.FindFact(pred.Key)
		if !found {
			continue
		}
		matchedCount++
		lifted, _ := logic.Lift(atom, pred.Key)
		joined = logic.Join(joined, lifted)
		if lifted != ir.TruthUnknown {
			nonUnknownValues = append(nonUnknownValues, fact.Value)
		}
	}

	if matchedCount == 0 {
		if pred.RequiredPlane != "" {
			return false, fmt.Sprintf("fact %q not found on required plane %q with allowed strength", pred.Key, pred.RequiredPlane)
		}
		return false, fmt.Sprintf("fact %q not found in cited evidence with allowed strength", pred.Key)
	}

	if pred.Op == OpPolarity {
		if joined == pred.ExpectedPolarity {
			return true, ""
		}
		return false, fmt.Sprintf("fact %q lifted polarity=%s, expected=%s", pred.Key, joined, pred.ExpectedPolarity)
	}

	if joined == ir.TruthConflict {
		return false, fmt.Sprintf("fact %q has conflicting polarities across cited evidence", pred.Key)
	}
	if joined == ir.TruthUnknown {
		return false, fmt.Sprintf("fact %q lifted to UNKNOWN", pred.Key)
	}

	if pred.Op == OpExists {
		return true, ""
	}

	if len(nonUnknownValues) == 0 {
		return false, fmt.Sprintf("fact %q has no non-UNKNOWN value", pred.Key)
	}
	agreed := nonUnknownValues[0]
	for _, v := range nonUnknownValues[1:] {
		eq, err := ir.ValuesEqual(agreed, v)
		if err != nil || !eq {
			return false, fmt.Sprintf("fact %q has conflicting values across cited evidence (%v vs %v)", pred.Key, agreed, v)
		}
	}

	switch pred.Op {
	case OpEq:
		eq, err := ir.ValuesEqual(agreed, pred.Value)
		if err != nil || !eq {
			return false, fmt.Sprintf("fact %q value=%v, expected eq %v", pred.Key, agreed, pred.Value)
		}
		return true, ""
	case OpNeq:
		eq, err := ir.ValuesEqual(agreed, pred.Value)
		if err != nil || eq {
			return false, fmt.Sprintf("fact %q value=%v, expected neq %v", pred.Key, agreed, pred.Value)
		}
		return true, ""
	case OpIn:
		for _, candidate := range pred.Values {
			eq, err := ir.ValuesEqual(agreed, candidate)
			if err == nil && eq {
				return true, ""
			}
		}
		return false, fmt.Sprintf("fact %q value=%v not in allowed set %v", pred.Key, agreed, pred.Values)
	default:
		return false, fmt.Sprintf("unsupported predicate op %q", pred.Op)
	}
}

func clauseSatisfied(atoms map[string]ir.EvidenceAtom, clause []ir.Plane, allowed map[ir.Strength]struct{}) bool {
	for _, atom := range atoms {
		if _, ok := allowed[atom.Strength]; !ok {
			continue
		}
		for _, req := range clause {
			if ir.PlaneMatches(atom.Plane, req) {
				return true
			}
		}
	}
	return false
}

func makeStrengthSet(list []ir.Strength) map[ir.Strength]struct{} {
	m := make(map[ir.Strength]struct{}, len(list))
	for _, s := range list {
		m[s] = struct{}{}
	}
	return m
}

func containsTruth(list []ir.TruthValue, target ir.TruthValue) bool {
	for _, tv := range list {
		if tv == target {
			return true
		}
	}
	return false
}

func classifyAtomValidationError(err error) string {
	switch {
	case errors.Is(err, ir.ErrInvalidPlane):
		return ErrInvalidPlane
	case errors.Is(err, ir.ErrInvalidNegativeAtom):
		return ErrInvalidNegativeAtom
	case errors.Is(err, ir.ErrMissingProvenance):
		return ErrMissingProvenance
	default:
		return ErrInvalidAtomField
	}
}

func sortedAtomIDs(atoms map[string]ir.EvidenceAtom) []string {
	ids := make([]string, 0, len(atoms))
	for id := range atoms {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func collectSortedPlanes(atoms map[string]ir.EvidenceAtom) []ir.Plane {
	set := make(map[ir.Plane]struct{})
	for _, a := range atoms {
		set[a.Plane] = struct{}{}
	}
	return dedupeSortPlanesMap(set)
}

func dedupeSortPlanes(list []ir.Plane) []ir.Plane {
	set := make(map[ir.Plane]struct{}, len(list))
	for _, p := range list {
		set[p] = struct{}{}
	}
	return dedupeSortPlanesMap(set)
}

func dedupeSortPlanesMap(set map[ir.Plane]struct{}) []ir.Plane {
	out := make([]ir.Plane, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
