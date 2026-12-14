package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/policies"
)

type PredicateOp string

const (
	OpEq       PredicateOp = "eq"
	OpNeq      PredicateOp = "neq"
	OpIn       PredicateOp = "in"
	OpPolarity PredicateOp = "polarity"
	OpExists   PredicateOp = "exists"
)

// FactPredicate defines a declarative domain guard evaluated without kernel hardcoding.
type FactPredicate struct {
	Key              string         `json:"key"`
	Op               PredicateOp    `json:"op"`
	Value            any            `json:"value,omitempty"`
	Values           []any          `json:"values,omitempty"`
	ExpectedPolarity ir.TruthValue  `json:"expected_polarity,omitempty"`
	RequiredPlane    ir.Plane       `json:"required_plane,omitempty"`
	FailCode         string         `json:"fail_code,omitempty"`
	FailMessage      string         `json:"fail_message,omitempty"`
	OnFailDowngrade  *DowngradeHint `json:"on_fail_downgrade,omitempty"`
}

// AdmissionRule defines the plane, strength, closed-world, and predicate contract
// for a specific (ClaimType, Verdict) pair.
type AdmissionRule struct {
	ClaimType              ClaimType       `json:"claim_type"`
	Verdict                Verdict         `json:"verdict"`
	Description            string          `json:"description,omitempty"`
	RequiredPlanesCNF      [][]ir.Plane    `json:"required_planes_cnf"`
	AllowedStrengths       []ir.Strength   `json:"allowed_strengths"`
	RequireClosedWorld     bool            `json:"require_closed_world"`
	ExpectedTruths         []ir.TruthValue `json:"expected_truths"`
	RequiredFactPredicates []FactPredicate `json:"required_fact_predicates,omitempty"`
	Downgrade              *DowngradeHint  `json:"downgrade,omitempty"`
	MinConflictAtoms       int             `json:"min_conflict_atoms,omitempty"`
}

// PolicyPack is a versioned, loadable collection of AdmissionRules.
type PolicyPack struct {
	PackID      string          `json:"pack_id"`
	Version     string          `json:"version"`
	Description string          `json:"description,omitempty"`
	Rules       []AdmissionRule `json:"rules"`
}

// AdmissionKey uniquely identifies a rule in PolicyRegistry.
type AdmissionKey struct {
	ClaimType ClaimType
	Verdict   Verdict
}

type registeredRule struct {
	packID string
	rule   AdmissionRule
}

// PolicyRegistry stores validated, deep-cloned admission rules across built-in and external policy packs.
type PolicyRegistry struct {
	mu              sync.RWMutex
	rules           map[AdmissionKey]registeredRule
	registeredTypes map[ClaimType]struct{}
	packs           []PolicyPack
}

// NewRegistry returns an empty PolicyRegistry.
func NewRegistry() *PolicyRegistry {
	return &PolicyRegistry{
		rules:           make(map[AdmissionKey]registeredRule),
		registeredTypes: make(map[ClaimType]struct{}),
	}
}

// NewDefaultRegistry returns a PolicyRegistry pre-loaded with the embedded core.json pack.
func NewDefaultRegistry() (*PolicyRegistry, error) {
	reg := NewRegistry()
	if err := reg.LoadPackJSON(policies.CorePackJSON); err != nil {
		return nil, fmt.Errorf("load embedded core policy pack: %w", err)
	}
	return reg, nil
}

// LoadPackJSON decodes (rejecting trailing JSON tokens) and atomically registers a JSON PolicyPack.
func (r *PolicyRegistry) LoadPackJSON(raw []byte) error {
	var pack PolicyPack
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&pack); err != nil {
		return fmt.Errorf("decode policy pack JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode policy pack JSON: unexpected trailing content")
	}
	return r.RegisterPack(pack)
}

// LoadPackFile reads and atomically registers a JSON PolicyPack from disk.
func (r *PolicyRegistry) LoadPackFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return r.LoadPackJSON(raw)
}

// RegisterPack validates the entire pack atomically and deep-clones rules before mutating registry state.
func (r *PolicyRegistry) RegisterPack(pack PolicyPack) error {
	if strings.TrimSpace(pack.PackID) == "" {
		return fmt.Errorf("policy pack requires non-empty pack_id")
	}
	if len(pack.Rules) == 0 {
		return fmt.Errorf("policy pack %q contains no rules", pack.PackID)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	staged := make(map[AdmissionKey]registeredRule, len(pack.Rules))
	stagedTypes := make(map[ClaimType]struct{})
	clonedRules := make([]AdmissionRule, len(pack.Rules))

	for i, rule := range pack.Rules {
		if err := validateAdmissionRule(rule); err != nil {
			return fmt.Errorf("pack %q rules[%d] (%s/%s): %w", pack.PackID, i, rule.ClaimType, rule.Verdict, err)
		}
		key := AdmissionKey{ClaimType: rule.ClaimType, Verdict: rule.Verdict}
		if _, dup := staged[key]; dup {
			return fmt.Errorf("pack %q: duplicate rule for (%s, %s)", pack.PackID, rule.ClaimType, rule.Verdict)
		}
		if existing, exists := r.rules[key]; exists {
			return fmt.Errorf("pack %q: rule (%s, %s) already registered by pack %q", pack.PackID, rule.ClaimType, rule.Verdict, existing.packID)
		}
		cloned := cloneAdmissionRule(rule)
		staged[key] = registeredRule{packID: pack.PackID, rule: cloned}
		clonedRules[i] = cloned
		if rule.ClaimType != ClaimAny {
			stagedTypes[rule.ClaimType] = struct{}{}
		}
	}

	for k, v := range staged {
		r.rules[k] = v
	}
	for ct := range stagedTypes {
		r.registeredTypes[ct] = struct{}{}
	}
	packCopy := pack
	packCopy.Rules = clonedRules
	r.packs = append(r.packs, packCopy)
	return nil
}

func validateAdmissionRule(rule AdmissionRule) error {
	if strings.TrimSpace(string(rule.ClaimType)) == "" {
		return fmt.Errorf("empty claim_type")
	}
	if !isValidVerdict(rule.Verdict) {
		return fmt.Errorf("unknown verdict %q", rule.Verdict)
	}
	if rule.ClaimType == ClaimAny && !isWildcardFallbackVerdict(rule.Verdict) {
		return fmt.Errorf("wildcard claim_type '*' is only allowed for PARTIAL_NOT_FOUND, INCONCLUSIVE, or CONFLICT")
	}
	if rule.MinConflictAtoms < 0 {
		return fmt.Errorf("min_conflict_atoms must be >= 0, got %d", rule.MinConflictAtoms)
	}
	if rule.Downgrade != nil {
		if err := validateDowngradeHint(rule.Downgrade); err != nil {
			return fmt.Errorf("invalid downgrade: %w", err)
		}
	}
	if len(rule.RequiredPlanesCNF) == 0 {
		return fmt.Errorf("required_planes_cnf must have at least one clause")
	}
	for ci, clause := range rule.RequiredPlanesCNF {
		if len(clause) == 0 {
			return fmt.Errorf("required_planes_cnf[%d] is empty", ci)
		}
		for _, p := range clause {
			if err := ir.ValidatePlane(p); err != nil {
				return fmt.Errorf("required_planes_cnf[%d]: %w", ci, err)
			}
		}
	}
	if len(rule.AllowedStrengths) == 0 {
		return fmt.Errorf("allowed_strengths must not be empty")
	}
	for _, s := range rule.AllowedStrengths {
		if err := ir.ValidateStrength(s); err != nil {
			return err
		}
	}
	if len(rule.ExpectedTruths) == 0 {
		return fmt.Errorf("expected_truths must not be empty")
	}
	for _, tv := range rule.ExpectedTruths {
		if err := ir.ValidateTruthValue(tv); err != nil {
			return err
		}
	}
	for pi, pred := range rule.RequiredFactPredicates {
		if strings.TrimSpace(pred.Key) == "" {
			return fmt.Errorf("required_fact_predicates[%d]: empty key", pi)
		}
		if pred.RequiredPlane != "" {
			if err := ir.ValidatePlane(pred.RequiredPlane); err != nil {
				return fmt.Errorf("required_fact_predicates[%d]: %w", pi, err)
			}
		}
		if pred.OnFailDowngrade != nil {
			if err := validateDowngradeHint(pred.OnFailDowngrade); err != nil {
				return fmt.Errorf("required_fact_predicates[%d] on_fail_downgrade: %w", pi, err)
			}
		}
		switch pred.Op {
		case OpEq, OpNeq:
			if pred.Value == nil {
				return fmt.Errorf("required_fact_predicates[%d]: op %q requires non-nil value", pi, pred.Op)
			}
			if _, err := ir.NormalizeValue(pred.Value); err != nil {
				return fmt.Errorf("required_fact_predicates[%d]: invalid value: %w", pi, err)
			}
		case OpIn:
			if len(pred.Values) == 0 {
				return fmt.Errorf("required_fact_predicates[%d]: op 'in' requires non-empty values", pi)
			}
			for _, v := range pred.Values {
				if v == nil {
					return fmt.Errorf("required_fact_predicates[%d]: op 'in' forbids nil value", pi)
				}
				if _, err := ir.NormalizeValue(v); err != nil {
					return fmt.Errorf("required_fact_predicates[%d]: invalid value in set: %w", pi, err)
				}
			}
		case OpPolarity:
			if err := ir.ValidateTruthValue(pred.ExpectedPolarity); err != nil {
				return fmt.Errorf("required_fact_predicates[%d]: %w", pi, err)
			}
		case OpExists:
		default:
			return fmt.Errorf("required_fact_predicates[%d]: unknown op %q", pi, pred.Op)
		}
	}
	return nil
}

func validateDowngradeHint(h *DowngradeHint) error {
	if strings.TrimSpace(string(h.ClaimType)) == "" || h.ClaimType == ClaimAny {
		return fmt.Errorf("downgrade claim_type must be a concrete non-empty claim type, got %q", h.ClaimType)
	}
	if !isValidVerdict(h.Verdict) {
		return fmt.Errorf("unknown downgrade verdict %q", h.Verdict)
	}
	return nil
}

func isValidVerdict(v Verdict) bool {
	switch v {
	case VerdictConfirmed,
		VerdictRefuted,
		VerdictIntentOnly,
		VerdictLeadOnly,
		VerdictPartialNotFound,
		VerdictInconclusive,
		VerdictConflict:
		return true
	default:
		return false
	}
}

func isWildcardFallbackVerdict(v Verdict) bool {
	return v == VerdictPartialNotFound || v == VerdictInconclusive || v == VerdictConflict
}

// Lookup resolves (claimType, verdict) and returns a deep-cloned AdmissionRule.
// Wildcard fallback ("*", verdict) is permitted ONLY for registered claim types and fallback verdicts.
func (r *PolicyRegistry) Lookup(claimType ClaimType, verdict Verdict) (AdmissionRule, string, bool) {
	if r == nil || claimType == ClaimAny || claimType == "" {
		return AdmissionRule{}, "", false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if rr, ok := r.rules[AdmissionKey{ClaimType: claimType, Verdict: verdict}]; ok {
		return cloneAdmissionRule(rr.rule), rr.packID, true
	}
	if isWildcardFallbackVerdict(verdict) {
		if _, known := r.registeredTypes[claimType]; known {
			if rr, ok := r.rules[AdmissionKey{ClaimType: ClaimAny, Verdict: verdict}]; ok {
				return cloneAdmissionRule(rr.rule), rr.packID, true
			}
		}
	}
	return AdmissionRule{}, "", false
}

// ListRules returns deep-cloned copies of all registered rules sorted by (ClaimType, Verdict).
func (r *PolicyRegistry) ListRules() []AdmissionRule {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]AdmissionRule, 0, len(r.rules))
	for _, rr := range r.rules {
		out = append(out, cloneAdmissionRule(rr.rule))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClaimType != out[j].ClaimType {
			return out[i].ClaimType < out[j].ClaimType
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

func cloneAdmissionRule(r AdmissionRule) AdmissionRule {
	cp := r
	if r.RequiredPlanesCNF != nil {
		cp.RequiredPlanesCNF = make([][]ir.Plane, len(r.RequiredPlanesCNF))
		for i, clause := range r.RequiredPlanesCNF {
			cp.RequiredPlanesCNF[i] = append([]ir.Plane(nil), clause...)
		}
	}
	if r.AllowedStrengths != nil {
		cp.AllowedStrengths = append([]ir.Strength(nil), r.AllowedStrengths...)
	}
	if r.ExpectedTruths != nil {
		cp.ExpectedTruths = append([]ir.TruthValue(nil), r.ExpectedTruths...)
	}
	if r.Downgrade != nil {
		d := *r.Downgrade
		cp.Downgrade = &d
	}
	if r.RequiredFactPredicates != nil {
		cp.RequiredFactPredicates = make([]FactPredicate, len(r.RequiredFactPredicates))
		for i, p := range r.RequiredFactPredicates {
			pc := p
			if p.Values != nil {
				pc.Values = append([]any(nil), p.Values...)
			}
			if p.OnFailDowngrade != nil {
				d := *p.OnFailDowngrade
				pc.OnFailDowngrade = &d
			}
			cp.RequiredFactPredicates[i] = pc
		}
	}
	return cp
}
