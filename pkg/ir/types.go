package ir

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors returned by ValidateAtomFields for deterministic gate classification.
var (
	ErrInvalidPlane        = errors.New("invalid plane")
	ErrInvalidNegativeAtom = errors.New("invalid proven_absent atom")
	ErrMissingProvenance   = errors.New("missing provenance")
	ErrInvalidAtomField    = errors.New("invalid atom field")
)

// Plane identifies an orthogonal observation plane and supports dotted sub-plane
// refinement (e.g. "control_plane.gateway", "control_plane.cloud_iam").
type Plane string

const (
	PlaneHostPersisted   Plane = "host_persisted"
	PlaneContainerMerged Plane = "container_merged"
	PlaneHostRuntime     Plane = "host_runtime"
	PlaneControlPlane    Plane = "control_plane"
	PlaneNetworkLive     Plane = "network_live"
)

var canonicalRootPlanes = map[string]struct{}{
	string(PlaneHostPersisted):   {},
	string(PlaneContainerMerged): {},
	string(PlaneHostRuntime):     {},
	string(PlaneControlPlane):    {},
	string(PlaneNetworkLive):     {},
}

// ValidatePlane enforces strict root-plane and dotted-segment syntax (fail-closed).
func ValidatePlane(p Plane) error {
	s := string(p)
	if s == "" {
		return fmt.Errorf("%w: empty plane", ErrInvalidPlane)
	}
	parts := strings.Split(s, ".")
	if _, ok := canonicalRootPlanes[parts[0]]; !ok {
		return fmt.Errorf("%w: unknown root plane %q in %q", ErrInvalidPlane, parts[0], s)
	}
	for _, seg := range parts {
		if seg == "" {
			return fmt.Errorf("%w: empty segment in plane %q", ErrInvalidPlane, s)
		}
		for i, r := range seg {
			isLower := r >= 'a' && r <= 'z'
			isDigit := r >= '0' && r <= '9'
			isUnder := r == '_'
			if (i == 0 && !isLower) || (!isLower && !isDigit && !isUnder) {
				return fmt.Errorf("%w: invalid segment %q in plane %q", ErrInvalidPlane, seg, s)
			}
		}
	}
	return nil
}

// PlaneMatches checks whether an observed plane satisfies a required plane using
// exact or dot-boundary prefix matching.
func PlaneMatches(observed, required Plane) bool {
	if observed == required {
		return true
	}
	return strings.HasPrefix(string(observed), string(required)+".")
}

// Strength describes the evidentiary strength of an EvidenceAtom.
type Strength string

const (
	StrengthProvenPresent      Strength = "proven_present"
	StrengthProvenAbsent       Strength = "proven_absent"
	StrengthConfiguredIntent   Strength = "configured_intent_only"
	StrengthObservedRawExcerpt Strength = "observed_raw_excerpt"
	StrengthInconclusive       Strength = "inconclusive"
	StrengthNotCollected       Strength = "not_collected"
	StrengthTruncated          Strength = "truncated"
)

// ValidateStrength checks that s is one of the canonical Strength values.
func ValidateStrength(s Strength) error {
	switch s {
	case StrengthProvenPresent,
		StrengthProvenAbsent,
		StrengthConfiguredIntent,
		StrengthObservedRawExcerpt,
		StrengthInconclusive,
		StrengthNotCollected,
		StrengthTruncated:
		return nil
	default:
		return fmt.Errorf("%w: unknown strength %q", ErrInvalidAtomField, s)
	}
}

// TruthValue is the 4-valued epistemic truth domain (Belnap-inspired, conflict-dominant).
type TruthValue string

const (
	TruthTrue     TruthValue = "TRUE"
	TruthFalse    TruthValue = "FALSE"
	TruthUnknown  TruthValue = "UNKNOWN"
	TruthConflict TruthValue = "CONFLICT"
)

// ValidateTruthValue checks that tv is one of the 4 canonical TruthValue values.
func ValidateTruthValue(tv TruthValue) error {
	switch tv {
	case TruthTrue, TruthFalse, TruthUnknown, TruthConflict:
		return nil
	default:
		return fmt.Errorf("%w: unknown truth value %q", ErrInvalidAtomField, tv)
	}
}

// Subject identifies the target asset inspected by an evaluator.
type Subject struct {
	TargetID    string `json:"target_id"`
	ContainerID string `json:"container_id,omitempty"`
	Component   string `json:"component"`
}

// Provenance cryptographically and spatially anchors an EvidenceAtom.
type Provenance struct {
	LayerDigest   string    `json:"layer_digest,omitempty"`
	Path          string    `json:"path"`
	ByteRange     *[2]int64 `json:"byte_range,omitempty"`
	ContentSHA256 string    `json:"content_sha256"`
	Evaluator     string    `json:"evaluator"`
	CollectedAt   time.Time `json:"collected_at"`
}

// CoverageGap records truncation, permission errors, or external mount masking.
type CoverageGap struct {
	ID          string   `json:"id"`
	Code        string   `json:"code"`
	Scope       string   `json:"scope"`
	Reason      string   `json:"reason"`
	AffectsKeys []string `json:"affects_keys,omitempty"`
	Blocking    bool     `json:"blocking"`
}

// SymbolicUnknown records dynamic or external factors undecidable on the current plane.
type SymbolicUnknown struct {
	ID            string   `json:"id"`
	Symbol        string   `json:"symbol"`
	Reason        string   `json:"reason"`
	RequiredPlane Plane    `json:"required_plane"`
	AffectsKeys   []string `json:"affects_keys,omitempty"`
	Blocking      bool     `json:"blocking"`
}

// Fact is a deterministic typed assertion produced by a Layer 1 evaluator.
type Fact struct {
	Key           string     `json:"key"`
	Value         any        `json:"value,omitempty"`
	Polarity      TruthValue `json:"polarity"`
	OverrideChain []string   `json:"override_chain,omitempty"`
}

// EvidenceAtom is the immutable, content-addressed unit stored in the Ledger.
type EvidenceAtom struct {
	ID               string            `json:"evidence_id"`
	Digest           string            `json:"digest"`
	Signature        string            `json:"signature,omitempty"`
	Plane            Plane             `json:"plane"`
	Strength         Strength          `json:"strength"`
	Subject          Subject           `json:"subject"`
	Provenance       Provenance        `json:"provenance"`
	Facts            []Fact            `json:"facts"`
	CoverageGaps     []CoverageGap     `json:"coverage_gaps,omitempty"`
	SymbolicUnknowns []SymbolicUnknown `json:"symbolic_unknowns,omitempty"`
}

// HasBlockingGap reports whether a has any blocking CoverageGap or SymbolicUnknown
// affecting factKey (an empty factKey matches any blocking gap/unknown on the atom).
func (a EvidenceAtom) HasBlockingGap(factKey string) bool {
	for _, g := range a.CoverageGaps {
		if g.Blocking && affects(g.AffectsKeys, factKey) {
			return true
		}
	}
	return a.HasBlockingSymbolicUnknown(factKey)
}

// HasBlockingSymbolicUnknown reports whether a has any blocking SymbolicUnknown
// affecting factKey.
func (a EvidenceAtom) HasBlockingSymbolicUnknown(factKey string) bool {
	for _, u := range a.SymbolicUnknowns {
		if u.Blocking && affects(u.AffectsKeys, factKey) {
			return true
		}
	}
	return false
}

// FindFact returns the fact with the given key if present.
func (a EvidenceAtom) FindFact(key string) (Fact, bool) {
	for _, f := range a.Facts {
		if f.Key == key {
			return f, true
		}
	}
	return Fact{}, false
}

func affects(keys []string, target string) bool {
	if len(keys) == 0 || target == "" {
		return true
	}
	for _, k := range keys {
		if k == target {
			return true
		}
	}
	return false
}

// ValidateAtomFields checks internal structural and epistemic invariants on an EvidenceAtom.
func ValidateAtomFields(a EvidenceAtom) error {
	if err := ValidatePlane(a.Plane); err != nil {
		return err
	}
	if err := ValidateStrength(a.Strength); err != nil {
		return err
	}
	if strings.TrimSpace(a.Provenance.ContentSHA256) == "" {
		return fmt.Errorf("%w: provenance.content_sha256 is empty", ErrMissingProvenance)
	}
	if strings.TrimSpace(a.Provenance.Evaluator) == "" {
		return fmt.Errorf("%w: provenance.evaluator is empty", ErrMissingProvenance)
	}
	if a.Provenance.ByteRange != nil {
		if a.Provenance.ByteRange[0] < 0 || a.Provenance.ByteRange[0] > a.Provenance.ByteRange[1] {
			return fmt.Errorf("%w: invalid provenance.byte_range [%d, %d)", ErrInvalidAtomField, a.Provenance.ByteRange[0], a.Provenance.ByteRange[1])
		}
	}
	seenFacts := make(map[string]struct{}, len(a.Facts))
	for i, f := range a.Facts {
		if strings.TrimSpace(f.Key) == "" {
			return fmt.Errorf("%w: facts[%d] has empty key", ErrInvalidAtomField, i)
		}
		if _, dup := seenFacts[f.Key]; dup {
			return fmt.Errorf("%w: facts[%d] duplicates key %q", ErrInvalidAtomField, i, f.Key)
		}
		seenFacts[f.Key] = struct{}{}
		if err := ValidateTruthValue(f.Polarity); err != nil {
			return fmt.Errorf("facts[%d] (%s): %w", i, f.Key, err)
		}
	}
	for i, g := range a.CoverageGaps {
		if strings.TrimSpace(g.ID) == "" {
			return fmt.Errorf("%w: coverage_gaps[%d] has empty id", ErrInvalidAtomField, i)
		}
	}
	for i, u := range a.SymbolicUnknowns {
		if strings.TrimSpace(u.ID) == "" {
			return fmt.Errorf("%w: symbolic_unknowns[%d] has empty id", ErrInvalidAtomField, i)
		}
		if err := ValidatePlane(u.RequiredPlane); err != nil {
			return fmt.Errorf("symbolic_unknowns[%d] (%s): %w", i, u.ID, err)
		}
	}
	if a.Strength == StrengthProvenAbsent && a.HasBlockingGap("") {
		return fmt.Errorf("%w: proven_absent atom cannot carry blocking coverage gaps or symbolic unknowns", ErrInvalidNegativeAtom)
	}
	return nil
}

// CloneAtom returns a full deep copy of a so caller mutations cannot leak across trust boundaries.
func CloneAtom(a EvidenceAtom) EvidenceAtom {
	cp := a
	if a.Provenance.ByteRange != nil {
		r := *a.Provenance.ByteRange
		cp.Provenance.ByteRange = &r
	}
	if a.Facts != nil {
		cp.Facts = make([]Fact, len(a.Facts))
		for i, f := range a.Facts {
			cf := f
			cf.Value = cloneValue(f.Value)
			if f.OverrideChain != nil {
				cf.OverrideChain = append([]string(nil), f.OverrideChain...)
			}
			cp.Facts[i] = cf
		}
	}
	if a.CoverageGaps != nil {
		cp.CoverageGaps = make([]CoverageGap, len(a.CoverageGaps))
		for i, g := range a.CoverageGaps {
			cg := g
			if g.AffectsKeys != nil {
				cg.AffectsKeys = append([]string(nil), g.AffectsKeys...)
			}
			cp.CoverageGaps[i] = cg
		}
	}
	if a.SymbolicUnknowns != nil {
		cp.SymbolicUnknowns = make([]SymbolicUnknown, len(a.SymbolicUnknowns))
		for i, u := range a.SymbolicUnknowns {
			cu := u
			if u.AffectsKeys != nil {
				cu.AffectsKeys = append([]string(nil), u.AffectsKeys...)
			}
			cp.SymbolicUnknowns[i] = cu
		}
	}
	return cp
}

func cloneValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = cloneValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = cloneValue(val)
		}
		return out
	case []string:
		return append([]string(nil), tv...)
	default:
		return v
	}
}
