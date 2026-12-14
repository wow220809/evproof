package verifier

import "github.com/wow220809/evproof/pkg/ir"

// ClaimType is an open extensible string identifier (recommended "<pack>.<name>").
type ClaimType string

const (
	ClaimAny                  ClaimType = "*"
	ClaimBinaryArtifact       ClaimType = "core.binary_artifact"
	ClaimStaticConfigIntent   ClaimType = "core.static_config_intent"
	ClaimEffectiveRuntimeCfg  ClaimType = "core.effective_runtime_cfg"
	ClaimSecretExposure       ClaimType = "core.secret_exposure"
	ClaimRiskAbsentSafe       ClaimType = "core.risk_absent_safe"
	ClaimPublicExploitability ClaimType = "core.public_exploitability"
	ClaimAIAssistedFinding    ClaimType = "core.ai_assisted_finding"
)

// Verdict represents the standardized outcome claimed in a ClaimBundle.
type Verdict string

const (
	VerdictConfirmed       Verdict = "CONFIRMED"
	VerdictRefuted         Verdict = "REFUTED"
	VerdictIntentOnly      Verdict = "INTENT_ONLY"
	VerdictLeadOnly        Verdict = "LEAD_ONLY"
	VerdictPartialNotFound Verdict = "PARTIAL_NOT_FOUND"
	VerdictInconclusive    Verdict = "INCONCLUSIVE"
	VerdictConflict        Verdict = "CONFLICT"
)

// Deterministic violation codes returned by G1-G6.
const (
	ErrNilDependency             = "ERR_NIL_DEPENDENCY"
	ErrEmptyCitations            = "ERR_EMPTY_CITATIONS"
	ErrMalformedDerivation       = "ERR_MALFORMED_DERIVATION"
	ErrUnknownEvidenceID         = "ERR_UNKNOWN_EVIDENCE_ID"
	ErrDigestMismatch            = "ERR_DIGEST_MISMATCH"
	ErrUncitedDerivationRef      = "ERR_UNCITED_DERIVATION_REF"
	ErrInvalidPlane              = "ERR_INVALID_PLANE"
	ErrInvalidNegativeAtom       = "ERR_INVALID_NEGATIVE_ATOM"
	ErrInvalidAtomField          = "ERR_INVALID_ATOM_FIELD"
	ErrMissingProvenance         = "ERR_MISSING_PROVENANCE"
	ErrUnsupportedClaimRule      = "ERR_UNSUPPORTED_CLAIM_RULE"
	ErrMissingRequiredPlane      = "ERR_MISSING_REQUIRED_PLANE"
	ErrStrengthInsufficient      = "ERR_STRENGTH_INSUFFICIENT"
	ErrPredicateUnmet            = "ERR_PREDICATE_UNMET"
	ErrUnclosedNegativeScope     = "ERR_UNCLOSED_NEGATIVE_SCOPE"
	ErrConflictSuppressed        = "ERR_CONFLICT_SUPPRESSED"
	ErrInsufficientConflictProof = "ERR_INSUFFICIENT_CONFLICT_PROOF"
	ErrVerdictTruthMismatch      = "ERR_VERDICT_TRUTH_MISMATCH"
	ErrUnacknowledgedGap         = "ERR_UNACKNOWLEDGED_GAP"
)

type ExprKind string

const (
	ExprFactRef ExprKind = "fact_ref"
	ExprNot     ExprKind = "not"
	ExprAnd     ExprKind = "and"
	ExprOr      ExprKind = "or"
)

// Expr is a deterministic boolean/4-valued derivation tree evaluated by the Proof Verifier.
type Expr struct {
	Kind        ExprKind `json:"kind"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	FactKey     string   `json:"fact_key,omitempty"`
	Children    []Expr   `json:"children,omitempty"`
}

// ClaimBundle is the structured conclusion submitted by an AI agent for verification.
type ClaimBundle struct {
	ClaimID          string    `json:"claim_id"`
	ClaimType        ClaimType `json:"claim_type"`
	Verdict          Verdict   `json:"verdict"`
	CitedEvidenceIDs []string  `json:"cited_evidence_ids"`
	Derivation       Expr      `json:"derivation"`
	AcknowledgedGaps []string  `json:"acknowledged_gaps,omitempty"`
	Summary          string    `json:"summary"` // Non-authoritative display prose
}

type RemediationAction string

const (
	ActionCollectPlane     RemediationAction = "COLLECT_PLANE"
	ActionDowngradeVerdict RemediationAction = "DOWNGRADE_VERDICT"
	ActionDiscloseGaps     RemediationAction = "DISCLOSE_GAPS"
	ActionFixDerivation    RemediationAction = "FIX_DERIVATION"
)

type DowngradeHint struct {
	ClaimType ClaimType `json:"claim_type"`
	Verdict   Verdict   `json:"verdict"`
}

type ProducerSuggestion struct {
	ToolName         string   `json:"tool_name"`
	DataSource       string   `json:"data_source"`
	MatchedPlane     ir.Plane `json:"matched_plane"`
	CostTier         CostTier `json:"cost_tier"`
	RequiresApproval bool     `json:"requires_approval"`
}

type Remediation struct {
	Action             RemediationAction    `json:"action"`
	MissingPlanes      []ir.Plane           `json:"missing_planes,omitempty"`
	SuggestedProducers []ProducerSuggestion `json:"suggested_producers,omitempty"`
	UnavailablePlanes  []ir.Plane           `json:"unavailable_planes,omitempty"`
	SuggestedClaim     ClaimType            `json:"suggested_claim_type,omitempty"`
	SuggestedVerdict   Verdict              `json:"suggested_verdict,omitempty"`
	MissingGapIDs      []string             `json:"missing_gap_ids,omitempty"`
}

type Violation struct {
	Gate        string       `json:"gate"`
	Code        string       `json:"code"`
	Message     string       `json:"message"`
	Remediation *Remediation `json:"remediation,omitempty"`
}

type VerificationReport struct {
	Accepted       bool          `json:"accepted"`
	PolicyPackID   string        `json:"policy_pack_id,omitempty"`
	ComputedTruth  ir.TruthValue `json:"computed_truth"`
	ObservedPlanes []ir.Plane    `json:"observed_planes"`
	Violations     []Violation   `json:"violations,omitempty"`
}
