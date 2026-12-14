package secretscan

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	evaluatorName = "evproof-secretscan/v1"
	MaxInputBytes = 64 << 20 // 64 MiB cap for both raw/compressed input and decompressed JSON
)

// Options controls ingestion defaults and safety caps.
// TargetID precedence: report.TargetID (if non-empty) > opts.TargetID > file basename / "secret-scan".
type Options struct {
	TargetID string
	Plane    ir.Plane
	MaxBytes int64
}

// ScanReport is an optional structured envelope around a finding array.
type ScanReport struct {
	TargetID         string    `json:"target_id,omitempty"`
	Plane            ir.Plane  `json:"plane,omitempty"`
	CompleteScope    bool      `json:"complete_scope,omitempty"`
	Truncated        bool      `json:"truncated,omitempty"`
	TruncationReason string    `json:"truncation_reason,omitempty"`
	Findings         []Finding `json:"findings"`
}

// Finding mirrors Syft/Betterleaks secret-scan output plus optional overlay2 layer provenance.
// SECURITY: Snippet is parsed solely for compatibility and NEVER copied into EvidenceAtoms or errors.
type Finding struct {
	ID            string        `json:"id,omitempty"`
	RuleID        string        `json:"rule_id"`
	Name          string        `json:"name,omitempty"`
	Path          string        `json:"path"`
	Line          int           `json:"line,omitempty"`
	StartOffset   int64         `json:"start_offset,omitempty"`
	EndOffset     int64         `json:"end_offset,omitempty"`
	Snippet       string        `json:"snippet,omitempty"`
	Severity      string        `json:"severity,omitempty"`
	Type          string        `json:"type,omitempty"`
	Class         string        `json:"class,omitempty"` // optional explicit override: "secret" | "lead" | "public_material"
	LayerDigest   string        `json:"layer_digest,omitempty"`
	ShadowedBy    string        `json:"shadowed_by,omitempty"`
	ContentSHA256 string        `json:"content_sha256,omitempty"`
	Datas         []FindingData `json:"datas,omitempty"`
}

type FindingData struct {
	Type               string `json:"type,omitempty"`
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`
	KeyBitLength       int    `json:"key_bit_length,omitempty"`
	Encrypted          *bool  `json:"encrypted,omitempty"`
	KeySHA256          string `json:"key_sha256,omitempty"`
	CloudKeyType       string `json:"cloud_key_type,omitempty"`
	CloudKeyProviderID string `json:"cloud_key_provider_id,omitempty"`
	PasswordLength     int    `json:"password_length,omitempty"`
	Scheme             string `json:"scheme,omitempty"`
	Host               string `json:"host,omitempty"`
}

// IngestFile reads a .json or .json.gz secret scan result file with bounded size caps
// and atomically appends canonical EvidenceAtoms into w.
func IngestFile(w ledger.Writer, filePath string, opts Options) ([]ir.EvidenceAtom, error) {
	if w == nil {
		return nil, fmt.Errorf("ledger writer must be non-nil")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if strings.TrimSpace(opts.TargetID) == "" {
		opts.TargetID = filepath.Base(filePath)
	}
	isGzip := strings.HasSuffix(strings.ToLower(filePath), ".gz")
	return IngestReader(w, f, isGzip, opts)
}

// IngestReader reads a bounded JSON or gzip-compressed JSON stream and ingests it into w.
// Both the raw compressed stream and the decompressed JSON stream are capped at MaxBytes.
func IngestReader(w ledger.Writer, r io.Reader, isGzip bool, opts Options) ([]ir.EvidenceAtom, error) {
	if w == nil {
		return nil, fmt.Errorf("ledger writer must be non-nil")
	}
	if r == nil {
		return nil, fmt.Errorf("input reader must be non-nil")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxInputBytes
	}

	// Bound the raw stream BEFORE passing to gzip.NewReader to defend against
	// unbounded FNAME/FCOMMENT headers and empty-member multistream DoS.
	rawLimited := &io.LimitedReader{R: r, N: maxBytes + 1}

	var src io.Reader = rawLimited
	var gz *gzip.Reader
	if isGzip {
		var err error
		gz, err = gzip.NewReader(rawLimited)
		if err != nil {
			if rawLimited.N <= 0 {
				return nil, fmt.Errorf("compressed secret scan input exceeds %d byte limit", maxBytes)
			}
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		gz.Multistream(false)
		src = gz
	}

	raw, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil {
		if gz != nil {
			_ = gz.Close()
		}
		if rawLimited.N <= 0 {
			return nil, fmt.Errorf("compressed secret scan input exceeds %d byte limit", maxBytes)
		}
		return nil, fmt.Errorf("read secret scan input: %w", err)
	}
	if rawLimited.N <= 0 {
		if gz != nil {
			_ = gz.Close()
		}
		return nil, fmt.Errorf("raw secret scan input exceeds %d byte limit", maxBytes)
	}
	if int64(len(raw)) > maxBytes {
		if gz != nil {
			_ = gz.Close()
		}
		return nil, fmt.Errorf("secret scan input exceeds %d byte limit", maxBytes)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return nil, fmt.Errorf("close gzip stream (corrupt trailer): %w", err)
		}
	}

	return IngestJSON(w, raw, opts)
}

// IngestJSON parses either a bare []Finding JSON array or a ScanReport JSON object,
// enforces strict offline artifact-plane boundaries and secret hygiene, validates ALL
// candidate atoms atomically, and appends them into w.
func IngestJSON(w ledger.Writer, raw []byte, opts Options) ([]ir.EvidenceAtom, error) {
	if w == nil {
		return nil, fmt.Errorf("ledger writer must be non-nil")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxInputBytes
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("secret scan JSON exceeds %d byte limit", maxBytes)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty secret scan JSON")
	}

	var report ScanReport
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&report.Findings); err != nil {
			return nil, fmt.Errorf("decode findings array: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("unexpected trailing JSON content after findings array")
		}
	case '{':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&report); err != nil {
			return nil, fmt.Errorf("decode scan report: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("unexpected trailing JSON content after scan report")
		}
		// Fail-closed: object-root ScanReport MUST explicitly include a non-null "findings" array,
		// preventing "{}" / "{\"complete_scope\":true}" / unrelated JSON from minting clean proofs.
		if report.Findings == nil {
			return nil, fmt.Errorf("fail-closed: scan report object requires an explicit non-null \"findings\" array")
		}
	default:
		return nil, fmt.Errorf("fail-closed: expected JSON array or object root for secret scan input")
	}

	if report.CompleteScope && report.Truncated {
		return nil, fmt.Errorf("fail-closed: contradictory report flags complete_scope=true and truncated=true")
	}

	explicitPlane, err := resolveExplicitArtifactPlane(report.Plane, opts.Plane)
	if err != nil {
		return nil, err
	}

	targetID := strings.TrimSpace(report.TargetID)
	if targetID == "" {
		targetID = strings.TrimSpace(opts.TargetID)
	}
	if targetID == "" {
		targetID = "secret-scan"
	}

	rawSum := sha256.Sum256(raw)
	rawSHA := hex.EncodeToString(rawSum[:])

	var candidates []ir.EvidenceAtom

	if len(report.Findings) == 0 {
		plane := explicitPlane
		if plane == "" {
			plane = ir.PlaneHostPersisted
		}
		atom, err := buildEmptySummaryAtom(targetID, plane, rawSHA, report)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, atom)
	} else {
		candidates = make([]ir.EvidenceAtom, 0, len(report.Findings))
		for i, f := range report.Findings {
			atom, err := buildFindingAtom(i, f, targetID, explicitPlane, report)
			if err != nil {
				return nil, fmt.Errorf("findings[%d]: %w", i, err)
			}
			candidates = append(candidates, atom)
		}
	}

	// All candidates validated above before mutating the append-only Ledger.
	out := make([]ir.EvidenceAtom, 0, len(candidates))
	for i, atom := range candidates {
		written, err := w.Append(atom)
		if err != nil {
			return nil, fmt.Errorf("append candidate[%d]: %w", i, err)
		}
		out = append(out, written)
	}
	return out, nil
}

func resolveExplicitArtifactPlane(reportPlane, optsPlane ir.Plane) (ir.Plane, error) {
	rp := ir.Plane(strings.TrimSpace(string(reportPlane)))
	op := ir.Plane(strings.TrimSpace(string(optsPlane)))
	if rp != "" && op != "" && rp != op {
		return "", fmt.Errorf("fail-closed: conflicting planes report.plane=%q vs opts.plane=%q", rp, op)
	}
	chosen := rp
	if chosen == "" {
		chosen = op
	}
	if chosen == "" {
		return "", nil
	}
	if err := ir.ValidatePlane(chosen); err != nil {
		return "", err
	}
	if !ir.PlaneMatches(chosen, ir.PlaneHostPersisted) && !ir.PlaneMatches(chosen, ir.PlaneContainerMerged) {
		return "", fmt.Errorf("fail-closed: static secret scan only permits offline artifact planes (host_persisted/container_merged), got %q", chosen)
	}
	return chosen, nil
}

func buildEmptySummaryAtom(targetID string, plane ir.Plane, rawSHA string, report ScanReport) (ir.EvidenceAtom, error) {
	strength := ir.StrengthInconclusive
	polarity := ir.TruthUnknown
	var gaps []ir.CoverageGap

	switch {
	case report.Truncated:
		strength = ir.StrengthTruncated
		reason := strings.TrimSpace(report.TruncationReason)
		if reason == "" {
			reason = "secret scan was truncated before full traversal completed"
		}
		gaps = append(gaps, ir.CoverageGap{
			ID:       "gap-scan-truncated",
			Code:     "SCAN_TRUNCATED",
			Scope:    targetID,
			Reason:   reason,
			Blocking: true,
		})
	case report.CompleteScope:
		strength = ir.StrengthProvenAbsent
		polarity = ir.TruthFalse
	default:
		gaps = append(gaps, ir.CoverageGap{
			ID:       "gap-unbounded-scan-scope",
			Code:     "UNBOUNDED_SCAN_SCOPE",
			Scope:    targetID,
			Reason:   "empty findings without explicit complete_scope attestation cannot prove absence of secrets",
			Blocking: true,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    plane,
		Strength: strength,
		Subject: ir.Subject{
			TargetID:  targetID,
			Component: "secret",
		},
		Provenance: ir.Provenance{
			Path:          "/",
			ContentSHA256: rawSHA,
			Evaluator:     evaluatorName,
		},
		Facts: []ir.Fact{
			{Key: "secret.detected", Value: false, Polarity: polarity},
		},
		CoverageGaps: gaps,
	}
	if err := ir.ValidateAtomFields(atom); err != nil {
		return ir.EvidenceAtom{}, err
	}
	return atom, nil
}

func buildFindingAtom(idx int, f Finding, targetID string, explicitPlane ir.Plane, report ScanReport) (ir.EvidenceAtom, error) {
	ruleID := strings.TrimSpace(f.RuleID)
	if ruleID == "" {
		return ir.EvidenceAtom{}, fmt.Errorf("empty rule_id")
	}
	if strings.TrimSpace(f.Path) == "" {
		return ir.EvidenceAtom{}, fmt.Errorf("empty path")
	}
	if f.Line < 0 {
		return ir.EvidenceAtom{}, fmt.Errorf("invalid negative line %d", f.Line)
	}
	if f.StartOffset < 0 || f.EndOffset < f.StartOffset {
		return ir.EvidenceAtom{}, fmt.Errorf("invalid byte offsets [%d, %d)", f.StartOffset, f.EndOffset)
	}

	layerDigest := strings.TrimSpace(f.LayerDigest)
	shadowedBy := strings.TrimSpace(f.ShadowedBy)
	if shadowedBy != "" && layerDigest == "" {
		return ir.EvidenceAtom{}, fmt.Errorf("fail-closed: shadowed_by requires non-empty layer_digest")
	}
	if shadowedBy != "" && shadowedBy == layerDigest {
		return ir.EvidenceAtom{}, fmt.Errorf("fail-closed: shadowed_by %q cannot equal layer_digest (self-shadowing)", shadowedBy)
	}

	plane := explicitPlane
	if layerDigest != "" {
		if plane != "" && !ir.PlaneMatches(plane, ir.PlaneContainerMerged) {
			return ir.EvidenceAtom{}, fmt.Errorf("fail-closed: layer_digest requires container_merged plane, got %q", plane)
		}
		if plane == "" {
			plane = ir.PlaneContainerMerged
		}
	} else if plane == "" {
		plane = ir.PlaneHostPersisted
	}

	cleanPath := normalizeArtifactPath(f.Path)
	secretClass, detectedPolarity, err := classifySecretClass(f, ruleID)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	secretCtx, expectedInfra, anomalous := classifyPathContext(cleanPath)

	var byteRange *[2]int64
	if f.EndOffset > f.StartOffset {
		br := [2]int64{f.StartOffset, f.EndOffset}
		byteRange = &br
	}

	contentSHA, err := deriveContentSHA256(f, ruleID, cleanPath, layerDigest, shadowedBy)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	facts := []ir.Fact{
		{
			Key:           "secret.detected",
			Value:         detectedPolarity == ir.TruthTrue,
			Polarity:      detectedPolarity,
			OverrideChain: []string{fmt.Sprintf("%s:%d", cleanPath, f.Line)},
		},
		{
			Key:      "secret.class",
			Value:    secretClass,
			Polarity: ir.TruthTrue,
		},
		{
			Key:      "secret.rule_id",
			Value:    ruleID,
			Polarity: ir.TruthTrue,
		},
		{
			Key:      "secret.context",
			Value:    secretCtx,
			Polarity: ir.TruthTrue,
		},
		{
			Key:      "secret.expected_infrastructure",
			Value:    expectedInfra,
			Polarity: boolToTruth(expectedInfra),
		},
		{
			Key:      "secret.anomalous_leak",
			Value:    anomalous && secretClass == "secret",
			Polarity: boolToTruth(anomalous && secretClass == "secret"),
		},
	}

	var gaps []ir.CoverageGap
	var unknowns []ir.SymbolicUnknown

	// Overlay2 facts emitted ONLY when layer_digest is present.
	if layerDigest != "" {
		isShadowed := shadowedBy != ""
		facts = append(facts,
			ir.Fact{
				Key:      "overlay2.active_in_merged_view",
				Value:    !isShadowed,
				Polarity: boolToTruth(!isShadowed),
			},
			ir.Fact{
				Key:      "overlay2.residual_in_lower_layer",
				Value:    isShadowed,
				Polarity: boolToTruth(isShadowed),
			},
		)
	}

	// Private key passphrase metadata (symmetric TRUE/FALSE, or UNKNOWN if absent/conflicting).
	if strings.EqualFold(strings.TrimSpace(f.Type), "PRIVATE_KEY") {
		encState, encFound, encConflict := resolveEncryptedState(f.Datas)
		switch {
		case encConflict:
			facts = append(facts, ir.Fact{
				Key:      "secret.private_key.passphrase_protected",
				Polarity: ir.TruthUnknown,
			})
			unknowns = append(unknowns, ir.SymbolicUnknown{
				ID:            fmt.Sprintf("unk-enc-conflict-%d", idx),
				Symbol:        cleanPath,
				Reason:        "conflicting encrypted metadata entries in private key finding",
				RequiredPlane: plane,
				AffectsKeys:   []string{"secret.private_key.passphrase_protected"},
				Blocking:      true,
			})
		case encFound:
			facts = append(facts, ir.Fact{
				Key:      "secret.private_key.passphrase_protected",
				Value:    encState,
				Polarity: boolToTruth(encState),
			})
		default:
			unknowns = append(unknowns, ir.SymbolicUnknown{
				ID:            fmt.Sprintf("unk-enc-%d", idx),
				Symbol:        cleanPath,
				Reason:        "private key passphrase protection not collected by scanner",
				RequiredPlane: plane,
				AffectsKeys:   []string{"secret.private_key.passphrase_protected"},
				Blocking:      true,
			})
		}
	}

	// Static scan cannot prove live credential validity -> scoped SymbolicUnknown on secret.validation.active.
	if secretClass == "secret" || secretClass == "lead" {
		unknowns = append(unknowns, ir.SymbolicUnknown{
			ID:            fmt.Sprintf("unk-liveness-%d", idx),
			Symbol:        ruleID,
			Reason:        "static_scan_cannot_verify_live_credential",
			RequiredPlane: "control_plane.cloud_iam",
			AffectsKeys:   []string{"secret.validation.active"},
			Blocking:      true,
		})
	}

	if secretCtx == "test_or_example" {
		unknowns = append(unknowns, ir.SymbolicUnknown{
			ID:            fmt.Sprintf("unk-test-context-%d", idx),
			Symbol:        cleanPath,
			Reason:        "finding located in test or example path; runtime production impact unverified",
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   []string{"secret.production_impact"},
			Blocking:      true,
		})
	}

	if report.Truncated {
		reason := strings.TrimSpace(report.TruncationReason)
		if reason == "" {
			reason = "secret scan was truncated; additional findings may exist outside inspected scope"
		}
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-scan-truncated",
			Code:        "SCAN_TRUNCATED",
			Scope:       targetID,
			Reason:      reason,
			AffectsKeys: []string{"secret.scan.complete"},
			Blocking:    true,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    plane,
		Strength: ir.StrengthProvenPresent,
		Subject: ir.Subject{
			TargetID:  targetID,
			Component: "secret",
		},
		Provenance: ir.Provenance{
			LayerDigest:   layerDigest,
			Path:          cleanPath,
			ByteRange:     byteRange,
			ContentSHA256: contentSHA,
			Evaluator:     evaluatorName,
		},
		Facts:            facts,
		CoverageGaps:     gaps,
		SymbolicUnknowns: unknowns,
	}
	if err := ir.ValidateAtomFields(atom); err != nil {
		return ir.EvidenceAtom{}, err
	}
	return atom, nil
}

func normalizeArtifactPath(p string) string {
	trimmed := strings.TrimSpace(p)
	return path.Clean("/" + strings.TrimLeft(trimmed, "/"))
}

func classifySecretClass(f Finding, ruleID string) (class string, detected ir.TruthValue, err error) {
	typ := strings.ToUpper(strings.TrimSpace(f.Type))
	explicit := strings.ToLower(strings.TrimSpace(f.Class))

	switch explicit {
	case "", "secret", "lead", "public_material":
	default:
		return "", ir.TruthUnknown, fmt.Errorf("fail-closed: unsupported explicit finding class %q", f.Class)
	}

	isPublicMaterial := typ == "PUBLIC_KEY" || typ == "CERTIFICATE"
	if isPublicMaterial {
		if explicit == "secret" {
			return "", ir.TruthUnknown, fmt.Errorf("fail-closed: cannot escalate %s to class \"secret\"", typ)
		}
		if explicit == "lead" {
			return "lead", ir.TruthTrue, nil
		}
		return "public_material", ir.TruthFalse, nil
	}

	if typ == "PRIVATE_KEY" && explicit == "public_material" {
		return "", ir.TruthUnknown, fmt.Errorf("fail-closed: cannot downgrade PRIVATE_KEY to class \"public_material\"")
	}

	if explicit == "public_material" {
		return "public_material", ir.TruthFalse, nil
	}
	if explicit == "lead" {
		return "lead", ir.TruthTrue, nil
	}
	if explicit == "secret" {
		return "secret", ir.TruthTrue, nil
	}

	if isLeadFinding(f, ruleID) {
		return "lead", ir.TruthTrue, nil
	}
	return "secret", ir.TruthTrue, nil
}

func isLeadFinding(f Finding, ruleID string) bool {
	for _, d := range f.Datas {
		switch strings.ToLower(strings.TrimSpace(d.CloudKeyType)) {
		case "access_key_id", "app_key", "client_id", "corp_id", "account_id", "public_identifier", "lead":
			return true
		}
	}
	lowerRule := strings.ToLower(ruleID)
	leadSuffixes := []string{"access-key-id", "access_key_id", "app-key", "app_key", "corp-id", "corp_id", "client-id", "client_id", "account-id", "account_id"}
	for _, suf := range leadSuffixes {
		if strings.HasSuffix(lowerRule, suf) {
			return true
		}
	}
	return false
}

func classifyPathContext(cleanPath string) (ctx string, expectedInfra bool, anomalous bool) {
	dir := path.Dir(cleanPath)
	base := path.Base(cleanPath)
	if dir == "/etc/ssh" && strings.HasPrefix(base, "ssh_host_") && strings.HasSuffix(base, "_key") {
		return "expected_infrastructure", true, false
	}
	if strings.HasPrefix(cleanPath, "/etc/pki/tls/private/") {
		return "expected_infrastructure", true, false
	}
	lower := strings.ToLower(cleanPath)
	if strings.HasSuffix(lower, "_test.go") ||
		strings.Contains(lower, "/testdata/") ||
		strings.Contains(lower, "/fixtures/") ||
		strings.Contains(lower, "/examples/") {
		return "test_or_example", false, false
	}
	return "application_or_user", false, true
}

func resolveEncryptedState(datas []FindingData) (val bool, found bool, conflict bool) {
	for _, d := range datas {
		if d.Encrypted == nil {
			continue
		}
		if !found {
			val = *d.Encrypted
			found = true
		} else if val != *d.Encrypted {
			return false, true, true
		}
	}
	return val, found, false
}

func deriveContentSHA256(f Finding, ruleID, cleanPath, layerDigest, shadowedBy string) (string, error) {
	if s := strings.TrimSpace(f.ContentSHA256); s != "" {
		return s, nil
	}
	for _, d := range f.Datas {
		if s := strings.TrimSpace(d.KeySHA256); s != "" {
			return s, nil
		}
	}
	meta, err := json.Marshal([]any{
		ruleID,
		cleanPath,
		f.Line,
		f.StartOffset,
		f.EndOffset,
		layerDigest,
		shadowedBy,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(meta)
	return hex.EncodeToString(sum[:]), nil
}

func boolToTruth(b bool) ir.TruthValue {
	if b {
		return ir.TruthTrue
	}
	return ir.TruthFalse
}
