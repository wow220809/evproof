package ir

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

const (
	// minInt64Float and maxInt64FloatBound bound float64 values that can be
	// losslessly converted to int64 (-2^63 <= f < 2^63).
	minInt64Float      = -9223372036854775808.0
	maxInt64FloatBound = 9223372036854775808.0
)

// NormalizeValue converts Go and JSON-decoded values into a canonical scalar/container
// representation so integral numbers compare and hash identically across JSON round-trips.
func NormalizeValue(v any) (any, error) {
	switch tv := v.(type) {
	case nil, bool, string:
		return tv, nil
	case int:
		return int64(tv), nil
	case int8:
		return int64(tv), nil
	case int16:
		return int64(tv), nil
	case int32:
		return int64(tv), nil
	case int64:
		return tv, nil
	case uint:
		if uint64(tv) > math.MaxInt64 {
			return nil, fmt.Errorf("uint value %d overflows int64", tv)
		}
		return int64(tv), nil
	case uint8:
		return int64(tv), nil
	case uint16:
		return int64(tv), nil
	case uint32:
		return int64(tv), nil
	case uint64:
		if tv > math.MaxInt64 {
			return nil, fmt.Errorf("uint64 value %d overflows int64", tv)
		}
		return int64(tv), nil
	case float32:
		return normalizeFloat(float64(tv))
	case float64:
		return normalizeFloat(tv)
	case json.Number:
		if i, err := tv.Int64(); err == nil {
			return i, nil
		}
		f, err := tv.Float64()
		if err != nil {
			return nil, fmt.Errorf("invalid json.Number %q: %w", tv, err)
		}
		return normalizeFloat(f)
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out, nil
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			nv, err := NormalizeValue(elem)
			if err != nil {
				return nil, err
			}
			out[i] = nv
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			nv, err := NormalizeValue(val)
			if err != nil {
				return nil, err
			}
			out[k] = nv
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value type %T", v)
	}
}

func normalizeFloat(f float64) (any, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("non-finite float value %v not permitted", f)
	}
	if f >= minInt64Float && f < maxInt64FloatBound && math.Trunc(f) == f {
		return int64(f), nil
	}
	return f, nil
}

// ValuesEqual compares two normalized Fact/Predicate values deterministically.
func ValuesEqual(a, b any) (bool, error) {
	na, err := NormalizeValue(a)
	if err != nil {
		return false, err
	}
	nb, err := NormalizeValue(b)
	if err != nil {
		return false, err
	}
	ba, err := encodeCanonicalValue(na)
	if err != nil {
		return false, err
	}
	bb, err := encodeCanonicalValue(nb)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ba, bb), nil
}

// NormalizeAtom returns a deep-copied atom with CollectedAt normalized to UTC,
// Fact.Values normalized, and empty optional slices normalized to nil.
func NormalizeAtom(a EvidenceAtom) (EvidenceAtom, error) {
	cp := CloneAtom(a)
	if !cp.Provenance.CollectedAt.IsZero() {
		cp.Provenance.CollectedAt = cp.Provenance.CollectedAt.UTC()
	}
	if len(cp.Facts) == 0 {
		cp.Facts = nil
	} else {
		for i := range cp.Facts {
			nv, err := NormalizeValue(cp.Facts[i].Value)
			if err != nil {
				return EvidenceAtom{}, fmt.Errorf("facts[%d] (%s): %w", i, cp.Facts[i].Key, err)
			}
			cp.Facts[i].Value = nv
			if len(cp.Facts[i].OverrideChain) == 0 {
				cp.Facts[i].OverrideChain = nil
			}
		}
	}
	if len(cp.CoverageGaps) == 0 {
		cp.CoverageGaps = nil
	} else {
		for i := range cp.CoverageGaps {
			if len(cp.CoverageGaps[i].AffectsKeys) == 0 {
				cp.CoverageGaps[i].AffectsKeys = nil
			}
		}
	}
	if len(cp.SymbolicUnknowns) == 0 {
		cp.SymbolicUnknowns = nil
	} else {
		for i := range cp.SymbolicUnknowns {
			if len(cp.SymbolicUnknowns[i].AffectsKeys) == 0 {
				cp.SymbolicUnknowns[i].AffectsKeys = nil
			}
		}
	}
	return cp, nil
}

// CanonicalBytes serializes the immutable content of an EvidenceAtom (excluding ID,
// Digest, and Signature) into deterministic canonical JSON bytes.
func CanonicalBytes(a EvidenceAtom) ([]byte, error) {
	na, err := NormalizeAtom(a)
	if err != nil {
		return nil, err
	}
	root := map[string]any{
		"plane":    string(na.Plane),
		"strength": string(na.Strength),
		"subject":  subjectMap(na.Subject),
		"provenance": provenanceMap(na.Provenance),
	}
	if len(na.Facts) > 0 {
		facts := make([]any, len(na.Facts))
		for i, f := range na.Facts {
			fm := map[string]any{
				"key":      f.Key,
				"polarity": string(f.Polarity),
			}
			if f.Value != nil {
				fm["value"] = f.Value
			}
			if len(f.OverrideChain) > 0 {
				oc := make([]any, len(f.OverrideChain))
				for j, s := range f.OverrideChain {
					oc[j] = s
				}
				fm["override_chain"] = oc
			}
			facts[i] = fm
		}
		root["facts"] = facts
	}
	if len(na.CoverageGaps) > 0 {
		gaps := make([]any, len(na.CoverageGaps))
		for i, g := range na.CoverageGaps {
			gm := map[string]any{
				"id":       g.ID,
				"code":     g.Code,
				"scope":    g.Scope,
				"reason":   g.Reason,
				"blocking": g.Blocking,
			}
			if len(g.AffectsKeys) > 0 {
				ak := make([]any, len(g.AffectsKeys))
				for j, s := range g.AffectsKeys {
					ak[j] = s
				}
				gm["affects_keys"] = ak
			}
			gaps[i] = gm
		}
		root["coverage_gaps"] = gaps
	}
	if len(na.SymbolicUnknowns) > 0 {
		unks := make([]any, len(na.SymbolicUnknowns))
		for i, u := range na.SymbolicUnknowns {
			um := map[string]any{
				"id":             u.ID,
				"symbol":         u.Symbol,
				"reason":         u.Reason,
				"required_plane": string(u.RequiredPlane),
				"blocking":       u.Blocking,
			}
			if len(u.AffectsKeys) > 0 {
				ak := make([]any, len(u.AffectsKeys))
				for j, s := range u.AffectsKeys {
					ak[j] = s
				}
				um["affects_keys"] = ak
			}
			unks[i] = um
		}
		root["symbolic_unknowns"] = unks
	}
	return encodeCanonicalValue(root)
}

func subjectMap(s Subject) map[string]any {
	m := map[string]any{
		"target_id": s.TargetID,
		"component": s.Component,
	}
	if s.ContainerID != "" {
		m["container_id"] = s.ContainerID
	}
	return m
}

func provenanceMap(p Provenance) map[string]any {
	m := map[string]any{
		"path":           p.Path,
		"content_sha256": p.ContentSHA256,
		"evaluator":      p.Evaluator,
	}
	if p.LayerDigest != "" {
		m["layer_digest"] = p.LayerDigest
	}
	if p.ByteRange != nil {
		m["byte_range"] = []any{p.ByteRange[0], p.ByteRange[1]}
	}
	if !p.CollectedAt.IsZero() {
		m["collected_at"] = p.CollectedAt.UTC().Format(time.RFC3339Nano)
	}
	return m
}

func encodeCanonicalValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch tv := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if tv {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int64:
		buf.WriteString(strconv.FormatInt(tv, 10))
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return fmt.Errorf("non-finite float %v", tv)
		}
		buf.WriteString(strconv.FormatFloat(tv, 'g', -1, 64))
	case string:
		b, err := json.Marshal(tv)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range tv {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, tv[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("cannot canonically encode %T", v)
	}
	return nil
}

// ComputeDigest returns the full lowercase hex SHA-256 of CanonicalBytes(a).
func ComputeDigest(a EvidenceAtom) (string, error) {
	raw, err := CanonicalBytes(a)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// DeriveEvidenceID derives the content-addressed ID ("ev_" + first 32 hex chars of digest).
func DeriveEvidenceID(digest string) string {
	if len(digest) >= 32 {
		return "ev_" + digest[:32]
	}
	return "ev_" + digest
}

// ComputeHMAC computes the optional session-scoped HMAC-SHA256 over CanonicalBytes(a).
func ComputeHMAC(a EvidenceAtom, key []byte) (string, error) {
	if len(key) == 0 {
		return "", nil
	}
	raw, err := CanonicalBytes(a)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyHMAC validates a.Signature against key using constant-time comparison.
func VerifyHMAC(a EvidenceAtom, key []byte) error {
	if len(key) == 0 {
		return nil
	}
	expected, err := ComputeHMAC(a, key)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(a.Signature), []byte(expected)) {
		return fmt.Errorf("hmac signature mismatch")
	}
	return nil
}
