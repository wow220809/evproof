package snapshotfs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	dirEvaluatorName  = "evproof-snapshotfs-dir/v1"
	globEvaluatorName = "evproof-snapshotfs-glob/v1"
)

type dirProvenanceEntry struct {
	Name       string `json:"name"`
	IsDir      bool   `json:"is_dir"`
	Size       int64  `json:"size"`
	IsSymlink  bool   `json:"is_symlink,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

type dirProvenancePayload struct {
	Kind    string               `json:"kind"`
	Path    string               `json:"path"`
	Total   int                  `json:"total"`
	Entries []dirProvenanceEntry `json:"entries"`
}

type globProvenancePayload struct {
	Kind    string   `json:"kind"`
	Pattern string   `json:"pattern"`
	Total   int      `json:"total"`
	Matches []string `json:"matches"`
}

// ObserveDirListing lists entries under virtualPath on sfs with bounded pagination,
// computes a canonical JSON-framed SHA-256 provenance anchor over the full sorted
// directory listing, and records an observed_raw_excerpt EvidenceAtom in w.
func ObserveDirListing(w ledger.Writer, sfs SnapshotFS, virtualPath string, offset, maxEntries int) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	if offset < 0 {
		return ir.EvidenceAtom{}, fmt.Errorf("offset must be >= 0, got %d", offset)
	}
	if maxEntries < 1 {
		return ir.EvidenceAtom{}, fmt.Errorf("maxEntries must be >= 1, got %d", maxEntries)
	}

	cleanPath, err := ValidateVirtualPath(virtualPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	rawEntries, err := sfs.ListDir(cleanPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	entries := make([]DirEntry, len(rawEntries))
	copy(entries, rawEntries)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		if entries[i].IsDir != entries[j].IsDir {
			return !entries[i].IsDir && entries[j].IsDir
		}
		if entries[i].IsSymlink != entries[j].IsSymlink {
			return !entries[i].IsSymlink && entries[j].IsSymlink
		}
		if entries[i].LinkTarget != entries[j].LinkTarget {
			return entries[i].LinkTarget < entries[j].LinkTarget
		}
		return entries[i].Size < entries[j].Size
	})

	provEntries := make([]dirProvenanceEntry, len(entries))
	for i, e := range entries {
		provEntries[i] = dirProvenanceEntry{
			Name:       e.Name,
			IsDir:      e.IsDir,
			Size:       e.Size,
			IsSymlink:  e.IsSymlink,
			LinkTarget: e.LinkTarget,
		}
	}
	provBytes, err := json.Marshal(dirProvenancePayload{
		Kind:    "dir",
		Path:    cleanPath,
		Total:   len(entries),
		Entries: provEntries,
	})
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("marshal dir provenance payload: %w", err)
	}
	sum := sha256.Sum256(provBytes)
	shaHex := hex.EncodeToString(sum[:])

	total := len(entries)
	var selected []DirEntry
	if total > 0 && offset < total {
		remaining := total - offset
		take := maxEntries
		if take > remaining {
			take = remaining
		}
		selected = entries[offset : offset+take]
	}
	// Truly empty directories (total == 0) are never truncated, matching ObserveRawExcerpt.
	truncated := total > 0 && (offset > 0 || offset+len(selected) < total)

	entriesVal := make([]any, len(selected))
	for i, e := range selected {
		m := map[string]any{
			"name":   e.Name,
			"is_dir": e.IsDir,
			"size":   e.Size,
		}
		if e.IsSymlink {
			m["is_symlink"] = true
			m["link_target"] = e.LinkTarget
		}
		entriesVal[i] = m
	}

	observed := len(selected) > 0
	observedPol := ir.TruthTrue
	if !observed {
		if truncated {
			observedPol = ir.TruthUnknown
		} else {
			observedPol = ir.TruthFalse
		}
	}

	var gaps []ir.CoverageGap
	if truncated {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-dir-truncated-%s-%d", sanitizeIDTokenForScope(cleanPath), offset),
			Code:        "DIR_LISTING_TRUNCATED",
			Scope:       cleanPath,
			Reason:      fmt.Sprintf("returned %d of %d directory entries starting at offset %d", len(selected), total, offset),
			AffectsKeys: []string{"fs.dir.complete"},
			Blocking:    true,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthObservedRawExcerpt,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "filesystem",
		},
		Provenance: ir.Provenance{
			Path:          cleanPath,
			ContentSHA256: shaHex,
			Evaluator:     dirEvaluatorName,
		},
		Facts: []ir.Fact{
			{
				Key:      "fs.dir.observed",
				Value:    observed,
				Polarity: observedPol,
			},
			{
				Key:      "fs.dir.path",
				Value:    cleanPath,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.dir.offset",
				Value:    int64(offset),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.dir.total_entries",
				Value:    int64(total),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.dir.returned_entries",
				Value:    int64(len(selected)),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.dir.entries",
				Value:    entriesVal,
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

// ObserveGlob evaluates a bounded virtual glob pattern against sfs, validating every
// path segment syntax upfront, computing a canonical JSON-framed SHA-256 provenance
// anchor over the full sorted match set, and recording an observed_raw_excerpt atom in w.
func ObserveGlob(w ledger.Writer, sfs SnapshotFS, virtualPattern string, maxMatches int) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	if maxMatches < 1 {
		return ir.EvidenceAtom{}, fmt.Errorf("maxMatches must be >= 1, got %d", maxMatches)
	}

	cleanPattern, err := ValidateVirtualPath(virtualPattern)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	parts, _, err := splitVirtualPath(cleanPattern)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	for _, seg := range parts {
		if _, err := path.Match(seg, ""); err != nil {
			return ir.EvidenceAtom{}, fmt.Errorf("invalid glob segment %q: %w", seg, err)
		}
	}

	rawMatches, err := sfs.Glob(cleanPattern)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	matches := make([]string, len(rawMatches))
	copy(matches, rawMatches)
	sort.Strings(matches)

	provBytes, err := json.Marshal(globProvenancePayload{
		Kind:    "glob",
		Pattern: cleanPattern,
		Total:   len(matches),
		Matches: matches,
	})
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("marshal glob provenance payload: %w", err)
	}
	sum := sha256.Sum256(provBytes)
	shaHex := hex.EncodeToString(sum[:])

	total := len(matches)
	truncated := total > maxMatches
	take := total
	if take > maxMatches {
		take = maxMatches
	}
	selected := make([]string, take)
	copy(selected, matches[:take])

	matched := len(selected) > 0
	matchedPol := ir.TruthFalse
	if matched {
		matchedPol = ir.TruthTrue
	}

	var gaps []ir.CoverageGap
	if truncated {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-glob-truncated-%s-%d", sanitizeIDTokenForScope(cleanPattern), maxMatches),
			Code:        "GLOB_TRUNCATED",
			Scope:       cleanPattern,
			Reason:      fmt.Sprintf("returned %d of %d glob matches", len(selected), total),
			AffectsKeys: []string{"fs.glob.complete"},
			Blocking:    true,
		})
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthObservedRawExcerpt,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "filesystem",
		},
		Provenance: ir.Provenance{
			Path:          cleanPattern,
			ContentSHA256: shaHex,
			Evaluator:     globEvaluatorName,
		},
		Facts: []ir.Fact{
			{
				Key:      "fs.glob.matched",
				Value:    matched,
				Polarity: matchedPol,
			},
			{
				Key:      "fs.glob.pattern",
				Value:    cleanPattern,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.glob.total_matches",
				Value:    int64(total),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.glob.returned_matches",
				Value:    int64(len(selected)),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.glob.matches",
				Value:    selected,
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

// sanitizeIDTokenForScope produces a readable, collision-resistant gap ID token
// by always incorporating an 8-hex-char SHA-256 suffix of the exact canonical scope
// (preventing "/" vs "/root", "/etc/*" vs "/etc/*/*", or "/etc/nginx" vs "/etc-nginx"
// from collapsing to the same CoverageGap.ID under Verifier Gate 6).
func sanitizeIDTokenForScope(scope string) string {
	sum := sha256.Sum256([]byte(scope))
	suffix := hex.EncodeToString(sum[:4])
	if scope == "/" {
		return "root-" + suffix
	}
	if tok := sanitizeIDToken(scope); tok != "" {
		return tok + "-" + suffix
	}
	return "p-" + suffix
}
