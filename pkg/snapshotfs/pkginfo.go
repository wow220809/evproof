package snapshotfs

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	pkgEvaluatorName    = "evproof-snapshotfs-pkg/v1"
	defaultDpkgStatus   = "/var/lib/dpkg/status"
	maxDpkgStatusBytes  = 64 << 20 // 64 MiB streaming cap
	maxPkgQueryPatterns = 50
)

// PkgInfoOptions configures a deterministic read-only dpkg status query via ObservePkgInfo.
type PkgInfoOptions struct {
	Packages   []string
	StatusPath string
}

type dpkgEntry struct {
	Name         string
	Version      string
	Status       string
	Architecture string
	Source       string
	Installed    bool
}

// ObservePkgInfo stream-parses a Debian/Ubuntu dpkg status database (bypassing the 1 MiB
// ReadFile cap), computes the exact streaming SHA-256 of the status file, and records a
// proven_present EvidenceAtom in w with matched package version records.
func ObservePkgInfo(w ledger.Writer, sfs SnapshotFS, opts PkgInfoOptions) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	if len(opts.Packages) == 0 || len(opts.Packages) > maxPkgQueryPatterns {
		return ir.EvidenceAtom{}, fmt.Errorf("packages must contain between 1 and %d patterns", maxPkgQueryPatterns)
	}
	patterns := make([]string, 0, len(opts.Packages))
	for _, p := range opts.Packages {
		p = strings.TrimSpace(p)
		if p == "" {
			return ir.EvidenceAtom{}, fmt.Errorf("package pattern must be non-empty")
		}
		if _, err := path.Match(p, ""); err != nil {
			return ir.EvidenceAtom{}, fmt.Errorf("invalid package pattern %q: %w", p, err)
		}
		patterns = append(patterns, p)
	}

	statusPath := opts.StatusPath
	if strings.TrimSpace(statusPath) == "" {
		statusPath = defaultDpkgStatus
	}
	cleanPath, err := ValidateVirtualPath(statusPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	if isSensitivePath(cleanPath) {
		return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive path %q", cleanPath)
	}
	if resolver, ok := sfs.(PathResolverFS); ok {
		resolved, rerr := resolver.ResolvePath(cleanPath)
		if rerr != nil {
			return ir.EvidenceAtom{}, rerr
		}
		if isSensitivePath(resolved) {
			return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive symlink target for %q", cleanPath)
		}
	}

	var (
		reader io.Reader
		closer io.Closer
	)
	if rafs, ok := sfs.(ReaderAtFS); ok {
		ra, sz, c, err := rafs.OpenReadOnlyAt(cleanPath)
		if err != nil {
			return ir.EvidenceAtom{}, err
		}
		closer = c
		if sz > maxDpkgStatusBytes {
			_ = c.Close()
			return ir.EvidenceAtom{}, fmt.Errorf("status file %q exceeds max size (%d bytes)", cleanPath, maxDpkgStatusBytes)
		}
		reader = io.NewSectionReader(ra, 0, sz)
	} else {
		data, _, err := sfs.ReadFile(cleanPath)
		if err != nil {
			return ir.EvidenceAtom{}, err
		}
		reader = bytes.NewReader(data)
	}
	if closer != nil {
		defer closer.Close()
	}

	h := sha256.New()
	tee := io.TeeReader(reader, h)
	scanner := bufio.NewScanner(tee)
	scanner.Buffer(make([]byte, 64*1024), 512*1024)

	var (
		matched []dpkgEntry
		cur     dpkgEntry
		hasPkg  bool
	)
	flush := func() {
		if !hasPkg || cur.Name == "" {
			cur = dpkgEntry{}
			hasPkg = false
			return
		}
		for _, pat := range patterns {
			if ok, _ := path.Match(pat, cur.Name); ok {
				cur.Installed = cur.Status == "install ok installed"
				matched = append(matched, cur)
				break
			}
		}
		cur = dpkgEntry{}
		hasPkg = false
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		// Continuation lines start with space or tab (e.g., Description); ignore.
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		switch key {
		case "Package":
			cur.Name = val
			hasPkg = true
		case "Status":
			cur.Status = val
		case "Version":
			cur.Version = val
		case "Architecture":
			cur.Architecture = val
		case "Source":
			cur.Source = val
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("scan dpkg status %q: %w", cleanPath, err)
	}
	shaHex := hex.EncodeToString(h.Sum(nil))

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Name != matched[j].Name {
			return matched[i].Name < matched[j].Name
		}
		if matched[i].Architecture != matched[j].Architecture {
			return matched[i].Architecture < matched[j].Architecture
		}
		return matched[i].Version < matched[j].Version
	})

	pkgsVal := make([]any, len(matched))
	for i, e := range matched {
		m := map[string]any{
			"name":         e.Name,
			"version":      e.Version,
			"status":       e.Status,
			"architecture": e.Architecture,
			"installed":    e.Installed,
		}
		if e.Source != "" {
			m["source"] = e.Source
		}
		pkgsVal[i] = m
	}

	observed := len(matched) > 0
	obsPol := ir.TruthFalse
	if observed {
		obsPol = ir.TruthTrue
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthProvenPresent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "packages",
		},
		Provenance: ir.Provenance{
			Path:          cleanPath,
			ContentSHA256: shaHex,
			Evaluator:     pkgEvaluatorName,
		},
		Facts: []ir.Fact{
			{Key: "pkg.dpkg.observed", Value: observed, Polarity: obsPol},
			{Key: "pkg.dpkg.status_path", Value: cleanPath, Polarity: ir.TruthTrue},
			{Key: "pkg.dpkg.queried", Value: patterns, Polarity: ir.TruthTrue},
			{Key: "pkg.dpkg.found_count", Value: int64(len(matched)), Polarity: ir.TruthTrue},
			{Key: "pkg.dpkg.packages", Value: pkgsVal, Polarity: ir.TruthTrue},
		},
	}
	return w.Append(atom)
}
