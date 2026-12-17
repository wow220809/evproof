package snapshotfs

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	grepEvaluatorName   = "evproof-snapshotfs-grep/v1"
	maxGrepPatternBytes = 512
	maxGrepScanFiles    = 128
	maxGrepFileBytes    = 32 << 20 // 32 MiB per file
	maxGrepTotalBytes   = 64 << 20 // 64 MiB total across directory walk
	maxGrepLineBytes    = 256 << 10
	maxStoredGrepBytes  = 16384
	maxGrepMatchesCap   = 200
	defaultGrepMatches  = 50
	maxGrepDepthCap     = 6
	maxGrepContextLines = 3
)

// GrepOptions configures a bounded, read-only streaming regex search via ObserveGrep.
type GrepOptions struct {
	Path            string
	Pattern         string
	CaseInsensitive bool
	ContextLines    int
	MaxMatches      int
	MaxDepth        int
}

type grepMatch struct {
	File   string   `json:"file"`
	Line   int      `json:"line"`
	Text   string   `json:"text"`
	Before []string `json:"before,omitempty"`
	After  []string `json:"after,omitempty"`
}

type grepProvenancePayload struct {
	Kind         string      `json:"kind"`
	Path         string      `json:"path"`
	Pattern      string      `json:"pattern"`
	FilesScanned int         `json:"files_scanned"`
	TotalMatches int         `json:"total_matches"`
	Truncated    bool        `json:"truncated"`
	Matches      []grepMatch `json:"matches"`
}

// ObserveGrep performs a bounded, read-only streaming RE2 regex search over a single file
// or directory tree in sfs, redacting inline secrets, discarding any file containing PEM
// private keys or Unix shadow hashes, and recording an observed_raw_excerpt EvidenceAtom in w.
func ObserveGrep(w ledger.Writer, sfs SnapshotFS, opts GrepOptions) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	cleanPath, err := ValidateVirtualPath(opts.Path)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	if opts.Pattern == "" {
		return ir.EvidenceAtom{}, fmt.Errorf("pattern must be non-empty")
	}
	if len(opts.Pattern) > maxGrepPatternBytes {
		return ir.EvidenceAtom{}, fmt.Errorf("pattern exceeds max length (%d bytes)", maxGrepPatternBytes)
	}
	if opts.ContextLines < 0 || opts.ContextLines > maxGrepContextLines {
		return ir.EvidenceAtom{}, fmt.Errorf("context_lines must be between 0 and %d", maxGrepContextLines)
	}
	maxMatches := opts.MaxMatches
	if maxMatches == 0 {
		maxMatches = defaultGrepMatches
	}
	if maxMatches < 1 || maxMatches > maxGrepMatchesCap {
		return ir.EvidenceAtom{}, fmt.Errorf("max_matches must be between 1 and %d", maxGrepMatchesCap)
	}
	maxDepth := opts.MaxDepth
	if maxDepth < 0 || maxDepth > maxGrepDepthCap {
		return ir.EvidenceAtom{}, fmt.Errorf("max_depth must be between 0 and %d", maxGrepDepthCap)
	}

	expr := opts.Pattern
	if opts.CaseInsensitive {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("invalid regex pattern: %w", err)
	}

	if isSensitivePath(cleanPath) {
		return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive path %q", cleanPath)
	}

	isDir := false
	if sfsStat, ok := sfs.(StatFS); ok {
		st, serr := sfsStat.Stat(cleanPath)
		if serr != nil {
			return ir.EvidenceAtom{}, serr
		}
		if !st.Exists {
			return ir.EvidenceAtom{}, fmt.Errorf("path not found: %q", cleanPath)
		}
		if st.Type == "dir" || (st.Type == "symlink" && st.ResolvedType == "dir") {
			isDir = true
		} else if st.Type == "symlink" && st.ResolveError != "" {
			return ir.EvidenceAtom{}, fmt.Errorf("%s", st.ResolveError)
		}
	} else {
		if _, lerr := sfs.ListDir(cleanPath); lerr == nil {
			isDir = true
		}
	}

	var (
		allMatches   []grepMatch
		storedBytes  int
		filesScanned int
		totalBytes   int64
		totalMatches int
		truncated    bool
		truncReasons []string
		singleSHA    string
	)
	addTrunc := func(reason string) {
		truncated = true
		for _, r := range truncReasons {
			if r == reason {
				return
			}
		}
		truncReasons = append(truncReasons, reason)
	}

	if !isDir {
		res, serr := grepSingleFile(sfs, cleanPath, re, opts.ContextLines, maxMatches, maxGrepFileBytes, true)
		if serr != nil {
			return ir.EvidenceAtom{}, serr
		}
		filesScanned = 1
		singleSHA = res.sha256
		totalMatches = res.totalMatches
		if res.truncated {
			addTrunc(res.truncReason)
		}
		for _, m := range res.matches {
			sz := estimateGrepMatchSize(m)
			if storedBytes+sz > maxStoredGrepBytes {
				addTrunc("stored grep payload cap reached")
				break
			}
			allMatches = append(allMatches, m)
			storedBytes += sz
		}
	} else {
		visitedDirs := make(map[string]bool)
		var walkDir func(dirPath string, depth int)
		walkDir = func(dirPath string, depth int) {
			canonical := dirPath
			if resolver, ok := sfs.(PathResolverFS); ok {
				if rp, rerr := resolver.ResolvePath(dirPath); rerr == nil {
					canonical = rp
				}
			}
			if visitedDirs[canonical] {
				return
			}
			visitedDirs[canonical] = true

			entries, lerr := sfs.ListDir(dirPath)
			if lerr != nil {
				return
			}
			for _, ent := range entries {
				if filesScanned >= maxGrepScanFiles {
					addTrunc(fmt.Sprintf("max scanned files (%d) reached", maxGrepScanFiles))
					return
				}
				if totalBytes >= maxGrepTotalBytes {
					addTrunc(fmt.Sprintf("max total scanned bytes (%d) reached", maxGrepTotalBytes))
					return
				}
				child := path.Join(dirPath, ent.Name)
				childIsDir := ent.IsDir
				if ent.IsSymlink {
					if sfsStat, ok := sfs.(StatFS); ok {
						st, serr := sfsStat.Stat(child)
						if serr != nil || !st.Exists || st.ResolveError != "" {
							continue
						}
						if st.ResolvedType == "dir" {
							childIsDir = true
						} else if st.ResolvedType != "file" {
							continue
						}
					} else {
						continue
					}
				}
				if childIsDir {
					if depth < maxDepth {
						walkDir(child, depth+1)
					}
					continue
				}

				remainBytes := maxGrepTotalBytes - totalBytes
				if remainBytes > maxGrepFileBytes {
					remainBytes = maxGrepFileBytes
				}
				remainMatches := maxMatches - len(allMatches)
				if remainMatches < 1 {
					addTrunc(fmt.Sprintf("max_matches (%d) reached", maxMatches))
					return
				}

				res, serr := grepSingleFile(sfs, child, re, opts.ContextLines, remainMatches, remainBytes, false)
				if serr != nil {
					if strings.Contains(serr.Error(), "budget exceeded") {
						addTrunc("session file read budget reached")
						return
					}
					continue
				}
				if res.skipped {
					continue
				}
				filesScanned++
				totalBytes += res.bytesRead
				totalMatches += res.totalMatches
				if res.truncated {
					addTrunc(res.truncReason)
				}
				for _, m := range res.matches {
					if len(allMatches) >= maxMatches {
						addTrunc(fmt.Sprintf("max_matches (%d) reached", maxMatches))
						return
					}
					sz := estimateGrepMatchSize(m)
					if storedBytes+sz > maxStoredGrepBytes {
						addTrunc("stored grep payload cap reached")
						return
					}
					allMatches = append(allMatches, m)
					storedBytes += sz
				}
			}
		}
		walkDir(cleanPath, 0)
	}

	shaHex := singleSHA
	if shaHex == "" {
		provBytes, merr := json.Marshal(grepProvenancePayload{
			Kind:         "grep",
			Path:         cleanPath,
			Pattern:      opts.Pattern,
			FilesScanned: filesScanned,
			TotalMatches: totalMatches,
			Truncated:    truncated,
			Matches:      allMatches,
		})
		if merr != nil {
			return ir.EvidenceAtom{}, fmt.Errorf("marshal grep provenance payload: %w", merr)
		}
		sum := sha256.Sum256(provBytes)
		shaHex = hex.EncodeToString(sum[:])
	}

	matched := len(allMatches) > 0
	matchedPol := ir.TruthFalse
	if matched {
		matchedPol = ir.TruthTrue
	}

	matchesVal := make([]any, len(allMatches))
	for i, m := range allMatches {
		item := map[string]any{
			"file": m.File,
			"line": int64(m.Line),
			"text": m.Text,
		}
		if len(m.Before) > 0 {
			item["before"] = m.Before
		}
		if len(m.After) > 0 {
			item["after"] = m.After
		}
		matchesVal[i] = item
	}

	var gaps []ir.CoverageGap
	if truncated {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-grep-truncated-%s", sanitizeIDTokenForScope(cleanPath+"|"+opts.Pattern)),
			Code:        "GREP_TRUNCATED",
			Scope:       cleanPath,
			Reason:      strings.Join(truncReasons, "; "),
			AffectsKeys: []string{"fs.grep.complete"},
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
			Evaluator:     grepEvaluatorName,
		},
		Facts: []ir.Fact{
			{Key: "fs.grep.matched", Value: matched, Polarity: matchedPol},
			{Key: "fs.grep.path", Value: cleanPath, Polarity: ir.TruthTrue},
			{Key: "fs.grep.pattern", Value: opts.Pattern, Polarity: ir.TruthTrue},
			{Key: "fs.grep.files_scanned", Value: int64(filesScanned), Polarity: ir.TruthTrue},
			{Key: "fs.grep.total_matches", Value: int64(totalMatches), Polarity: ir.TruthTrue},
			{Key: "fs.grep.returned_matches", Value: int64(len(allMatches)), Polarity: ir.TruthTrue},
			{Key: "fs.grep.matches", Value: matchesVal, Polarity: ir.TruthTrue},
		},
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

type fileGrepResult struct {
	matches      []grepMatch
	totalMatches int
	bytesRead    int64
	sha256       string
	skipped      bool
	truncated    bool
	truncReason  string
}

func grepSingleFile(sfs SnapshotFS, vpath string, re *regexp.Regexp, ctxLines, maxMatches int, maxBytes int64, strict bool) (fileGrepResult, error) {
	if isSensitivePath(vpath) {
		if strict {
			return fileGrepResult{}, fmt.Errorf("refused sensitive path %q", vpath)
		}
		return fileGrepResult{skipped: true}, nil
	}
	if resolver, ok := sfs.(PathResolverFS); ok {
		resolved, rerr := resolver.ResolvePath(vpath)
		if rerr != nil {
			if strict {
				return fileGrepResult{}, rerr
			}
			return fileGrepResult{skipped: true}, nil
		}
		if isSensitivePath(resolved) {
			if strict {
				return fileGrepResult{}, fmt.Errorf("refused sensitive symlink target for %q", vpath)
			}
			return fileGrepResult{skipped: true}, nil
		}
	}

	var (
		reader io.Reader
		closer io.Closer
		size   int64
	)
	if rafs, ok := sfs.(ReaderAtFS); ok {
		ra, sz, c, err := rafs.OpenReadOnlyAt(vpath)
		if err != nil {
			return fileGrepResult{}, err
		}
		closer = c
		size = sz
		readCap := sz
		if readCap > maxBytes {
			readCap = maxBytes
		}
		reader = io.NewSectionReader(ra, 0, readCap)
	} else {
		data, _, err := sfs.ReadFile(vpath)
		if err != nil {
			return fileGrepResult{}, err
		}
		size = int64(len(data))
		if int64(len(data)) > maxBytes {
			data = data[:maxBytes]
		}
		reader = bytes.NewReader(data)
	}
	if closer != nil {
		defer closer.Close()
	}

	var res fileGrepResult
	if size > maxBytes {
		res.truncated = true
		res.truncReason = fmt.Sprintf("file %s exceeded max scan bytes", vpath)
	}

	// Sniff first 8 KiB for binary/non-UTF-8 content.
	sniffBuf := make([]byte, 8192)
	n, rerr := io.ReadFull(reader, sniffBuf)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return fileGrepResult{}, rerr
	}
	sniff := sniffBuf[:n]
	if isBinarySample(sniff) {
		if strict {
			return fileGrepResult{}, fmt.Errorf("refused binary or non-UTF-8 file %q", vpath)
		}
		return fileGrepResult{skipped: true}, nil
	}

	h := sha256.New()
	fullStream := io.TeeReader(io.MultiReader(bytes.NewReader(sniff), reader), h)

	scanner := bufio.NewScanner(fullStream)
	scanner.Buffer(make([]byte, 64*1024), maxGrepLineBytes)

	var (
		lineNum        int
		ring           []string
		provisional    []grepMatch
		pendingAfter   []int // indices into provisional needing after-context
		secretDetected bool
	)

	for scanner.Scan() {
		lineNum++
		rawLine := strings.TrimSuffix(scanner.Text(), "\r")
		res.bytesRead += int64(len(rawLine) + 1)

		if strings.Contains(rawLine, "PRIVATE KEY-----") || reShadowHash.MatchString(rawLine) {
			secretDetected = true
			break
		}

		// Fulfill after-context for recent matches (redact lazily).
		if len(pendingAfter) > 0 {
			redacted := redactLine(rawLine)
			nextPending := pendingAfter[:0]
			for _, idx := range pendingAfter {
				provisional[idx].After = append(provisional[idx].After, redacted)
				if len(provisional[idx].After) < ctxLines {
					nextPending = append(nextPending, idx)
				}
			}
			pendingAfter = nextPending
		}

		// Match against redacted line to prevent regex boolean-oracle extraction of
		// inline secrets (Authorization, Cookie, URI creds, k=v tokens), while keeping
		// fast-path skip on non-matching lines.
		matchedRedacted := false
		var redactedMatch string
		if re.MatchString(rawLine) {
			redactedMatch = redactLine(rawLine)
			if redactedMatch == rawLine || re.MatchString(redactedMatch) {
				matchedRedacted = true
			}
		}

		if matchedRedacted {
			res.totalMatches++
			if len(provisional) < maxMatches {
				var before []string
				if ctxLines > 0 && len(ring) > 0 {
					before = make([]string, len(ring))
					for i, rl := range ring {
						before[i] = redactLine(rl)
					}
				}
				provisional = append(provisional, grepMatch{
					File:   vpath,
					Line:   lineNum,
					Text:   redactedMatch,
					Before: before,
				})
				if ctxLines > 0 {
					pendingAfter = append(pendingAfter, len(provisional)-1)
				}
			} else {
				res.truncated = true
				res.truncReason = fmt.Sprintf("max_matches (%d) reached", maxMatches)
			}
		}

		if ctxLines > 0 {
			if len(ring) >= ctxLines {
				ring = append(ring[1:], rawLine)
			} else {
				ring = append(ring, rawLine)
			}
		}
	}

	if secretDetected {
		// Discard ALL provisional matches from this file so multi-line PEM bodies
		// or lines preceding a private key never leak.
		if strict {
			return fileGrepResult{}, fmt.Errorf("refused sensitive credential content in %q", vpath)
		}
		return fileGrepResult{skipped: true}, nil
	}

	if serr := scanner.Err(); serr != nil {
		if errors.Is(serr, bufio.ErrTooLong) {
			res.truncated = true
			res.truncReason = fmt.Sprintf("line in %s exceeded %d bytes", vpath, maxGrepLineBytes)
		} else if strict {
			return fileGrepResult{}, serr
		}
	}

	// Drain remaining unread bytes only for single-file exact SHA-256 when not truncated.
	if strict && !res.truncated {
		_, _ = io.Copy(io.Discard, fullStream)
		res.sha256 = hex.EncodeToString(h.Sum(nil))
	}

	res.matches = provisional
	return res, nil
}

func isBinarySample(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	// Trim up to 3 trailing bytes in case the 8 KiB boundary split a multi-byte UTF-8 rune.
	check := b
	for i := 0; i < 3 && len(check) > 0 && !utf8.Valid(check); i++ {
		if (check[len(check)-1] & 0xC0) == 0x80 || (check[len(check)-1]&0x80) != 0 {
			check = check[:len(check)-1]
		} else {
			break
		}
	}
	return !utf8.Valid(check)
}

func estimateGrepMatchSize(m grepMatch) int {
	sz := len(m.File) + len(m.Text) + 48
	for _, s := range m.Before {
		sz += len(s) + 4
	}
	for _, s := range m.After {
		sz += len(s) + 4
	}
	return sz
}
