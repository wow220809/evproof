package snapshotfs

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const (
	excerptEvaluatorName = "evproof-snapshotfs-excerpt/v1"
	maxStoredExcerptSize = 8192 // cap redacted excerpt payload stored in Facts
)

var (
	reURICreds       = regexp.MustCompile(`(?i)((?:https?|rediss?|postgresql|postgres|mysql|mongodb(?:\+srv)?|amqps?|s?ftp)://)[^/\s:@]+:[^/\s@]+@`)
	reHeaderSecret   = regexp.MustCompile(`(?i)(\b(?:proxy_set_header\s+)?(?:Authorization|Cookie|X-Api-Key)\s*[:=]?\s+)[^\r\n]+`)
	reKeyValueSecret = regexp.MustCompile(`(?i)(["']?[\w-]*(?:password|passwd|secret|token|access_key|api_key|private_key)[\w-]*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;#\r\n]+)`)
	reShadowHash     = regexp.MustCompile(`(?m)^[^:\s]+:\$(?:[156y]|2[aby])\$`)
)

// ObserveRawExcerpt reads a bounded line range from sfs, enforces sensitive-path and
// binary/NUL refusal, redacts inline secrets, and records an observed_raw_excerpt
// EvidenceAtom in w for open-ended AI exploration (never usable for closed-world PASS).
func ObserveRawExcerpt(w ledger.Writer, sfs SnapshotFS, virtualPath string, startLine, maxLines int) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	if startLine < 1 {
		return ir.EvidenceAtom{}, fmt.Errorf("startLine must be >= 1, got %d", startLine)
	}
	if maxLines < 1 {
		return ir.EvidenceAtom{}, fmt.Errorf("maxLines must be >= 1, got %d", maxLines)
	}

	_, cleanPath, err := splitVirtualPath(virtualPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	if isSensitivePath(cleanPath) {
		return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive path %q: use a typed secret evaluator instead of raw excerpt inspection", cleanPath)
	}
	if resolver, ok := sfs.(PathResolverFS); ok {
		resolvedPath, rerr := resolver.ResolvePath(cleanPath)
		if rerr != nil {
			return ir.EvidenceAtom{}, rerr
		}
		if isSensitivePath(resolvedPath) {
			return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive symlink target for %q: use a typed secret evaluator instead of raw excerpt inspection", cleanPath)
		}
	}

	data, shaHex, err := sfs.ReadFile(cleanPath)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return ir.EvidenceAtom{}, fmt.Errorf("refused binary or non-UTF-8 file %q", cleanPath)
	}
	text := string(data)
	if strings.Contains(text, "PRIVATE KEY-----") || reShadowHash.MatchString(text) {
		return ir.EvidenceAtom{}, fmt.Errorf("refused sensitive credential content in %q", cleanPath)
	}

	lines := splitLinesWithOffsets(data)
	totalLines := len(lines)

	var (
		selected    []string
		startByte   int64
		endByte     int64
		actualEnd   int
		truncated   bool
		storedBytes int
	)

	if totalLines > 0 && startLine <= totalLines {
		endIdx := startLine - 1 + maxLines
		if endIdx > totalLines {
			endIdx = totalLines
		}
		if endIdx < totalLines || startLine > 1 {
			truncated = true
		}
		startByte = lines[startLine-1].start
		actualEnd = startLine - 1
		for i := startLine - 1; i < endIdx; i++ {
			redacted := redactLine(lines[i].text)
			if storedBytes+len(redacted)+1 > maxStoredExcerptSize {
				truncated = true
				break
			}
			selected = append(selected, redacted)
			storedBytes += len(redacted) + 1
			endByte = lines[i].end
			actualEnd = i + 1
		}
	} else if totalLines > 0 {
		truncated = true
		actualEnd = startLine - 1
	}

	var byteRange *[2]int64
	if endByte > startByte {
		br := [2]int64{startByte, endByte}
		byteRange = &br
	}

	lineRangeStr := fmt.Sprintf("%d-%d", startLine, actualEnd)
	observed := len(selected) > 0
	observedPolarity := ir.TruthTrue
	if !observed {
		lineRangeStr = "empty"
		if truncated {
			observedPolarity = ir.TruthUnknown
		} else {
			observedPolarity = ir.TruthFalse
		}
	}

	var gaps []ir.CoverageGap
	if truncated {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-excerpt-truncated-%s-%d", sanitizeIDToken(cleanPath), startLine),
			Code:        "EXCERPT_TRUNCATED",
			Scope:       cleanPath,
			Reason:      fmt.Sprintf("observed lines %s out of %d total lines", lineRangeStr, totalLines),
			AffectsKeys: []string{"fs.file.complete"},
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
			ByteRange:     byteRange,
			ContentSHA256: shaHex,
			Evaluator:     excerptEvaluatorName,
		},
		Facts: []ir.Fact{
			{
				Key:           "fs.excerpt.observed",
				Value:         observed,
				Polarity:      observedPolarity,
				OverrideChain: []string{fmt.Sprintf("%s:%s", cleanPath, lineRangeStr)},
			},
			{
				Key:      "fs.excerpt.path",
				Value:    cleanPath,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.excerpt.line_range",
				Value:    lineRangeStr,
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.excerpt.total_lines",
				Value:    int64(totalLines),
				Polarity: ir.TruthTrue,
			},
			{
				Key:      "fs.excerpt.redacted_text",
				Value:    strings.Join(selected, "\n"),
				Polarity: ir.TruthTrue,
			},
		},
		CoverageGaps: gaps,
	}
	return w.Append(atom)
}

type lineSpan struct {
	text  string
	start int64
	end   int64
}

func splitLinesWithOffsets(data []byte) []lineSpan {
	if len(data) == 0 {
		return nil
	}
	var out []lineSpan
	offset := int64(0)
	for offset < int64(len(data)) {
		nl := bytes.IndexByte(data[offset:], '\n')
		var end int64
		var lineBytes []byte
		if nl < 0 {
			end = int64(len(data))
			lineBytes = data[offset:end]
		} else {
			end = offset + int64(nl) + 1
			lineBytes = data[offset : offset+int64(nl)]
		}
		lineBytes = bytes.TrimSuffix(lineBytes, []byte("\r"))
		out = append(out, lineSpan{
			text:  string(lineBytes),
			start: offset,
			end:   end,
		})
		offset = end
	}
	return out
}

func isSensitivePath(cleanPath string) bool {
	base := strings.ToLower(path.Base(cleanPath))
	if base == "shadow" || base == "gshadow" ||
		base == "id_rsa" || base == "id_ed25519" ||
		base == "config.v2.json" || base == "hostconfig.json" ||
		base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	if strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true
	}
	return false
}

func redactLine(s string) string {
	if reShadowHash.MatchString(s) {
		return "[REDACTED-SHADOW-HASH]"
	}
	s = reURICreds.ReplaceAllString(s, `${1}[REDACTED]@`)
	s = reHeaderSecret.ReplaceAllString(s, `${1}[REDACTED]`)
	s = reKeyValueSecret.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

var (
	rePEMBeginPrivate = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMEndPrivate   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// RedactSecretLines applies defense-in-depth multi-line secret redaction:
//  1. Redacts full PEM private key blocks (including unterminated BEGIN..EOF blocks).
//  2. Redacts full lines matching Unix shadow password hashes.
//  3. Redacts URI credentials, Authorization/Cookie/X-Api-Key headers, and k=v secret tokens.
func RedactSecretLines(text string) string {
	return redactMultiline(text, true)
}

// RedactSecretValue redacts PEM private key blocks, shadow hashes, URI credentials, and
// Authorization/Cookie/X-Api-Key headers inside standalone string values (e.g. JSON strings)
// without rewriting benign key-value syntax.
func RedactSecretValue(text string) string {
	return redactMultiline(text, false)
}

func redactMultiline(text string, applyKV bool) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	inPEM := false
	for _, raw := range lines {
		ln := strings.TrimSuffix(raw, "\r")
		if inPEM {
			if rePEMEndPrivate.MatchString(ln) {
				inPEM = false
			}
			continue
		}
		if rePEMBeginPrivate.MatchString(ln) {
			out = append(out, "[REDACTED-PRIVATE-KEY]")
			if !rePEMEndPrivate.MatchString(ln) {
				inPEM = true
			}
			continue
		}
		if reShadowHash.MatchString(ln) {
			out = append(out, "[REDACTED-SHADOW-HASH]")
			continue
		}
		ln = reURICreds.ReplaceAllString(ln, `${1}[REDACTED]@`)
		ln = reHeaderSecret.ReplaceAllString(ln, `${1}[REDACTED]`)
		if applyKV {
			ln = reKeyValueSecret.ReplaceAllString(ln, `${1}[REDACTED]`)
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

func sanitizeIDToken(p string) string {
	var b strings.Builder
	for _, r := range p {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
