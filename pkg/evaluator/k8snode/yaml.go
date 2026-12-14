package k8snode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	maxYAMLDepth = 32
	maxYAMLNodes = 4096
)

type yamlLine struct {
	lineNo int
	indent int
	text   string // trimmed of leading spaces and trailing inline comments/spaces
	raw    string // original line without \r (never echoed in errors)
}

type yamlParser struct {
	lines []yamlLine
	pos   int
	nodes int
}

// parseYAMLSubset parses a bounded, secret-safe subset of YAML 1.2 (including JSON)
// sufficient for Kubernetes KubeletConfiguration and Static Pod manifests.
// Unsupported constructs (anchors, aliases, merge keys, multi-document streams,
// leading tab indentation, unclosed quotes) fail closed with secret-safe errors.
func parseYAMLSubset(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}

	// YAML 1.2 is a strict superset of JSON; handle JSON documents directly.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return parseJSONBounded(trimmed)
	}

	lines, err := preprocessYAMLLines(string(data))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}

	p := &yamlParser{lines: lines}
	val, err := p.parseBlock(lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, fmt.Errorf("line %d: unexpected trailing YAML content", p.lines[p.pos].lineNo)
	}
	return val, nil
}

func parseJSONBounded(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("invalid JSON configuration")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data after JSON document")
	}
	nodes := 0
	norm, err := normalizeJSONNode(root, 0, &nodes)
	if err != nil {
		return nil, err
	}
	return norm, nil
}

func normalizeJSONNode(v any, depth int, nodes *int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxYAMLDepth)
	}
	*nodes++
	if *nodes > maxYAMLNodes {
		return nil, fmt.Errorf("JSON node count exceeds %d", maxYAMLNodes)
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			nv, err := normalizeJSONNode(val, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			out[k] = nv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			nv, err := normalizeJSONNode(val, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			out[i] = nv
		}
		return out, nil
	case json.Number:
		if i64, err := x.Int64(); err == nil {
			return i64, nil
		}
		if f64, err := x.Float64(); err == nil {
			return f64, nil
		}
		return x.String(), nil
	default:
		return v, nil
	}
}

func preprocessYAMLLines(src string) ([]yamlLine, error) {
	rawLines := strings.Split(src, "\n")
	var out []yamlLine
	seenContent := false
	seenDocEnd := false
	seenDocStart := false

	for idx, raw := range rawLines {
		lineNo := idx + 1
		raw = strings.TrimSuffix(raw, "\r")

		// Check leading indentation for forbidden tabs before any content.
		i := 0
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			if raw[i] == '\t' {
				rest := strings.TrimSpace(raw[i:])
				if rest != "" && rest[0] != '#' {
					return nil, fmt.Errorf("line %d: tab indentation is not permitted in YAML", lineNo)
				}
			}
			i++
		}
		indent := i
		rest := raw[i:]
		if rest == "" || rest[0] == '#' {
			continue
		}

		// Strip inline comments outside quotes and validate quotes are closed.
		cleaned, err := stripYAMLComment(rest, lineNo)
		if err != nil {
			return nil, err
		}
		cleaned = strings.TrimRight(cleaned, " \t")
		if cleaned == "" {
			continue
		}

		// Document markers (--- and ...)
		if indent == 0 && (cleaned == "---" || strings.HasPrefix(cleaned, "--- ")) {
			if seenContent || seenDocStart {
				return nil, fmt.Errorf("line %d: multi-document YAML stream is not supported", lineNo)
			}
			seenDocStart = true
			if cleaned == "---" {
				continue
			}
			// Content immediately after "--- " is unsupported for simplicity; fail closed.
			return nil, fmt.Errorf("line %d: unsupported inline content after document marker", lineNo)
		}
		if indent == 0 && cleaned == "..." {
			seenDocEnd = true
			continue
		}
		if seenDocEnd {
			return nil, fmt.Errorf("line %d: content after YAML document end marker is not supported", lineNo)
		}

		seenContent = true
		out = append(out, yamlLine{
			lineNo: lineNo,
			indent: indent,
			text:   cleaned,
			raw:    raw,
		})
	}
	return out, nil
}

func stripYAMLComment(s string, lineNo int) (string, error) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				if i+1 >= len(s) {
					return "", fmt.Errorf("line %d: unterminated escape sequence", lineNo)
				}
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i], nil
			}
		}
	}
	if inSingle || inDouble {
		return "", fmt.Errorf("line %d: unclosed quoted string", lineNo)
	}
	return s, nil
}

func (p *yamlParser) countNode(lineNo int) error {
	p.nodes++
	if p.nodes > maxYAMLNodes {
		return fmt.Errorf("line %d: YAML node budget exceeded (%d)", lineNo, maxYAMLNodes)
	}
	return nil
}

func (p *yamlParser) parseBlock(expectedIndent int, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting depth exceeds %d", maxYAMLDepth)
	}
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	ln := p.lines[p.pos]
	if isSequenceItem(ln.text) {
		return p.parseSequence(ln.indent, depth)
	}
	return p.parseMapping(expectedIndent, depth)
}

func isSequenceItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *yamlParser) parseSequence(seqIndent int, depth int) ([]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting depth exceeds %d", maxYAMLDepth)
	}
	var items []any
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent < seqIndent {
			break
		}
		if ln.indent > seqIndent {
			return nil, fmt.Errorf("line %d: unexpected indentation inside YAML sequence", ln.lineNo)
		}
		if !isSequenceItem(ln.text) {
			break
		}
		if err := p.countNode(ln.lineNo); err != nil {
			return nil, err
		}
		p.pos++

		if ln.text == "-" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				child, err := p.parseBlock(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				items = append(items, child)
			} else {
				items = append(items, nil)
			}
			continue
		}

		// Compute column of content after "- "
		afterDash := ln.text[1:]
		spaces := 0
		for spaces < len(afterDash) && afterDash[spaces] == ' ' {
			spaces++
		}
		itemCol := seqIndent + 1 + spaces
		content := afterDash[spaces:]

		if key, valPart, isMap, err := splitYAMLMappingEntry(content, ln.lineNo, false); err != nil {
			return nil, err
		} else if isMap {
			m, err := p.parseMappingWithFirstEntry(itemCol, ln.lineNo, key, valPart, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, m)
			continue
		}

		if isBlockScalarHeader(content) {
			s, err := p.consumeBlockScalar(seqIndent, ln.lineNo)
			if err != nil {
				return nil, err
			}
			items = append(items, s)
			continue
		}

		val, err := p.parseInlineValue(content, ln.lineNo, depth+1)
		if err != nil {
			return nil, err
		}
		items = append(items, val)
	}
	return items, nil
}

func (p *yamlParser) parseMapping(mapIndent int, depth int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting depth exceeds %d", maxYAMLDepth)
	}
	m := make(map[string]any)
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent < mapIndent {
			break
		}
		if ln.indent > mapIndent {
			return nil, fmt.Errorf("line %d: unexpected indentation inside YAML mapping", ln.lineNo)
		}
		if isSequenceItem(ln.text) {
			break
		}
		if err := p.countNode(ln.lineNo); err != nil {
			return nil, err
		}
		key, valPart, isMap, err := splitYAMLMappingEntry(ln.text, ln.lineNo, false)
		if err != nil {
			return nil, err
		}
		if !isMap {
			return nil, fmt.Errorf("line %d: expected YAML mapping entry", ln.lineNo)
		}
		p.pos++
		val, err := p.resolveMappingValue(mapIndent, ln.lineNo, valPart, depth+1)
		if err != nil {
			return nil, err
		}
		m[key] = val
	}
	return m, nil
}

func (p *yamlParser) parseMappingWithFirstEntry(mapIndent int, firstLineNo int, firstKey, firstValPart string, depth int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting depth exceeds %d", maxYAMLDepth)
	}
	m := make(map[string]any)
	val, err := p.resolveMappingValue(mapIndent, firstLineNo, firstValPart, depth+1)
	if err != nil {
		return nil, err
	}
	m[firstKey] = val

	rest, err := p.parseMapping(mapIndent, depth)
	if err != nil {
		return nil, err
	}
	for k, v := range rest {
		m[k] = v
	}
	return m, nil
}

func (p *yamlParser) resolveMappingValue(mapIndent int, lineNo int, valPart string, depth int) (any, error) {
	valPart = strings.TrimSpace(valPart)
	if valPart == "" {
		if p.pos < len(p.lines) {
			next := p.lines[p.pos]
			// Zero-indent block sequence under mapping key (standard kubeadm Pod format).
			if isSequenceItem(next.text) && next.indent >= mapIndent {
				return p.parseSequence(next.indent, depth)
			}
			if next.indent > mapIndent {
				return p.parseBlock(next.indent, depth)
			}
		}
		return nil, nil
	}
	if isBlockScalarHeader(valPart) {
		return p.consumeBlockScalar(mapIndent, lineNo)
	}
	return p.parseInlineValue(valPart, lineNo, depth)
}

func isBlockScalarHeader(s string) bool {
	return s == "|" || s == "|-" || s == "|+" || s == ">" || s == ">-" || s == ">+"
}

func (p *yamlParser) consumeBlockScalar(parentIndent int, lineNo int) (string, error) {
	var parts []string
	for p.pos < len(p.lines) && p.lines[p.pos].indent > parentIndent {
		if err := p.countNode(p.lines[p.pos].lineNo); err != nil {
			return "", err
		}
		parts = append(parts, p.lines[p.pos].text)
		p.pos++
	}
	_ = lineNo
	return strings.Join(parts, "\n"), nil
}

// splitYAMLMappingEntry splits "key: value" outside quotes, rejecting merge keys (<<).
// Per YAML 1.2 §7.4.2, quoted keys and flow-mapping entries permit ':' without a following space.
func splitYAMLMappingEntry(s string, lineNo int, inFlow bool) (key string, valPart string, isMap bool, err error) {
	if s == "" || s[0] == '[' || s[0] == '{' {
		return "", "", false, nil
	}
	inSingle := false
	inDouble := false
	colonIdx := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ':':
			prevQuoted := i > 0 && (s[i-1] == '"' || s[i-1] == '\'')
			if inFlow || prevQuoted || i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				colonIdx = i
			}
		}
		if colonIdx >= 0 {
			break
		}
	}
	if colonIdx < 0 {
		return "", "", false, nil
	}

	rawKey := strings.TrimSpace(s[:colonIdx])
	if rawKey == "" {
		return "", "", false, fmt.Errorf("line %d: empty YAML mapping key", lineNo)
	}
	if rawKey == "<<" {
		return "", "", false, fmt.Errorf("line %d: YAML merge keys are not supported", lineNo)
	}
	if err := checkForbiddenYAMLToken(rawKey, lineNo); err != nil {
		return "", "", false, err
	}
	unquotedKey, err := unquoteYAMLScalar(rawKey, lineNo)
	if err != nil {
		return "", "", false, err
	}
	rest := ""
	if colonIdx+1 < len(s) {
		rest = strings.TrimSpace(s[colonIdx+1:])
	}
	return unquotedKey, rest, true, nil
}

func checkForbiddenYAMLToken(raw string, lineNo int) error {
	if raw == "" {
		return nil
	}
	if raw[0] == '\'' || raw[0] == '"' {
		return nil
	}
	switch raw[0] {
	case '&':
		return fmt.Errorf("line %d: YAML anchors are not supported", lineNo)
	case '*':
		return fmt.Errorf("line %d: YAML aliases are not supported", lineNo)
	case '!':
		return fmt.Errorf("line %d: YAML explicit tags are not supported", lineNo)
	}
	return nil
}

func (p *yamlParser) parseInlineValue(s string, lineNo int, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: YAML nesting depth exceeds %d", lineNo, maxYAMLDepth)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if err := checkForbiddenYAMLToken(s, lineNo); err != nil {
		return nil, err
	}
	if s[0] == '[' {
		return p.parseFlowSequence(s, lineNo, depth+1)
	}
	if s[0] == '{' {
		return p.parseFlowMapping(s, lineNo, depth+1)
	}
	return parseYAMLScalar(s, lineNo)
}

func (p *yamlParser) parseFlowSequence(s string, lineNo int, depth int) ([]any, error) {
	if len(s) < 2 || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("line %d: malformed YAML flow sequence", lineNo)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for _, part := range parts {
		if err := p.countNode(lineNo); err != nil {
			return nil, err
		}
		v, err := p.parseInlineValue(part, lineNo, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (p *yamlParser) parseFlowMapping(s string, lineNo int, depth int) (map[string]any, error) {
	if len(s) < 2 || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("line %d: malformed YAML flow mapping", lineNo)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return map[string]any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(parts))
	for _, part := range parts {
		if err := p.countNode(lineNo); err != nil {
			return nil, err
		}
		k, vp, isMap, err := splitYAMLMappingEntry(part, lineNo, true)
		if err != nil {
			return nil, err
		}
		if !isMap {
			return nil, fmt.Errorf("line %d: invalid entry in YAML flow mapping", lineNo)
		}
		v, err := p.parseInlineValue(vp, lineNo, depth+1)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func splitFlowItems(s string, lineNo int) ([]string, error) {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	bracketDepth := 0
	braceDepth := 0

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					cur.WriteByte(s[i])
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				if i+1 >= len(s) {
					return nil, fmt.Errorf("line %d: unterminated escape in flow collection", lineNo)
				}
				i++
				cur.WriteByte(s[i])
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '[':
			bracketDepth++
			cur.WriteByte(c)
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return nil, fmt.Errorf("line %d: unbalanced bracket in YAML flow collection", lineNo)
			}
			cur.WriteByte(c)
		case '{':
			braceDepth++
			cur.WriteByte(c)
		case '}':
			braceDepth--
			if braceDepth < 0 {
				return nil, fmt.Errorf("line %d: unbalanced brace in YAML flow collection", lineNo)
			}
			cur.WriteByte(c)
		case ',':
			if bracketDepth == 0 && braceDepth == 0 {
				item := strings.TrimSpace(cur.String())
				if item == "" {
					return nil, fmt.Errorf("line %d: empty item in YAML flow collection", lineNo)
				}
				out = append(out, item)
				cur.Reset()
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble || bracketDepth != 0 || braceDepth != 0 {
		return nil, fmt.Errorf("line %d: unclosed YAML flow collection", lineNo)
	}
	last := strings.TrimSpace(cur.String())
	if last != "" {
		out = append(out, last)
	}
	return out, nil
}

func parseYAMLScalar(s string, lineNo int) (any, error) {
	if s[0] == '"' || s[0] == '\'' {
		return unquoteYAMLScalar(s, lineNo)
	}
	low := strings.ToLower(s)
	switch low {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null", "~":
		return nil, nil
	}
	if i64, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i64, nil
	}
	return s, nil
}

func unquoteYAMLScalar(s string, lineNo int) (string, error) {
	if len(s) == 0 {
		return "", nil
	}
	if s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", fmt.Errorf("line %d: unclosed single-quoted YAML string", lineNo)
		}
		var b strings.Builder
		inner := s[1 : len(s)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return "", fmt.Errorf("line %d: unexpected quote inside single-quoted YAML string", lineNo)
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	if s[0] == '"' {
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", fmt.Errorf("line %d: unclosed double-quoted YAML string", lineNo)
		}
		var b strings.Builder
		inner := s[1 : len(s)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '"' {
				return "", fmt.Errorf("line %d: unexpected quote inside double-quoted YAML string", lineNo)
			}
			if inner[i] == '\\' {
				if i+1 >= len(inner) {
					return "", fmt.Errorf("line %d: unterminated escape sequence", lineNo)
				}
				i++
				switch inner[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	return s, nil
}
