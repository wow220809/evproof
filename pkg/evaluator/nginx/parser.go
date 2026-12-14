package nginx

import (
	"fmt"
	"unicode"
)

const maxBlockDepth = 64

type token struct {
	text    string
	line    int
	isDelim bool
}

// Directive represents a single parsed Nginx AST node with exact file:line provenance.
type Directive struct {
	Name     string
	Args     []string
	Children []*Directive
	Path     string
	Line     int
}

func tokenize(src string) ([]token, error) {
	var tokens []token
	var word []byte
	hasWord := false
	line := 1
	startLine := 1
	var quote byte

	flushWord := func() {
		if hasWord {
			tokens = append(tokens, token{text: string(word), line: startLine})
			word = word[:0]
			hasWord = false
		}
	}

	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			if !hasWord {
				startLine = line
				hasWord = true
			}
			nxt := src[i+1]
			if nxt == '"' || nxt == '\'' || nxt == ' ' || nxt == ';' || nxt == '#' || nxt == '{' || nxt == '}' {
				word = append(word, nxt)
			} else {
				word = append(word, '\\', nxt)
			}
			if nxt == '\n' {
				line++
			}
			i++
			continue
		}

		// Braced Nginx variables like ${host}: only consume as variable when valid
		// ${[A-Za-z0-9_]+} appears; otherwise '$' is a literal char (e.g. regex ^/api${).
		if quote == 0 && c == '$' && i+1 < len(src) && src[i+1] == '{' {
			j := i + 2
			for j < len(src) && isVarChar(src[j]) {
				j++
			}
			if j > i+2 && j < len(src) && src[j] == '}' {
				if !hasWord {
					startLine = line
					hasWord = true
				}
				word = append(word, src[i:j+1]...)
				i = j
				continue
			}
		}

		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				word = append(word, c)
			}
		} else if c == '"' || c == '\'' {
			if !hasWord {
				startLine = line
				hasWord = true // Preserves empty quoted tokens like "" and ''
			}
			quote = c
		} else if c == '#' && !hasWord {
			// Per Nginx ngx_conf_read_token, '#' starts a comment only at token start.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) && src[i] == '\n' {
				line++
			}
			continue
		} else if unicode.IsSpace(rune(c)) || c == '{' || c == '}' || c == ';' {
			flushWord()
			if c == '{' || c == '}' || c == ';' {
				tokens = append(tokens, token{text: string(c), line: line, isDelim: true})
			}
		} else {
			if !hasWord {
				startLine = line
				hasWord = true
			}
			word = append(word, c)
		}

		if c == '\n' {
			line++
		}
	}

	if quote != 0 {
		return nil, fmt.Errorf("line %d: unclosed quote", startLine)
	}
	flushWord()
	return tokens, nil
}

func isVarChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// Parse builds a Directive AST for a single Nginx config file.
func Parse(src, vpath string) ([]*Directive, error) {
	ts, err := tokenize(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", vpath, err)
	}
	idx := 0
	var parseBlock func(depth int) ([]*Directive, error)
	parseBlock = func(depth int) ([]*Directive, error) {
		if depth > maxBlockDepth {
			return nil, fmt.Errorf("%s: block nesting depth exceeds %d", vpath, maxBlockDepth)
		}
		var out []*Directive
		for idx < len(ts) {
			if ts[idx].isDelim && ts[idx].text == "}" {
				if depth == 0 {
					return nil, fmt.Errorf("%s:%d: unexpected '}'", vpath, ts[idx].line)
				}
				idx++
				return out, nil
			}
			var words []string
			startLine := ts[idx].line
			for idx < len(ts) && !ts[idx].isDelim {
				words = append(words, ts[idx].text)
				idx++
			}
			if len(words) == 0 || idx >= len(ts) {
				return nil, fmt.Errorf("%s:%d: unterminated directive", vpath, startLine)
			}
			delim := ts[idx].text
			idx++
			var children []*Directive
			if delim == "{" {
				var err error
				children, err = parseBlock(depth + 1)
				if err != nil {
					return nil, err
				}
			} else if delim != ";" {
				return nil, fmt.Errorf("%s:%d: unexpected delimiter %q", vpath, startLine, delim)
			}
			out = append(out, &Directive{
				Name:     words[0],
				Args:     words[1:],
				Children: children,
				Path:     vpath,
				Line:     startLine,
			})
		}
		if depth > 0 {
			return nil, fmt.Errorf("%s: missing closing '}'", vpath)
		}
		return out, nil
	}
	return parseBlock(0)
}
