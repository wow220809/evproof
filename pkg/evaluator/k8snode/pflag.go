package k8snode

import (
	"fmt"
	"strconv"
	"strings"
)

// pflagSpec declares the tracked long flags for Go spf13/pflag parsing.
type pflagSpec struct {
	boolFlags  map[string]bool
	valueFlags map[string]bool
}

type pflagError struct {
	flag   string
	reason string
}

type pflagResult struct {
	bools     map[string]bool
	values    map[string]string
	allValues map[string][]string
	errors    []pflagError
}

// parsePFlags parses Kubernetes (spf13/pflag) command-line arguments:
//   - Stops parsing at bare "--".
//   - Bool flags: "--flag" => true (does NOT consume a following space-separated
//     argument such as "false", matching pflag NoOptDefVal="true"); "--flag=val"
//     parses via strconv.ParseBool and records a secret-safe error on invalid values.
//   - Value flags: "--flag=val" or "--flag val"; a truncated value flag at the end
//     of args fails closed with an error.
func parsePFlags(args []string, spec pflagSpec) pflagResult {
	res := pflagResult{
		bools:     make(map[string]bool),
		values:    make(map[string]string),
		allValues: make(map[string][]string),
	}

	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "--") || len(tok) == 2 {
			continue
		}

		body := tok[2:]
		name := body
		hasEq := false
		val := ""
		if eqIdx := strings.IndexByte(body, '='); eqIdx >= 0 {
			name = body[:eqIdx]
			val = body[eqIdx+1:]
			hasEq = true
		}

		if spec.boolFlags[name] {
			if !hasEq {
				// Per spf13/pflag: bare --bool-flag sets true and NEVER consumes next arg.
				res.bools[name] = true
				continue
			}
			parsed, err := strconv.ParseBool(strings.ToLower(val))
			if err != nil {
				// Secret-safe error: report flag name only, never raw value.
				res.errors = append(res.errors, pflagError{
					flag:   name,
					reason: fmt.Sprintf("invalid boolean value for --%s", name),
				})
				continue
			}
			res.bools[name] = parsed
			continue
		}

		if spec.valueFlags[name] {
			if hasEq {
				res.values[name] = val
				res.allValues[name] = append(res.allValues[name], val)
				continue
			}
			if i+1 >= len(args) {
				res.errors = append(res.errors, pflagError{
					flag:   name,
					reason: fmt.Sprintf("missing value for --%s", name),
				})
				continue
			}
			i++
			res.values[name] = args[i]
			res.allValues[name] = append(res.allValues[name], args[i])
			continue
		}
	}

	return res
}
