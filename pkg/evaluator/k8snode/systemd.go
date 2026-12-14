package k8snode

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

var defaultServiceDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

const maxEnvGlobFiles = 64

type systemdExecEntry struct {
	raw    string
	source string
}

type systemdEnvEntry struct {
	raw    string
	source string
}

type systemdEnvFileEntry struct {
	path     string
	optional bool
	source   string
}

type systemdResult struct {
	baseUnitPath string
	provenanceSHA string
	execSource   string
	argv         []string
	gaps         []ir.CoverageGap
	unknowns     []ir.SymbolicUnknown
	tainted      bool
}

func validateUnitName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("unit name must be non-empty")
	}
	if strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("invalid systemd unit name %q", name)
	}
	return nil
}

// resolveSystemdService discovers the highest-priority base unit file and all
// shadowing *.conf drop-ins, evaluates [Service] Environment=, EnvironmentFile=,
// and ExecStart= per systemd.unit(5), systemd.exec(5), and systemd.service(5).
func resolveSystemdService(sfs snapshotfs.SnapshotFS, unitName string, serviceDirs []string) (systemdResult, error) {
	if err := validateUnitName(unitName); err != nil {
		return systemdResult{}, err
	}
	dirs := serviceDirs
	if len(dirs) == 0 {
		dirs = defaultServiceDirs
	}

	// 1. Discover highest-priority base unit file; ONLY fall through on os.ErrNotExist.
	var basePath string
	var baseData []byte
	var baseSHA string
	for _, dir := range dirs {
		cleanDir := path.Clean("/" + strings.TrimLeft(strings.TrimSpace(dir), "/"))
		cand := path.Join(cleanDir, unitName)
		data, sha, err := sfs.ReadFile(cand)
		if err == nil {
			basePath = cand
			baseData = data
			baseSHA = sha
			break
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		// Fail closed on symlink/masked unit, permission, non-regular, or budget errors.
		return systemdResult{}, fmt.Errorf("read systemd unit %q: %w", cand, err)
	}
	if basePath == "" {
		return systemdResult{}, fmt.Errorf("systemd unit %q not found in configured service directories", unitName)
	}

	// 2. Discover drop-ins (<dir>/<unitName>.d/*.conf); higher-priority dir shadows same basename.
	dropinByName := make(map[string]string)
	for _, dir := range dirs {
		cleanDir := path.Clean("/" + strings.TrimLeft(strings.TrimSpace(dir), "/"))
		dropDir := path.Join(cleanDir, unitName+".d")
		entries, err := sfs.ListDir(dropDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return systemdResult{}, fmt.Errorf("list systemd drop-in dir %q: %w", dropDir, err)
		}
		for _, ent := range entries {
			if ent.IsDir || !strings.HasSuffix(ent.Name, ".conf") {
				continue
			}
			if _, shadowed := dropinByName[ent.Name]; !shadowed {
				dropinByName[ent.Name] = path.Join(dropDir, ent.Name)
			}
		}
	}

	dropinNames := make([]string, 0, len(dropinByName))
	for name := range dropinByName {
		dropinNames = append(dropinNames, name)
	}
	sort.Strings(dropinNames)

	type unitFile struct {
		path string
		data []byte
		sha  string
	}
	files := make([]unitFile, 0, 1+len(dropinNames))
	files = append(files, unitFile{path: basePath, data: baseData, sha: baseSHA})
	for _, name := range dropinNames {
		p := dropinByName[name]
		data, sha, err := sfs.ReadFile(p)
		if err != nil {
			return systemdResult{}, fmt.Errorf("read systemd drop-in %q: %w", p, err)
		}
		files = append(files, unitFile{path: p, data: data, sha: sha})
	}

	// Deterministic composite provenance SHA-256 across base unit and all applied drop-ins.
	h := sha256.New()
	for idx, uf := range files {
		kind := "dropin"
		if idx == 0 {
			kind = "base"
		}
		fmt.Fprintf(h, "%s:%s:%s\n", kind, uf.path, uf.sha)
	}

	res := systemdResult{
		baseUnitPath:  basePath,
		provenanceSHA: hex.EncodeToString(h.Sum(nil)),
	}

	// 3. Parse [Service] directives sequentially across base unit then sorted drop-ins.
	var envRawEntries []systemdEnvEntry
	var envFiles []systemdEnvFileEntry
	var execStarts []systemdExecEntry

	for _, uf := range files {
		lines := joinSystemdContinuations(string(uf.data))
		section := ""
		for _, ln := range lines {
			trimmed := strings.TrimSpace(ln)
			if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
				continue
			}
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				section = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
				continue
			}
			if section != "Service" {
				continue
			}
			eqIdx := strings.IndexByte(trimmed, '=')
			if eqIdx <= 0 {
				continue
			}
			key := strings.TrimSpace(trimmed[:eqIdx])
			val := strings.TrimSpace(trimmed[eqIdx+1:])

			switch key {
			case "Environment":
				if val == "" {
					envRawEntries = nil
				} else {
					envRawEntries = append(envRawEntries, systemdEnvEntry{
						raw:    val,
						source: uf.path,
					})
				}
			case "EnvironmentFile":
				if val == "" {
					envFiles = nil
				} else {
					optional := false
					p := val
					if strings.HasPrefix(p, "-") {
						optional = true
						p = strings.TrimSpace(p[1:])
					}
					p = unquoteSystemdSimple(p)
					envFiles = append(envFiles, systemdEnvFileEntry{
						path:     p,
						optional: optional,
						source:   uf.path,
					})
				}
			case "ExecStart":
				if val == "" {
					execStarts = nil
				} else {
					execStarts = append(execStarts, systemdExecEntry{
						raw:    val,
						source: uf.path,
					})
				}
			}
		}
	}

	// 4. Build effective environment per systemd.exec(5):
	//    Environment= directives first, then EnvironmentFile= directives (later overrides earlier).
	taintEnv := func(idSuffix, code, scope, reason string) {
		res.tainted = true
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-k8snode-%s-%d", idSuffix, len(res.gaps)),
			Code:        code,
			Scope:       scope,
			Reason:      reason,
			AffectsKeys: allK8sNodeFactKeys(),
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            fmt.Sprintf("unk-k8snode-%s-%d", idSuffix, len(res.unknowns)),
			Symbol:        scope,
			Reason:        strings.ToLower(code),
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   allK8sSemanticFactKeys(),
			Blocking:      true,
		})
	}

	envMap := make(map[string]string)
	for _, rawEnv := range envRawEntries {
		if !applySystemdEnvironmentDirective(envMap, rawEnv.raw) {
			taintEnv("env-syntax", "SYNTAX_ERROR", rawEnv.source, "malformed systemd Environment= directive syntax")
		}
	}
	for _, ef := range envFiles {
		if ef.path == "" || !strings.HasPrefix(ef.path, "/") {
			code := "MISSING_ENV_FILE"
			reason := "required systemd EnvironmentFile path is invalid"
			if ef.optional {
				code = "UNREADABLE_ENV_FILE"
				reason = "optional systemd EnvironmentFile path is invalid"
			}
			taintEnv("envfile", code, ef.source, reason)
			continue
		}

		// Per systemd.exec(5), EnvironmentFile= supports shell-style globs (*, ?, [...]).
		var targetPaths []string
		if strings.ContainsAny(ef.path, "*?[") {
			matches, err := sfs.Glob(ef.path)
			if err != nil {
				code := "MISSING_ENV_FILE"
				reason := "required systemd EnvironmentFile glob failed"
				if ef.optional {
					code = "UNREADABLE_ENV_FILE"
					reason = "optional systemd EnvironmentFile glob failed"
				}
				taintEnv("envfile", code, ef.path, reason)
				continue
			}
			if len(matches) == 0 {
				if ef.optional {
					continue
				}
				taintEnv("envfile", "MISSING_ENV_FILE", ef.path, "required systemd EnvironmentFile glob matched zero files")
				continue
			}
			if len(matches) > maxEnvGlobFiles {
				taintEnv("envfile", "ENV_FILE_BUDGET_EXCEEDED", ef.path, fmt.Sprintf("systemd EnvironmentFile glob exceeded %d files", maxEnvGlobFiles))
				continue
			}
			sort.Strings(matches)
			targetPaths = matches
		} else {
			targetPaths = []string{ef.path}
		}

		for _, targetPath := range targetPaths {
			data, _, err := sfs.ReadFile(targetPath)
			if err != nil {
				if ef.optional && errors.Is(err, os.ErrNotExist) {
					// Standard healthy kubeadm node where optional EnvironmentFile=-... is absent.
					continue
				}
				code := "MISSING_ENV_FILE"
				reason := "required systemd EnvironmentFile could not be read from snapshot"
				if ef.optional {
					code = "UNREADABLE_ENV_FILE"
					reason = "optional systemd EnvironmentFile failed to read (non-NotExist error)"
				}
				taintEnv("envfile", code, targetPath, reason)
				continue
			}
			if !parseSystemdEnvFile(envMap, string(data)) {
				taintEnv("envfile-syntax", "SYNTAX_ERROR", targetPath, "malformed quoting in systemd EnvironmentFile")
			}
		}
	}

	// 5. Validate final ExecStart count.
	if len(execStarts) == 0 {
		res.tainted = true
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          "gap-k8snode-missing-execstart",
			Code:        "MISSING_EXECSTART",
			Scope:       basePath,
			Reason:      "systemd service has no effective ExecStart directive",
			AffectsKeys: allK8sNodeFactKeys(),
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-missing-execstart",
			Symbol:        basePath,
			Reason:        "missing_execstart",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   allK8sSemanticFactKeys(),
			Blocking:      true,
		})
		return res, nil
	}
	if len(execStarts) > 1 {
		res.tainted = true
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          "gap-k8snode-multiple-execstart",
			Code:        "MULTIPLE_EXECSTART",
			Scope:       basePath,
			Reason:      "systemd service defines multiple ExecStart directives without reset",
			AffectsKeys: allK8sNodeFactKeys(),
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-multiple-execstart",
			Symbol:        basePath,
			Reason:        "multiple_execstart",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   allK8sSemanticFactKeys(),
			Blocking:      true,
		})
		return res, nil
	}

	res.execSource = execStarts[0].source
	argv, ok := expandSystemdExecStart(execStarts[0].raw, envMap)
	if !ok || len(argv) == 0 {
		res.tainted = true
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          "gap-k8snode-execstart-syntax",
			Code:        "SYNTAX_ERROR",
			Scope:       res.execSource,
			Reason:      "malformed ExecStart syntax in systemd unit",
			AffectsKeys: allK8sNodeFactKeys(),
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-execstart-syntax",
			Symbol:        res.execSource,
			Reason:        "malformed_execstart",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   allK8sSemanticFactKeys(),
			Blocking:      true,
		})
		return res, nil
	}
	res.argv = argv
	return res, nil
}

// joinSystemdContinuations handles trailing backslash continuations per systemd.syntax(7).
func joinSystemdContinuations(content string) []string {
	rawLines := strings.Split(content, "\n")
	var out []string
	var buf strings.Builder
	continuing := false

	for _, raw := range rawLines {
		ln := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(ln)
		if continuing {
			// Per systemd.syntax(7): comment lines inside a continuation are skipped.
			if trimmed != "" && (trimmed[0] == '#' || trimmed[0] == ';') {
				continue
			}
			buf.WriteByte(' ')
		} else {
			if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
				continue
			}
			buf.Reset()
		}

		if strings.HasSuffix(ln, "\\") {
			buf.WriteString(ln[:len(ln)-1])
			continuing = true
		} else {
			buf.WriteString(ln)
			out = append(out, buf.String())
			buf.Reset()
			continuing = false
		}
	}
	if continuing {
		out = append(out, buf.String())
	}
	return out
}

func unquoteSystemdSimple(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func applySystemdEnvironmentDirective(envMap map[string]string, raw string) bool {
	tokens, ok := splitSystemdWords(raw)
	if !ok {
		return false
	}
	for _, tok := range tokens {
		if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
			envMap[tok[:eqIdx]] = tok[eqIdx+1:]
		}
	}
	return true
}

// parseSystemdEnvFile parses KEY=VALUE lines per systemd.exec(5) without ever echoing values.
// Returns false on unclosed or malformed quoted values so the caller fails closed.
func parseSystemdEnvFile(envMap map[string]string, content string) bool {
	lines := joinSystemdContinuations(content)
	allOK := true
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx <= 0 {
			// Ignore non-assignment lines cleanly without leaking content.
			continue
		}
		key := strings.TrimSpace(trimmed[:eqIdx])
		valRaw := strings.TrimSpace(trimmed[eqIdx+1:])
		if valRaw == "" {
			envMap[key] = ""
			continue
		}
		val, ok := parseEnvFileValue(valRaw)
		if !ok {
			allOK = false
			continue
		}
		envMap[key] = val
	}
	return allOK
}

func parseEnvFileValue(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if raw[0] == '"' {
		var b strings.Builder
		closedAt := -1
		for i := 1; i < len(raw); i++ {
			if raw[i] == '\\' {
				if i+1 >= len(raw) {
					return "", false
				}
				i++
				switch raw[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				default:
					b.WriteByte(raw[i])
				}
				continue
			}
			if raw[i] == '"' {
				closedAt = i
				break
			}
			b.WriteByte(raw[i])
		}
		if closedAt < 0 || strings.TrimSpace(raw[closedAt+1:]) != "" {
			return "", false
		}
		return b.String(), true
	}
	if raw[0] == '\'' {
		closedAt := strings.IndexByte(raw[1:], '\'')
		if closedAt < 0 {
			return "", false
		}
		endIdx := 1 + closedAt
		if strings.TrimSpace(raw[endIdx+1:]) != "" {
			return "", false
		}
		return raw[1:endIdx], true
	}
	return raw, true
}

// splitSystemdWords splits space-separated words supporting single/double quotes and backslash escapes.
func splitSystemdWords(s string) ([]string, bool) {
	var words []string
	var cur strings.Builder
	inWord := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case '\'':
			inSingle = true
			inWord = true
		case '"':
			inDouble = true
			inWord = true
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i++
			cur.WriteByte(s[i])
			inWord = true
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, true
}

// expandSystemdExecStart tokenizes ExecStart= per systemd.service(5):
// - Parses executable prefixes (-, @, +, !, :) BEFORE variable expansion.
//   ':' disables environment variable expansion ($VAR, ${VAR}, $$).
//   '@' consumes the second token as argv[0] rather than a CLI flag.
// - Handles $$ literal escape, $VAR (word-split when unquoted), and ${VAR} (single word).
func expandSystemdExecStart(raw string, envMap map[string]string) ([]string, bool) {
	trimmed := strings.TrimSpace(raw)
	hasAt := false
	noExpand := false
	prefixEnd := 0
	for prefixEnd < len(trimmed) {
		switch trimmed[prefixEnd] {
		case '@':
			hasAt = true
			prefixEnd++
		case ':':
			noExpand = true
			prefixEnd++
		case '-', '+', '!':
			prefixEnd++
		default:
			goto donePrefixes
		}
	}
donePrefixes:
	trimmed = trimmed[prefixEnd:]
	if trimmed == "" {
		return nil, false
	}

	var argv []string
	var cur strings.Builder
	hasToken := false
	inSingle := false
	inDouble := false

	flush := func() {
		if hasToken {
			argv = append(argv, cur.String())
			cur.Reset()
			hasToken = false
		}
	}

	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(trimmed) {
				i++
				cur.WriteByte(trimmed[i])
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '$' && !noExpand {
				nextIdx, val, handled := parseSystemdVarRef(trimmed, i, envMap)
				if handled {
					cur.WriteString(val)
					i = nextIdx
					continue
				}
			}
			cur.WriteByte(c)
			continue
		}

		switch c {
		case ' ', '\t':
			flush()
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case '\\':
			if i+1 >= len(trimmed) {
				return nil, false
			}
			i++
			cur.WriteByte(trimmed[i])
			hasToken = true
		case '$':
			if noExpand {
				cur.WriteByte('$')
				hasToken = true
				continue
			}
			// Literal "$$"
			if i+1 < len(trimmed) && trimmed[i+1] == '$' {
				cur.WriteByte('$')
				hasToken = true
				i++
				continue
			}
			// "${VAR}" -> single word (never word-split)
			if i+1 < len(trimmed) && trimmed[i+1] == '{' {
				closeIdx := strings.IndexByte(trimmed[i+2:], '}')
				if closeIdx >= 0 {
					varName := trimmed[i+2 : i+2+closeIdx]
					val := envMap[varName]
					if val != "" || hasToken {
						cur.WriteString(val)
						hasToken = true
					}
					i = i + 2 + closeIdx
					continue
				}
			}
			// "$VAR" unquoted -> expand and word-split per systemd.service(5)
			if i+1 < len(trimmed) && isEnvVarStart(trimmed[i+1]) {
				j := i + 2
				for j < len(trimmed) && isEnvVarChar(trimmed[j]) {
					j++
				}
				varName := trimmed[i+1 : j]
				val := envMap[varName]
				parts, ok := splitSystemdWords(val)
				if !ok {
					return nil, false
				}
				if len(parts) > 0 {
					if hasToken {
						cur.WriteString(parts[0])
						if len(parts) > 1 {
							flush()
							argv = append(argv, parts[1:len(parts)-1]...)
							cur.WriteString(parts[len(parts)-1])
							hasToken = true
						}
					} else {
						if len(parts) == 1 {
							cur.WriteString(parts[0])
							hasToken = true
						} else {
							argv = append(argv, parts[:len(parts)-1]...)
							cur.WriteString(parts[len(parts)-1])
							hasToken = true
						}
					}
				}
				i = j - 1
				continue
			}
			cur.WriteByte('$')
			hasToken = true
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush()

	if len(argv) == 0 || argv[0] == "" {
		return nil, false
	}
	// Per systemd.service(5), '@' causes token 0 to be the executable path and
	// token 1 to become argv[0] passed to the process (not a CLI flag).
	if hasAt {
		if len(argv) < 2 {
			return nil, false
		}
		argv = argv[1:]
	}
	return argv, true
}

func parseSystemdVarRef(raw string, i int, envMap map[string]string) (nextIdx int, val string, handled bool) {
	if i+1 >= len(raw) {
		return i, "", false
	}
	if raw[i+1] == '$' {
		return i + 1, "$", true
	}
	if raw[i+1] == '{' {
		closeIdx := strings.IndexByte(raw[i+2:], '}')
		if closeIdx >= 0 {
			varName := raw[i+2 : i+2+closeIdx]
			return i + 2 + closeIdx, envMap[varName], true
		}
		return i, "", false
	}
	if isEnvVarStart(raw[i+1]) {
		j := i + 2
		for j < len(raw) && isEnvVarChar(raw[j]) {
			j++
		}
		return j - 1, envMap[raw[i+1:j]], true
	}
	return i, "", false
}

func isEnvVarStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isEnvVarChar(b byte) bool {
	return isEnvVarStart(b) || (b >= '0' && b <= '9')
}
