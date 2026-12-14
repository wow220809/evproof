package sshd

import (
	"fmt"
	"path"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const (
	evaluatorName   = "evproof-sshd-config/v1"
	maxIncludes     = 64
	maxIncludeDepth = 16
)

// Options configures OpenSSH sshd_config evaluation on SnapshotFS.
type Options struct {
	MainConfig string // defaults to "/etc/ssh/sshd_config"
	BaseDir    string // defaults to "/etc/ssh" for relative Include patterns
}

type setting struct {
	set    bool
	value  string
	source string
}

type evalContext struct {
	sfs          snapshotfs.SnapshotFS
	baseDir      string
	includeCount int
	gaps         []ir.CoverageGap
	unknowns     []ir.SymbolicUnknown

	// Global first-match-wins values (outside conditional Match blocks).
	permitRoot   setting
	passwordAuth setting

	// Conditional Match block tracking across files.
	matchCriteriaList []string
	matchOverrides    map[string]struct{}
	hasMatchBlock     bool
}

// Evaluate parses OpenSSH sshd_config on sfs using exact First-Match-Wins semantics,
// expands Include globs in deterministic lexicographical order (scoping Match state
// per file so an included Match never leaks back to its parent), supports "Match all",
// and emits scoped SymbolicUnknowns degrading any key overridden inside conditional Match blocks.
func Evaluate(w ledger.Writer, sfs snapshotfs.SnapshotFS, opts Options) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	mainCfg := strings.TrimSpace(opts.MainConfig)
	if mainCfg == "" {
		mainCfg = "/etc/ssh/sshd_config"
	}
	mainCfg = path.Clean("/" + strings.TrimLeft(mainCfg, "/"))

	baseDir := strings.TrimSpace(opts.BaseDir)
	if baseDir == "" {
		baseDir = "/etc/ssh"
	} else {
		baseDir = path.Clean("/" + strings.TrimLeft(baseDir, "/"))
	}

	mainBytes, mainSHA, err := sfs.ReadFile(mainCfg)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("read sshd_config %q: %w", mainCfg, err)
	}

	ctx := &evalContext{
		sfs:            sfs,
		baseDir:        baseDir,
		matchOverrides: make(map[string]struct{}),
	}

	ctx.parseFile(mainCfg, mainBytes, nil, false)

	// OpenSSH built-in defaults (OpenSSH 7.0+):
	if !ctx.permitRoot.set {
		ctx.permitRoot = setting{set: true, value: "prohibit-password", source: "built-in:default"}
	}
	if !ctx.passwordAuth.set {
		ctx.passwordAuth = setting{set: true, value: "yes", source: "built-in:default"}
	}

	if ctx.hasMatchBlock {
		affects := []string{"sshd.effective_with_match"}
		if _, ok := ctx.matchOverrides["sshd.permit_root_login"]; ok {
			affects = append(affects, "sshd.permit_root_login")
		}
		if _, ok := ctx.matchOverrides["sshd.password_authentication"]; ok {
			affects = append(affects, "sshd.password_authentication")
		}
		ctx.unknowns = append(ctx.unknowns, ir.SymbolicUnknown{
			ID:            "unk-sshd-match-block",
			Symbol:        strings.Join(ctx.matchCriteriaList, "; "),
			Reason:        "Match conditional block requires runtime user/address connection context to evaluate effective override",
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   affects,
			Blocking:      true,
		})
	}

	permitRootPolarity := classifyPermitRootLogin(ctx.permitRoot.value)
	passAuthBool, passAuthPolarity := classifyYesNo(ctx.passwordAuth.value)
	configComplete := len(ctx.gaps) == 0

	facts := []ir.Fact{
		{
			Key:           "sshd.permit_root_login",
			Value:         ctx.permitRoot.value,
			Polarity:      permitRootPolarity,
			OverrideChain: []string{ctx.permitRoot.source},
		},
		{
			Key:           "sshd.password_authentication",
			Value:         passAuthBool,
			Polarity:      passAuthPolarity,
			OverrideChain: []string{ctx.passwordAuth.source},
		},
		{
			Key:      "sshd.config.complete",
			Value:    configComplete,
			Polarity: boolToTruth(configComplete),
		},
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "sshd",
		},
		Provenance: ir.Provenance{
			Path:          mainCfg,
			ContentSHA256: mainSHA,
			Evaluator:     evaluatorName,
		},
		Facts:            facts,
		CoverageGaps:     ctx.gaps,
		SymbolicUnknowns: ctx.unknowns,
	}
	return w.Append(atom)
}

// parseFile parses vpath with local Match state; outerConditional indicates whether
// this Include was invoked inside an active conditional Match block in a parent file.
func (c *evalContext) parseFile(vpath string, preloaded []byte, activeStack []string, outerConditional bool) {
	vpath = path.Clean("/" + strings.TrimLeft(vpath, "/"))
	for _, ancestor := range activeStack {
		if ancestor == vpath {
			c.gaps = append(c.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-sshd-include-cycle-%d", len(c.gaps)),
				Code:        "INCLUDE_CYCLE",
				Scope:       vpath,
				Reason:      "cyclic sshd_config Include detected",
				AffectsKeys: []string{"sshd.config.complete"},
				Blocking:    true,
			})
			return
		}
	}
	if len(activeStack) >= maxIncludeDepth {
		c.gaps = append(c.gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-sshd-include-depth-%d", len(c.gaps)),
			Code:        "INCLUDE_DEPTH_EXCEEDED",
			Scope:       vpath,
			Reason:      fmt.Sprintf("Include nesting depth exceeded %d", maxIncludeDepth),
			AffectsKeys: []string{"sshd.config.complete"},
			Blocking:    true,
		})
		return
	}

	var data []byte
	if preloaded != nil {
		data = preloaded
	} else {
		var err error
		data, _, err = c.sfs.ReadFile(vpath)
		if err != nil {
			c.gaps = append(c.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-sshd-include-read-%d", len(c.gaps)),
				Code:        "MISSING_INCLUDE",
				Scope:       vpath,
				Reason:      err.Error(),
				AffectsKeys: []string{"sshd.config.complete"},
				Blocking:    true,
			})
			return
		}
	}

	nextStack := append(append([]string(nil), activeStack...), vpath)
	// Per OpenSSH semantics, a Match block in an included file never leaks back
	// to the parent file; however an Include inside a parent Match block remains conditional.
	localConditional := outerConditional

	lines := strings.Split(string(data), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		key, args := parseDirectiveLine(rawLine)
		if key == "" || len(args) == 0 {
			continue
		}
		lowerKey := strings.ToLower(key)
		src := fmt.Sprintf("%s:%d", vpath, lineNo)

		switch lowerKey {
		case "match":
			if len(args) == 1 && strings.EqualFold(args[0], "all") {
				// "Match all" returns to unconditional mode unless enclosed by an outer conditional Include.
				localConditional = outerConditional
				continue
			}
			localConditional = true
			c.hasMatchBlock = true
			c.matchCriteriaList = append(c.matchCriteriaList, strings.Join(args, " "))
		case "include":
			for _, pat := range args {
				fullPat := pat
				if !strings.HasPrefix(fullPat, "/") {
					fullPat = path.Join(c.baseDir, fullPat)
				}
				matches, err := c.sfs.Glob(fullPat)
				if err != nil {
					c.gaps = append(c.gaps, ir.CoverageGap{
						ID:          fmt.Sprintf("gap-sshd-include-glob-%d", len(c.gaps)),
						Code:        "MISSING_INCLUDE",
						Scope:       fullPat,
						Reason:      err.Error(),
						AffectsKeys: []string{"sshd.config.complete"},
						Blocking:    true,
					})
					continue
				}
				for _, m := range matches {
					c.includeCount++
					if c.includeCount > maxIncludes {
						c.gaps = append(c.gaps, ir.CoverageGap{
							ID:          fmt.Sprintf("gap-sshd-include-budget-%d", len(c.gaps)),
							Code:        "INCLUDE_BUDGET_EXCEEDED",
							Scope:       m,
							Reason:      fmt.Sprintf("exceeded %d included files", maxIncludes),
							AffectsKeys: []string{"sshd.config.complete"},
							Blocking:    true,
						})
						break
					}
					c.parseFile(m, nil, nextStack, localConditional)
				}
			}
		case "permitrootlogin":
			val := strings.ToLower(args[0])
			if localConditional {
				c.matchOverrides["sshd.permit_root_login"] = struct{}{}
			} else if !c.permitRoot.set {
				// First-Match-Wins: only the FIRST unconditional occurrence takes effect.
				c.permitRoot = setting{set: true, value: val, source: src}
			}
		case "passwordauthentication":
			val := strings.ToLower(args[0])
			if localConditional {
				c.matchOverrides["sshd.password_authentication"] = struct{}{}
			} else if !c.passwordAuth.set {
				c.passwordAuth = setting{set: true, value: val, source: src}
			}
		}
	}
}

// parseDirectiveLine parses an OpenSSH sshd_config line preserving spaces and '#'
// inside double quotes, stripping at most one '=' separator between keyword and arguments.
func parseDirectiveLine(rawLine string) (string, []string) {
	line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}

	// Tokenize keyword (stops at whitespace or '=')
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
		i++
	}
	key := line[:i]
	if key == "" {
		return "", nil
	}

	// Skip whitespace and at most one '=' separator
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i < len(line) && line[i] == '=' {
		i++
	}

	// Parse remaining arguments with double-quote awareness and unquoted '#' comments.
	var args []string
	var cur []byte
	inToken := false
	inQuote := false
	for ; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if c == '"' {
				inQuote = false
			} else {
				cur = append(cur, c)
			}
			continue
		}
		if c == '#' && !inToken {
			break
		}
		if c == '"' {
			inQuote = true
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inToken {
				args = append(args, string(cur))
				cur = cur[:0]
				inToken = false
			}
			continue
		}
		cur = append(cur, c)
		inToken = true
	}
	if inToken {
		args = append(args, string(cur))
	}
	return key, args
}

func classifyPermitRootLogin(val string) ir.TruthValue {
	switch strings.ToLower(val) {
	case "yes":
		return ir.TruthTrue
	case "no", "prohibit-password", "without-password", "forced-commands-only":
		return ir.TruthFalse
	default:
		return ir.TruthUnknown
	}
}

func classifyYesNo(val string) (bool, ir.TruthValue) {
	switch strings.ToLower(val) {
	case "yes":
		return true, ir.TruthTrue
	case "no":
		return false, ir.TruthFalse
	default:
		return false, ir.TruthUnknown
	}
}

func boolToTruth(b bool) ir.TruthValue {
	if b {
		return ir.TruthTrue
	}
	return ir.TruthFalse
}
