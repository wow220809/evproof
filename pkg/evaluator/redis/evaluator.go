package redis

import (
	"fmt"
	"net"
	"path"
	"sort"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const (
	evaluatorName   = "evproof-redis-config/v1"
	maxIncludes     = 64
	maxIncludeDepth = 16
)

// Options configures Redis configuration evaluation on SnapshotFS.
type Options struct {
	MainConfig string // defaults to "/etc/redis/redis.conf"
	BaseDir    string // defaults to directory of MainConfig
}

type defaultUserState struct {
	enabled     bool
	nopass      bool
	explicitACL bool
	sources     []string
}

func newDefaultUserState() defaultUserState {
	// Per Redis 6/7 acl.c: implicit default user starts enabled and passwordless (nopass)
	// until an explicit "user default ..." directive resets it.
	return defaultUserState{enabled: true, nopass: true}
}

func (u *defaultUserState) authRequired() bool {
	return !(u.enabled && u.nopass)
}

type cmdState struct {
	disabled bool
	renamed  bool
	source   string
}

type evalContext struct {
	sfs          snapshotfs.SnapshotFS
	baseDir      string
	includeCount int
	gaps         []ir.CoverageGap
	unknowns     []ir.SymbolicUnknown

	// bind & protected-mode (Last-Write-Wins per Redis config.c)
	hasExplicitBind bool
	bindAddrs       []string
	bindSource      string

	hasProtectedMode bool
	protectedMode    ir.TruthValue
	protectedSource  string

	// auth & ACL state (Last-Write-Wins + acl.c precedence)
	defUser          defaultUserState
	sawInlineUser    bool
	aclFile          string
	aclFileSource    string
	authAmbiguous    bool
	authAmbiguousSrc string

	// dangerous RCE command state: CONFIG, SLAVEOF, REPLICAOF, MODULE
	cmds               map[string]*cmdState
	enableModuleCmd    string
	enableModuleCmdSrc string
}

var trackedDangerousCmds = []string{"CONFIG", "MODULE", "REPLICAOF", "SLAVEOF"}

// Evaluate parses Redis redis.conf on sfs following Redis 6/7 config.c, sds.c,
// acl.c, and networking.c semantics, and writes a canonical EvidenceAtom into w.
// SECURITY: Raw passwords, ACL hashes, and custom rename-command target names are
// NEVER placed into Facts, OverrideChain, CoverageGaps, SymbolicUnknowns, or errors.
func Evaluate(w ledger.Writer, sfs snapshotfs.SnapshotFS, opts Options) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}

	mainCfg := strings.TrimSpace(opts.MainConfig)
	if mainCfg == "" {
		mainCfg = "/etc/redis/redis.conf"
	}
	mainCfg = path.Clean("/" + strings.TrimLeft(mainCfg, "/"))

	baseDir := strings.TrimSpace(opts.BaseDir)
	if baseDir == "" {
		baseDir = path.Dir(mainCfg)
	} else {
		baseDir = path.Clean("/" + strings.TrimLeft(baseDir, "/"))
	}

	mainBytes, mainSHA, err := sfs.ReadFile(mainCfg)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("read redis.conf %q: %w", mainCfg, err)
	}

	ctx := &evalContext{
		sfs:           sfs,
		baseDir:       baseDir,
		protectedMode: ir.TruthTrue, // Redis 3.2+ default
		defUser:       newDefaultUserState(),
		cmds:          make(map[string]*cmdState, len(trackedDangerousCmds)),
	}
	for _, cmd := range trackedDangerousCmds {
		ctx.cmds[cmd] = &cmdState{}
	}

	ctx.parseConfigFile(mainCfg, mainBytes, nil)

	// Reconcile bind loopback status & whether remote_bind_exposed depends on auth.
	loopbackOnly := false
	bindChain := []string{"built-in:default(* -::*)"}
	if ctx.hasExplicitBind {
		loopbackOnly = allLoopback(ctx.bindAddrs)
		bindChain = []string{ctx.bindSource}
	} else if ctx.bindSource != "" {
		// bind "" explicitly cleared earlier bind directives
		bindChain = []string{ctx.bindSource}
	}

	pmSource := "built-in:default"
	if ctx.hasProtectedMode {
		pmSource = ctx.protectedSource
	}
	remoteDependsOnAuth := !ctx.hasExplicitBind && ctx.protectedMode == ir.TruthTrue

	// Reconcile authentication state (aclfile vs inline user / requirepass per Redis acl.c).
	authPolarity := ir.TruthFalse
	authValue := false
	authChain := []string{"built-in:default"}

	if ctx.aclFile != "" && ctx.sawInlineUser {
		// Per Redis acl.c, aclfile and inline user directives cannot coexist.
		affects := []string{"redis.auth.enabled"}
		if remoteDependsOnAuth {
			affects = append(affects, "redis.remote_bind_exposed")
		}
		ctx.unknowns = append(ctx.unknowns, ir.SymbolicUnknown{
			ID:            "unk-redis-acl-conflict",
			Symbol:        ctx.aclFileSource,
			Reason:        "aclfile_and_inline_user_conflict",
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   affects,
			Blocking:      true,
		})
		authPolarity = ir.TruthUnknown
		authChain = []string{ctx.aclFileSource}
	} else if ctx.aclFile != "" {
		aclData, _, rerr := sfs.ReadFile(ctx.aclFile)
		if rerr != nil {
			affectsGap := []string{"redis.auth.enabled", "redis.config.complete"}
			affectsUnk := []string{"redis.auth.enabled"}
			if remoteDependsOnAuth {
				affectsGap = append(affectsGap, "redis.remote_bind_exposed")
				affectsUnk = append(affectsUnk, "redis.remote_bind_exposed")
			}
			ctx.gaps = append(ctx.gaps, ir.CoverageGap{
				ID:          "gap-redis-missing-aclfile",
				Code:        "MISSING_ACLFILE",
				Scope:       ctx.aclFile,
				Reason:      "configured aclfile could not be read from snapshot",
				AffectsKeys: affectsGap,
				Blocking:    true,
			})
			ctx.unknowns = append(ctx.unknowns, ir.SymbolicUnknown{
				ID:            "unk-redis-missing-aclfile",
				Symbol:        ctx.aclFile,
				Reason:        "configured_aclfile_unreadable",
				RequiredPlane: sfs.Plane(),
				AffectsKeys:   affectsUnk,
				Blocking:      true,
			})
			authPolarity = ir.TruthUnknown
			authChain = []string{ctx.aclFileSource}
		} else {
			// Per Redis acl.c: loading aclfile starts from a fresh default user (overriding earlier requirepass).
			aclUser := newDefaultUserState()
			ctx.parseACLFile(ctx.aclFile, aclData, &aclUser)
			if !ctx.authAmbiguous {
				authValue = aclUser.authRequired()
				authPolarity = boolToTruth(authValue)
				if len(aclUser.sources) > 0 {
					authChain = aclUser.sources
				} else {
					authChain = []string{ctx.aclFileSource}
				}
			}
		}
	} else if !ctx.authAmbiguous {
		authValue = ctx.defUser.authRequired()
		authPolarity = boolToTruth(authValue)
		if len(ctx.defUser.sources) > 0 {
			authChain = ctx.defUser.sources
		}
	}

	// Fail closed on syntax/arity errors affecting auth-bearing configs (never report auth=FALSE).
	if ctx.authAmbiguous && authPolarity != ir.TruthUnknown {
		affects := []string{"redis.auth.enabled"}
		if remoteDependsOnAuth {
			affects = append(affects, "redis.remote_bind_exposed")
		}
		ctx.unknowns = append(ctx.unknowns, ir.SymbolicUnknown{
			ID:            "unk-redis-auth-syntax",
			Symbol:        ctx.authAmbiguousSrc,
			Reason:        "syntax_error_prevents_closed_auth_evaluation",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   affects,
			Blocking:      true,
		})
		authPolarity = ir.TruthUnknown
		authValue = false
		authChain = []string{ctx.authAmbiguousSrc}
	}

	// Compute redis.remote_bind_exposed per Redis networking.c protected-mode rules:
	// - Explicit bind set: exposed iff any bound address is non-loopback (EVEN IF protected-mode yes!).
	// - No explicit bind:
	//     - protected-mode UNKNOWN -> UNKNOWN
	//     - protected-mode FALSE   -> TRUE
	//     - protected-mode TRUE    -> FALSE if auth==FALSE; TRUE if auth==TRUE; UNKNOWN if auth==UNKNOWN.
	var remotePolarity ir.TruthValue
	remoteValue := false
	remoteChain := append([]string(nil), bindChain...)
	if ctx.hasExplicitBind {
		remoteValue = !loopbackOnly
		remotePolarity = boolToTruth(remoteValue)
	} else {
		remoteChain = append(remoteChain, pmSource)
		switch ctx.protectedMode {
		case ir.TruthUnknown:
			remotePolarity = ir.TruthUnknown
		case ir.TruthFalse:
			remoteValue = true
			remotePolarity = ir.TruthTrue
		case ir.TruthTrue:
			switch authPolarity {
			case ir.TruthFalse:
				remoteValue = false
				remotePolarity = ir.TruthFalse
			case ir.TruthTrue:
				remoteValue = true
				remotePolarity = ir.TruthTrue
			default:
				remotePolarity = ir.TruthUnknown
			}
		}
	}

	// Compute redis.dangerous_cmds.enabled over {CONFIG, MODULE, REPLICAOF, SLAVEOF}.
	var activeDangerous []string
	var disabledChain []string
	for _, cmd := range trackedDangerousCmds {
		st := ctx.cmds[cmd]
		if cmd == "MODULE" {
			if st.disabled {
				disabledChain = append(disabledChain, "MODULE:disabled@"+st.source)
				continue
			}
			if strings.EqualFold(ctx.enableModuleCmd, "no") {
				disabledChain = append(disabledChain, "MODULE:enable-module-command-no@"+ctx.enableModuleCmdSrc)
				continue
			}
		} else if st.disabled {
			disabledChain = append(disabledChain, cmd+":disabled@"+st.source)
			continue
		}
		if st.renamed {
			activeDangerous = append(activeDangerous, cmd+":renamed@"+st.source)
		} else {
			activeDangerous = append(activeDangerous, cmd+":default")
		}
	}
	dangerousEnabled := len(activeDangerous) > 0
	dangerousChain := activeDangerous
	if !dangerousEnabled {
		dangerousChain = disabledChain
	}

	configComplete := len(ctx.gaps) == 0

	facts := []ir.Fact{
		{
			Key:           "redis.auth.enabled",
			Value:         authValue,
			Polarity:      authPolarity,
			OverrideChain: authChain,
		},
		{
			Key:           "redis.dangerous_cmds.enabled",
			Value:         dangerousEnabled,
			Polarity:      boolToTruth(dangerousEnabled),
			OverrideChain: dangerousChain,
		},
		{
			Key:           "redis.bind.loopback_only",
			Value:         loopbackOnly,
			Polarity:      boolToTruth(loopbackOnly),
			OverrideChain: bindChain,
		},
		{
			Key:           "redis.protected_mode",
			Value:         ctx.protectedMode == ir.TruthTrue,
			Polarity:      ctx.protectedMode,
			OverrideChain: []string{pmSource},
		},
		{
			Key:           "redis.remote_bind_exposed",
			Value:         remoteValue,
			Polarity:      remotePolarity,
			OverrideChain: remoteChain,
		},
		{
			Key:      "redis.config.complete",
			Value:    configComplete,
			Polarity: boolToTruth(configComplete),
		},
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "redis",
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

func (c *evalContext) markAuthAmbiguous(src string) {
	if !c.authAmbiguous {
		c.authAmbiguous = true
		c.authAmbiguousSrc = src
	}
}

func (c *evalContext) recordSyntaxGap(src, reason string) {
	c.gaps = append(c.gaps, ir.CoverageGap{
		ID:          fmt.Sprintf("gap-redis-syntax-%d", len(c.gaps)),
		Code:        "SYNTAX_ERROR",
		Scope:       src,
		Reason:      reason,
		AffectsKeys: []string{"redis.config.complete"},
		Blocking:    true,
	})
}

func (c *evalContext) parseConfigFile(vpath string, preloaded []byte, activeStack []string) {
	vpath = path.Clean("/" + strings.TrimLeft(vpath, "/"))
	for _, ancestor := range activeStack {
		if ancestor == vpath {
			c.gaps = append(c.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-redis-include-cycle-%d", len(c.gaps)),
				Code:        "INCLUDE_CYCLE",
				Scope:       vpath,
				Reason:      "cyclic redis.conf include detected",
				AffectsKeys: []string{"redis.config.complete"},
				Blocking:    true,
			})
			return
		}
	}
	if len(activeStack) >= maxIncludeDepth {
		c.gaps = append(c.gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-redis-include-depth-%d", len(c.gaps)),
			Code:        "INCLUDE_DEPTH_EXCEEDED",
			Scope:       vpath,
			Reason:      fmt.Sprintf("include nesting depth exceeded %d", maxIncludeDepth),
			AffectsKeys: []string{"redis.config.complete"},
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
				ID:          fmt.Sprintf("gap-redis-include-read-%d", len(c.gaps)),
				Code:        "MISSING_INCLUDE",
				Scope:       vpath,
				Reason:      "included redis config could not be read",
				AffectsKeys: []string{"redis.config.complete"},
				Blocking:    true,
			})
			return
		}
	}

	nextStack := append(append([]string(nil), activeStack...), vpath)
	lines := strings.Split(string(data), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		src := fmt.Sprintf("%s:%d", vpath, lineNo)
		args, ok, empty := splitRedisArgs(rawLine)
		if empty {
			continue
		}
		if !ok {
			// Secret-safe syntax error: never echo raw line text or tokens.
			// Fail closed on auth evaluation because an unparseable directive may be requirepass/aclfile/user.
			c.recordSyntaxGap(src, "malformed redis directive syntax")
			c.markAuthAmbiguous(src)
			continue
		}

		kw := strings.ToLower(args[0])
		switch kw {
		case "include":
			if len(args) != 2 {
				c.gaps = append(c.gaps, ir.CoverageGap{
					ID:          fmt.Sprintf("gap-redis-invalid-include-%d", len(c.gaps)),
					Code:        "INVALID_INCLUDE",
					Scope:       src,
					Reason:      "include directive expects exactly 1 argument",
					AffectsKeys: []string{"redis.config.complete"},
					Blocking:    true,
				})
				continue
			}
			pattern := args[1]
			if !strings.HasPrefix(pattern, "/") {
				pattern = path.Join(c.baseDir, pattern)
			}
			matches, err := c.sfs.Glob(pattern)
			if err != nil || len(matches) == 0 {
				c.gaps = append(c.gaps, ir.CoverageGap{
					ID:          fmt.Sprintf("gap-redis-missing-include-%d", len(c.gaps)),
					Code:        "MISSING_INCLUDE",
					Scope:       pattern,
					Reason:      "include path or glob matched zero readable files",
					AffectsKeys: []string{"redis.config.complete"},
					Blocking:    true,
				})
				continue
			}
			sort.Strings(matches)
			for _, m := range matches {
				c.includeCount++
				if c.includeCount > maxIncludes {
					c.gaps = append(c.gaps, ir.CoverageGap{
						ID:          fmt.Sprintf("gap-redis-include-budget-%d", len(c.gaps)),
						Code:        "INCLUDE_BUDGET_EXCEEDED",
						Scope:       m,
						Reason:      fmt.Sprintf("exceeded %d included files", maxIncludes),
						AffectsKeys: []string{"redis.config.complete"},
						Blocking:    true,
					})
					break
				}
				c.parseConfigFile(m, nil, nextStack)
			}

		case "bind":
			if len(args) < 2 {
				c.recordSyntaxGap(src, "invalid bind directive arity")
				continue
			}
			if len(args) == 2 && args[1] == "" {
				// bind "" resets explicit bind to unset while preserving provenance.
				c.hasExplicitBind = false
				c.bindAddrs = nil
				c.bindSource = src
			} else {
				c.hasExplicitBind = true
				c.bindAddrs = append([]string(nil), args[1:]...)
				c.bindSource = src
			}

		case "protected-mode":
			if len(args) != 2 {
				c.recordSyntaxGap(src, "invalid protected-mode directive arity")
				c.hasProtectedMode = true
				c.protectedSource = src
				c.protectedMode = ir.TruthUnknown
				continue
			}
			c.hasProtectedMode = true
			c.protectedSource = src
			switch strings.ToLower(args[1]) {
			case "yes":
				c.protectedMode = ir.TruthTrue
			case "no":
				c.protectedMode = ir.TruthFalse
			default:
				c.recordSyntaxGap(src, "invalid protected-mode value (expected yes or no)")
				c.protectedMode = ir.TruthUnknown
			}

		case "requirepass":
			if len(args) != 2 {
				c.recordSyntaxGap(src, "invalid requirepass directive arity")
				c.markAuthAmbiguous(src)
				continue
			}
			if args[1] == "" {
				c.defUser.nopass = true
			} else {
				c.defUser.nopass = false
			}
			c.defUser.sources = append(c.defUser.sources, src)

		case "aclfile":
			if len(args) != 2 {
				c.recordSyntaxGap(src, "invalid aclfile directive arity")
				c.markAuthAmbiguous(src)
				continue
			}
			if args[1] == "" {
				c.aclFile = ""
				c.aclFileSource = ""
			} else {
				p := args[1]
				if !strings.HasPrefix(p, "/") {
					p = path.Join(c.baseDir, p)
				}
				c.aclFile = path.Clean("/" + strings.TrimLeft(p, "/"))
				c.aclFileSource = src
			}

		case "user":
			c.sawInlineUser = true
			if len(args) < 2 {
				c.recordSyntaxGap(src, "invalid user directive arity")
				c.markAuthAmbiguous(src)
				continue
			}
			if args[1] == "default" {
				applyACLUserTokens(&c.defUser, args[2:], src)
			}

		case "rename-command":
			if len(args) != 3 {
				c.recordSyntaxGap(src, "invalid rename-command directive arity")
				continue
			}
			cmdUpper := strings.ToUpper(args[1])
			if st, tracked := c.cmds[cmdUpper]; tracked {
				if args[2] == "" {
					st.disabled = true
					st.renamed = false
				} else {
					st.disabled = false
					st.renamed = true
				}
				st.source = src
			}

		case "enable-module-command":
			if len(args) != 2 {
				c.recordSyntaxGap(src, "invalid enable-module-command directive arity")
				continue
			}
			c.enableModuleCmd = strings.ToLower(args[1])
			c.enableModuleCmdSrc = src
		}
	}
}

func (c *evalContext) parseACLFile(vpath string, data []byte, u *defaultUserState) {
	lines := strings.Split(string(data), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		src := fmt.Sprintf("%s:%d", vpath, lineNo)
		args, ok, empty := splitRedisArgs(rawLine)
		if empty {
			continue
		}
		if !ok {
			c.recordSyntaxGap(src, "malformed redis acl directive syntax")
			c.markAuthAmbiguous(src)
			continue
		}
		// Per Redis acl.c, username "default" is case-sensitive.
		if strings.EqualFold(args[0], "user") && len(args) >= 2 && args[1] == "default" {
			applyACLUserTokens(u, args[2:], src)
		}
	}
}

// applyACLUserTokens applies Redis acl.c user tokens left-to-right without storing raw secrets.
// Per Redis acl.c (ACLCreateUser / ACLLoadFromFile), the first explicit "user default ..."
// declaration starts from disabled + nopass=false rather than inheriting implicit on+nopass.
func applyACLUserTokens(u *defaultUserState, tokens []string, src string) {
	if !u.explicitACL {
		u.explicitACL = true
		u.enabled = false
		u.nopass = false
	}
	for _, tok := range tokens {
		low := strings.ToLower(tok)
		switch {
		case low == "on":
			u.enabled = true
		case low == "off":
			u.enabled = false
		case low == "nopass":
			u.nopass = true
		case low == "resetpass":
			u.nopass = false
		case low == "reset":
			u.enabled = false
			u.nopass = false
		case strings.HasPrefix(tok, ">") && len(tok) > 1:
			u.nopass = false
		case strings.HasPrefix(tok, "#") && len(tok) > 1:
			u.nopass = false
		}
	}
	u.sources = append(u.sources, src)
}

// splitRedisArgs implements Redis config.c + sds.c sdssplitargs line splitting:
// - ONLY lines whose first non-whitespace char is '#' are comments (never mid-line '#').
// - Supports "..." (with \", \\, \n, \r, \t, \b, \a, \xHH escapes; \x<non-hex> yields literal 'x').
// - Supports '...' (with \' escape) and preserves empty quoted tokens ("").
// - Unquoted tokens consume any non-whitespace characters literally per Redis sds.c.
func splitRedisArgs(rawLine string) (args []string, ok bool, empty bool) {
	s := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
	if s == "" || s[0] == '#' {
		return nil, true, true
	}

	i := 0
	for i < len(s) {
		for i < len(s) && isRedisSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}

		var cur []byte
		switch s[i] {
		case '"':
			i++
			closed := false
			for i < len(s) {
				c := s[i]
				if c == '\\' {
					if i+1 >= len(s) {
						return nil, false, false
					}
					i++
					switch s[i] {
					case 'n':
						cur = append(cur, '\n')
					case 'r':
						cur = append(cur, '\r')
					case 't':
						cur = append(cur, '\t')
					case 'b':
						cur = append(cur, '\b')
					case 'a':
						cur = append(cur, '\a')
					case 'x':
						// Per Redis sds.c: \x followed by two hex digits decodes byte; otherwise literal 'x'.
						if i+2 < len(s) {
							hi, ok1 := fromHex(s[i+1])
							lo, ok2 := fromHex(s[i+2])
							if ok1 && ok2 {
								cur = append(cur, (hi<<4)|lo)
								i += 3
								continue
							}
						}
						cur = append(cur, 'x')
					default:
						cur = append(cur, s[i])
					}
					i++
					continue
				}
				if c == '"' {
					i++
					closed = true
					break
				}
				cur = append(cur, c)
				i++
			}
			if !closed {
				return nil, false, false
			}
			if i < len(s) && !isRedisSpace(s[i]) {
				return nil, false, false
			}
			args = append(args, string(cur))

		case '\'':
			i++
			closed := false
			for i < len(s) {
				c := s[i]
				if c == '\\' && i+1 < len(s) && s[i+1] == '\'' {
					cur = append(cur, '\'')
					i += 2
					continue
				}
				if c == '\'' {
					i++
					closed = true
					break
				}
				cur = append(cur, c)
				i++
			}
			if !closed {
				return nil, false, false
			}
			if i < len(s) && !isRedisSpace(s[i]) {
				return nil, false, false
			}
			args = append(args, string(cur))

		default:
			for i < len(s) && !isRedisSpace(s[i]) {
				cur = append(cur, s[i])
				i++
			}
			args = append(args, string(cur))
		}
	}

	if len(args) == 0 {
		return nil, true, true
	}
	return args, true, false
}

func isRedisSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func allLoopback(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, raw := range addrs {
		addr := strings.TrimPrefix(strings.TrimSpace(raw), "-")
		if strings.EqualFold(addr, "localhost") {
			continue
		}
		ip := net.ParseIP(addr)
		if ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return true
}

func boolToTruth(b bool) ir.TruthValue {
	if b {
		return ir.TruthTrue
	}
	return ir.TruthFalse
}
