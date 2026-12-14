package nginx

import (
	"fmt"
	"path"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const (
	evaluatorName   = "evproof-nginx-ast/v1"
	maxIncludes     = 64
	maxIncludeDepth = 16
)

// Options configures Nginx configuration evaluation on SnapshotFS.
type Options struct {
	MainConfig string // defaults to "/etc/nginx/nginx.conf"
	Prefix     string // defaults to directory of MainConfig
}

type headerEntry struct {
	name   string
	source string
}

type evalContext struct {
	sfs           snapshotfs.SnapshotFS
	prefix        string
	includeCount  int
	gaps          []ir.CoverageGap
	unknowns      []ir.SymbolicUnknown
	leafScopes    int
	hstsMissingAt []string
	hstsKeptAt    []string
	http2Enabled  bool
	http2Sources  []string
	serverCount   int
}

// Evaluate parses the Nginx configuration tree rooted at opts.MainConfig inside sfs,
// expands include globs in deterministic lexicographical order, computes effective
// add_header inheritance-with-reset (including nested locations and if blocks) and
// HTTP/2 semantics, and writes a canonical EvidenceAtom into w.
func Evaluate(w ledger.Writer, sfs snapshotfs.SnapshotFS, opts Options) (ir.EvidenceAtom, error) {
	if w == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("ledger writer must be non-nil")
	}
	if sfs == nil {
		return ir.EvidenceAtom{}, fmt.Errorf("snapshotfs must be non-nil")
	}
	mainCfg := strings.TrimSpace(opts.MainConfig)
	if mainCfg == "" {
		mainCfg = "/etc/nginx/nginx.conf"
	}
	// Canonicalize mainCfg so self-include cycles match activeStack on first recursion.
	mainCfg = path.Clean("/" + strings.TrimLeft(mainCfg, "/"))

	prefix := strings.TrimSpace(opts.Prefix)
	if prefix == "" {
		prefix = path.Dir(mainCfg)
	} else {
		prefix = path.Clean("/" + strings.TrimLeft(prefix, "/"))
	}

	mainBytes, mainSHA, err := sfs.ReadFile(mainCfg)
	if err != nil {
		return ir.EvidenceAtom{}, fmt.Errorf("read main nginx config %q: %w", mainCfg, err)
	}

	ctx := &evalContext{
		sfs:    sfs,
		prefix: prefix,
	}

	nodes, err := ctx.loadAndExpand(mainCfg, mainBytes, nil)
	if err != nil {
		return ir.EvidenceAtom{}, err
	}

	ctx.walkTop(nodes)

	configComplete := len(ctx.gaps) == 0
	var hstsPolarity ir.TruthValue
	var hstsChain []string
	if ctx.leafScopes == 0 {
		// Guard against vacuous TRUE when no server/location scopes exist.
		hstsPolarity = ir.TruthUnknown
	} else if len(ctx.hstsMissingAt) > 0 {
		hstsPolarity = ir.TruthFalse
		hstsChain = ctx.hstsMissingAt
	} else {
		hstsPolarity = ir.TruthTrue
		hstsChain = ctx.hstsKeptAt
	}

	var http2Polarity ir.TruthValue
	if ctx.serverCount == 0 {
		http2Polarity = ir.TruthUnknown
	} else if ctx.http2Enabled {
		http2Polarity = ir.TruthTrue
	} else {
		http2Polarity = ir.TruthFalse
	}

	facts := []ir.Fact{
		{
			Key:           "nginx.http2.enabled",
			Value:         ctx.http2Enabled,
			Polarity:      http2Polarity,
			OverrideChain: ctx.http2Sources,
		},
		{
			Key:           "nginx.security_header.hsts_effective",
			Value:         hstsPolarity == ir.TruthTrue,
			Polarity:      hstsPolarity,
			OverrideChain: hstsChain,
		},
		{
			Key:      "nginx.config.complete",
			Value:    configComplete,
			Polarity: boolToTruth(configComplete),
		},
		{
			Key:      "nginx.evaluated_scopes",
			Value:    int64(ctx.leafScopes),
			Polarity: ir.TruthTrue,
		},
	}

	atom := ir.EvidenceAtom{
		Plane:    sfs.Plane(),
		Strength: ir.StrengthConfiguredIntent,
		Subject: ir.Subject{
			TargetID:  sfs.RootID(),
			Component: "nginx",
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

func (c *evalContext) loadAndExpand(vpath string, preloaded []byte, activeStack []string) ([]*Directive, error) {
	vpath = path.Clean("/" + strings.TrimLeft(vpath, "/"))
	for _, ancestor := range activeStack {
		if ancestor == vpath {
			c.gaps = append(c.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-nginx-include-cycle-%d", len(c.gaps)),
				Code:        "INCLUDE_CYCLE",
				Scope:       vpath,
				Reason:      "cyclic nginx include detected",
				AffectsKeys: []string{"nginx.config.complete"},
				Blocking:    true,
			})
			return nil, nil
		}
	}
	if len(activeStack) >= maxIncludeDepth {
		c.gaps = append(c.gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-nginx-include-depth-%d", len(c.gaps)),
			Code:        "INCLUDE_DEPTH_EXCEEDED",
			Scope:       vpath,
			Reason:      fmt.Sprintf("include nesting depth exceeded %d", maxIncludeDepth),
			AffectsKeys: []string{"nginx.config.complete"},
			Blocking:    true,
		})
		return nil, nil
	}

	var data []byte
	if preloaded != nil {
		data = preloaded
	} else {
		var err error
		data, _, err = c.sfs.ReadFile(vpath)
		if err != nil {
			c.gaps = append(c.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-nginx-include-read-%d", len(c.gaps)),
				Code:        "MISSING_INCLUDE",
				Scope:       vpath,
				Reason:      err.Error(),
				AffectsKeys: []string{"nginx.config.complete"},
				Blocking:    true,
			})
			return nil, nil
		}
	}

	nodes, err := Parse(string(data), vpath)
	if err != nil {
		return nil, err
	}

	nextStack := append(append([]string(nil), activeStack...), vpath)
	return c.expandNodes(nodes, nextStack)
}

func (c *evalContext) expandNodes(nodes []*Directive, activeStack []string) ([]*Directive, error) {
	var out []*Directive
	for _, n := range nodes {
		if n.Name == "include" {
			if len(n.Args) != 1 {
				c.gaps = append(c.gaps, ir.CoverageGap{
					ID:          fmt.Sprintf("gap-nginx-invalid-include-%d", len(c.gaps)),
					Code:        "INVALID_INCLUDE",
					Scope:       fmt.Sprintf("%s:%d", n.Path, n.Line),
					Reason:      "include directive expects exactly 1 argument",
					AffectsKeys: []string{"nginx.config.complete"},
					Blocking:    true,
				})
				continue
			}
			pattern := n.Args[0]
			if !strings.HasPrefix(pattern, "/") {
				pattern = path.Join(c.prefix, pattern)
			}
			matches, err := c.sfs.Glob(pattern)
			if err != nil || len(matches) == 0 {
				reason := "include glob matched zero files"
				if err != nil {
					reason = err.Error()
				}
				c.gaps = append(c.gaps, ir.CoverageGap{
					ID:          fmt.Sprintf("gap-nginx-missing-include-%d", len(c.gaps)),
					Code:        "MISSING_INCLUDE",
					Scope:       pattern,
					Reason:      reason,
					AffectsKeys: []string{"nginx.config.complete"},
					Blocking:    true,
				})
				continue
			}
			for _, m := range matches {
				c.includeCount++
				if c.includeCount > maxIncludes {
					c.gaps = append(c.gaps, ir.CoverageGap{
						ID:          fmt.Sprintf("gap-nginx-include-budget-%d", len(c.gaps)),
						Code:        "INCLUDE_BUDGET_EXCEEDED",
						Scope:       m,
						Reason:      fmt.Sprintf("exceeded %d included files", maxIncludes),
						AffectsKeys: []string{"nginx.config.complete"},
						Blocking:    true,
					})
					break
				}
				sub, err := c.loadAndExpand(m, nil, activeStack)
				if err != nil {
					return nil, err
				}
				out = append(out, sub...)
			}
			continue
		}

		if len(n.Children) > 0 {
			expanded, err := c.expandNodes(n.Children, activeStack)
			if err != nil {
				return nil, err
			}
			n.Children = expanded
		}
		out = append(out, n)
	}
	return out, nil
}

func (c *evalContext) walkTop(nodes []*Directive) {
	for _, n := range nodes {
		if n.Name == "http" {
			c.evalHTTP(n)
		}
	}
}

func (c *evalContext) evalHTTP(httpNode *Directive) {
	httpHeaders := collectDirectAddHeaders(httpNode.Children)
	httpHTTP2, httpHTTP2Src := collectHTTP2Directive(httpNode.Children)

	for _, n := range httpNode.Children {
		if n.Name == "server" {
			c.evalServer(n, httpHeaders, httpHTTP2, httpHTTP2Src)
		}
	}
}

func (c *evalContext) evalServer(srv *Directive, parentHeaders []headerEntry, parentHTTP2 *bool, parentHTTP2Src string) {
	c.serverCount++

	// Nginx add_header inheritance WITH RESET: if server defines any add_header, parent headers are cleared.
	srvHeaders := effectiveAddHeaders(parentHeaders, srv.Children)

	// HTTP/2 effective semantics: server-level "http2 off;" overrides http-level "http2 on;",
	// while legacy "listen ... http2" enables HTTP/2 for this server.
	srvHTTP2 := false
	srvHTTP2Src := ""
	if parentHTTP2 != nil {
		srvHTTP2 = *parentHTTP2
		srvHTTP2Src = parentHTTP2Src
	}
	if localHTTP2, localSrc := collectHTTP2Directive(srv.Children); localHTTP2 != nil {
		srvHTTP2 = *localHTTP2
		srvHTTP2Src = localSrc
	}
	for _, ch := range srv.Children {
		if ch.Name == "listen" {
			for _, arg := range ch.Args {
				if arg == "http2" {
					srvHTTP2 = true
					srvHTTP2Src = fmt.Sprintf("%s:%d", ch.Path, ch.Line)
				}
			}
		}
	}
	if srvHTTP2 {
		c.http2Enabled = true
		if srvHTTP2Src != "" {
			c.http2Sources = append(c.http2Sources, srvHTTP2Src)
		}
	}

	var locations []*Directive
	var ifBlocks []*Directive
	hasCatchAllLocation := false
	for _, ch := range srv.Children {
		switch ch.Name {
		case "location":
			locations = append(locations, ch)
			if len(ch.Args) == 1 && ch.Args[0] == "/" {
				hasCatchAllLocation = true
			}
		case "if":
			ifBlocks = append(ifBlocks, ch)
		}
	}

	// Evaluate server fallback scope whenever there is no catch-all "location /".
	if !hasCatchAllLocation {
		c.recordLeafHeaderScope(fmt.Sprintf("server@%s:%d", srv.Path, srv.Line), srvHeaders, srv.Children)
	}
	for _, ifb := range ifBlocks {
		ifHeaders := effectiveAddHeaders(srvHeaders, ifb.Children)
		label := fmt.Sprintf("if(%s)@%s:%d", strings.Join(ifb.Args, " "), ifb.Path, ifb.Line)
		c.recordLeafHeaderScope(label, ifHeaders, ifb.Children)
	}
	for _, loc := range locations {
		c.evalLocation(loc, srvHeaders)
	}
}

// evalLocation recursively evaluates nested location blocks and if blocks inside location.
func (c *evalContext) evalLocation(loc *Directive, parentHeaders []headerEntry) {
	locHeaders := effectiveAddHeaders(parentHeaders, loc.Children)
	label := fmt.Sprintf("location(%s)@%s:%d", strings.Join(loc.Args, " "), loc.Path, loc.Line)
	c.recordLeafHeaderScope(label, locHeaders, loc.Children)

	for _, ch := range loc.Children {
		switch ch.Name {
		case "location":
			c.evalLocation(ch, locHeaders)
		case "if":
			ifHeaders := effectiveAddHeaders(locHeaders, ch.Children)
			ifLabel := fmt.Sprintf("if(%s)@%s:%d", strings.Join(ch.Args, " "), ch.Path, ch.Line)
			c.recordLeafHeaderScope(ifLabel, ifHeaders, ch.Children)
		}
	}
}

func (c *evalContext) recordLeafHeaderScope(scopeLabel string, effHeaders []headerEntry, localDirectives []*Directive) {
	c.leafScopes++
	for _, h := range effHeaders {
		if strings.EqualFold(h.name, "Strict-Transport-Security") {
			c.hstsKeptAt = append(c.hstsKeptAt, fmt.Sprintf("%s<-%s", scopeLabel, h.source))
			return
		}
	}
	localH := collectDirectAddHeaders(localDirectives)
	if len(localH) > 0 {
		c.hstsMissingAt = append(c.hstsMissingAt, fmt.Sprintf("%s(reset_by:%s)", scopeLabel, localH[0].source))
	} else {
		c.hstsMissingAt = append(c.hstsMissingAt, scopeLabel)
	}
}

func collectDirectAddHeaders(children []*Directive) []headerEntry {
	var out []headerEntry
	for _, ch := range children {
		if ch.Name == "add_header" && len(ch.Args) >= 2 {
			out = append(out, headerEntry{
				name:   ch.Args[0],
				source: fmt.Sprintf("%s:%d", ch.Path, ch.Line),
			})
		}
	}
	return out
}

func effectiveAddHeaders(inherited []headerEntry, children []*Directive) []headerEntry {
	local := collectDirectAddHeaders(children)
	if len(local) > 0 {
		return local
	}
	return inherited
}

func collectHTTP2Directive(children []*Directive) (*bool, string) {
	var val *bool
	src := ""
	for _, ch := range children {
		if ch.Name == "http2" && len(ch.Args) == 1 {
			v := strings.EqualFold(ch.Args[0], "on")
			if v || strings.EqualFold(ch.Args[0], "off") {
				b := v
				val = &b
				src = fmt.Sprintf("%s:%d", ch.Path, ch.Line)
			}
		}
	}
	return val, src
}

func boolToTruth(b bool) ir.TruthValue {
	if b {
		return ir.TruthTrue
	}
	return ir.TruthFalse
}
