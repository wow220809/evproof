package k8snode

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const maxKubeletConfigDropIns = 64

type kubeletEffective struct {
	// Effective values + provenance chains.
	anonymousAuth      bool
	anonymousAuthChain []string
	taintAnon          bool

	authorizationMode string
	authzChain        []string
	taintAuthz        bool

	readOnlyPort   int64
	readOnlyChain  []string
	taintROPort    bool

	clientCAFile   string
	clientCAChain  []string
	taintClientCA  bool

	staticPodPath      string
	staticPodPathChain []string
	taintStaticPodPath bool

	globalTainted bool
	gaps          []ir.CoverageGap
	unknowns      []ir.SymbolicUnknown
}

var kubeletFlagSpec = pflagSpec{
	boolFlags: map[string]bool{
		"anonymous-auth": true,
	},
	valueFlags: map[string]bool{
		"config":             true,
		"config-dir":         true,
		"authorization-mode": true,
		"read-only-port":     true,
		"pod-manifest-path":  true,
		"client-ca-file":     true,
	},
}

// resolveKubeletConfig implements Kubelet's 4-layer configuration precedence:
//
//	CLI Flags (ExecStart) > --config-dir (*.conf ONLY per KEP-3983) > --config YAML > Built-in Defaults
//
// Built-in defaults follow the conservative legacy/CIS baseline:
//   - authentication.anonymous.enabled = true
//   - authorization.mode = "AlwaysAllow"
//   - readOnlyPort = 0
//   - authentication.x509.clientCAFile = ""
//   - staticPodPath = ""
func resolveKubeletConfig(sfs snapshotfs.SnapshotFS, sys systemdResult) kubeletEffective {
	eff := kubeletEffective{
		anonymousAuth:      true,
		anonymousAuthChain: []string{"built-in:default(true)"},
		authorizationMode:  "AlwaysAllow",
		authzChain:         []string{"built-in:default(AlwaysAllow)"},
		readOnlyPort:       0,
		readOnlyChain:      []string{"built-in:default(0)"},
		clientCAFile:       "",
		clientCAChain:      []string{"built-in:default(empty)"},
		staticPodPath:      "",
		staticPodPathChain: []string{"built-in:default(empty)"},
		globalTainted:      sys.tainted,
	}

	if sys.tainted || len(sys.argv) == 0 {
		eff.globalTainted = true
		return eff
	}

	cliArgs := sys.argv[1:]
	flags := parsePFlags(cliArgs, kubeletFlagSpec)

	// Record CLI pflag errors first so truncated --config/--config-dir fails closed.
	flagHasError := make(map[string]bool, len(flags.errors))
	for idx, ferr := range flags.errors {
		flagHasError[ferr.flag] = true
		eff.recordFlagSyntaxError(sfs.Plane(), sys.execSource, ferr, idx)
	}

	// Layer 2: --config YAML (if specified and valid).
	if cfgPathRaw, ok := flags.values["config"]; ok && strings.TrimSpace(cfgPathRaw) != "" {
		cfgPath := path.Clean("/" + strings.TrimLeft(strings.TrimSpace(cfgPathRaw), "/"))
		eff.loadKubeletYAMLFile(sfs, cfgPath, "config")
	}

	// Layer 3: --config-dir (*.conf drop-ins ONLY per KEP-3983, lexicographical leaf-merge).
	if cfgDirRaw, ok := flags.values["config-dir"]; ok && strings.TrimSpace(cfgDirRaw) != "" {
		cfgDir := path.Clean("/" + strings.TrimLeft(strings.TrimSpace(cfgDirRaw), "/"))
		entries, err := sfs.ListDir(cfgDir)
		if err != nil {
			eff.taintAllConfig(sfs.Plane(), "MISSING_KUBELET_CONFIG", cfgDir, "kubelet --config-dir could not be listed from snapshot")
		} else {
			var confFiles []string
			for _, ent := range entries {
				// Per KEP-3983: Kubelet --config-dir loads ONLY regular *.conf files;
				// *.yaml, *.yml, *.json and subdirectories are strictly ignored.
				if ent.IsDir || !strings.HasSuffix(ent.Name, ".conf") {
					continue
				}
				confFiles = append(confFiles, path.Join(cfgDir, ent.Name))
			}
			if len(confFiles) > maxKubeletConfigDropIns {
				eff.taintAllConfig(sfs.Plane(), "KUBELET_CONFIG_BUDGET_EXCEEDED", cfgDir,
					fmt.Sprintf("kubelet --config-dir exceeded %d drop-in files", maxKubeletConfigDropIns))
			} else {
				sort.Strings(confFiles)
				for _, p := range confFiles {
					eff.loadKubeletYAMLFile(sfs, p, "config-dir")
				}
			}
		}
	}

	// Layer 4: CLI flags (highest precedence, overriding --config-dir and --config).
	cliSrc := sys.execSource + ":cli"
	if val, ok := flags.bools["anonymous-auth"]; ok && !flagHasError["anonymous-auth"] {
		eff.anonymousAuth = val
		eff.anonymousAuthChain = append(eff.anonymousAuthChain, fmt.Sprintf("%s(--anonymous-auth=%t)", cliSrc, val))
	}
	if val, ok := flags.values["authorization-mode"]; ok && !flagHasError["authorization-mode"] {
		eff.authorizationMode = val
		eff.authzChain = append(eff.authzChain, fmt.Sprintf("%s(--authorization-mode=%s)", cliSrc, val))
	}
	if allRO, ok := flags.allValues["read-only-port"]; ok && len(allRO) > 0 && !flagHasError["read-only-port"] {
		var lastPort int64
		validAll := true
		for _, rawVal := range allRO {
			port, err := strconv.ParseInt(strings.TrimSpace(rawVal), 10, 64)
			if err != nil || port < 0 || port > 65535 {
				validAll = false
				break
			}
			lastPort = port
		}
		if !validAll {
			eff.taintROPort = true
			eff.gaps = append(eff.gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-k8snode-roport-syntax-%d", len(eff.gaps)),
				Code:        "SYNTAX_ERROR",
				Scope:       cliSrc,
				Reason:      "invalid --read-only-port value (must be integer 0..65535)",
				AffectsKeys: []string{"k8s.kubelet.read_only_port_enabled", "k8s.node.config.complete"},
				Blocking:    true,
			})
			eff.unknowns = append(eff.unknowns, ir.SymbolicUnknown{
				ID:            fmt.Sprintf("unk-k8snode-roport-syntax-%d", len(eff.unknowns)),
				Symbol:        cliSrc + "(--read-only-port)",
				Reason:        "invalid_read_only_port",
				RequiredPlane: sfs.Plane(),
				AffectsKeys:   []string{"k8s.kubelet.read_only_port_enabled"},
				Blocking:      true,
			})
		} else {
			eff.readOnlyPort = lastPort
			eff.readOnlyChain = append(eff.readOnlyChain, fmt.Sprintf("%s(--read-only-port=%d)", cliSrc, lastPort))
		}
	}
	if val, ok := flags.values["client-ca-file"]; ok && !flagHasError["client-ca-file"] {
		eff.clientCAFile = val
		eff.clientCAChain = append(eff.clientCAChain, fmt.Sprintf("%s(--client-ca-file)", cliSrc))
	}
	if val, ok := flags.values["pod-manifest-path"]; ok && !flagHasError["pod-manifest-path"] {
		eff.staticPodPath = val
		eff.staticPodPathChain = append(eff.staticPodPathChain, fmt.Sprintf("%s(--pod-manifest-path)", cliSrc))
	}

	return eff
}

func (e *kubeletEffective) recordFlagSyntaxError(plane ir.Plane, execSource string, ferr pflagError, idx int) {
	scope := execSource + ":cli"
	switch ferr.flag {
	case "anonymous-auth":
		e.taintAnon = true
		e.addTargetedSyntaxGap(plane, scope, ferr.flag, ferr.reason, []string{"k8s.kubelet.anonymous_auth"}, idx)
	case "authorization-mode":
		e.taintAuthz = true
		e.addTargetedSyntaxGap(plane, scope, ferr.flag, ferr.reason, []string{"k8s.kubelet.authorization_mode"}, idx)
	case "read-only-port":
		e.taintROPort = true
		e.addTargetedSyntaxGap(plane, scope, ferr.flag, ferr.reason, []string{"k8s.kubelet.read_only_port_enabled"}, idx)
	case "client-ca-file":
		e.taintClientCA = true
		e.addTargetedSyntaxGap(plane, scope, ferr.flag, ferr.reason, []string{"k8s.kubelet.client_ca_configured"}, idx)
	case "pod-manifest-path":
		e.taintStaticPodPath = true
		e.addTargetedSyntaxGap(plane, scope, ferr.flag, ferr.reason, []string{
			"k8s.kubelet.static_pod_path",
			"k8s.apiserver.static_pod_present",
			"k8s.apiserver.anonymous_auth",
			"k8s.apiserver.client_ca_configured",
		}, idx)
	default:
		// --config or --config-dir truncated: could have set any kubelet or staticPodPath field.
		e.taintAllConfig(plane, "SYNTAX_ERROR", scope, ferr.reason)
	}
}

func (e *kubeletEffective) addTargetedSyntaxGap(plane ir.Plane, scope, flagName, reason string, semanticKeys []string, idx int) {
	gapAffects := append(append([]string(nil), semanticKeys...), "k8s.node.config.complete")
	e.gaps = append(e.gaps, ir.CoverageGap{
		ID:          fmt.Sprintf("gap-k8snode-flag-%s-%d", flagName, idx),
		Code:        "SYNTAX_ERROR",
		Scope:       scope,
		Reason:      reason,
		AffectsKeys: gapAffects,
		Blocking:    true,
	})
	e.unknowns = append(e.unknowns, ir.SymbolicUnknown{
		ID:            fmt.Sprintf("unk-k8snode-flag-%s-%d", flagName, idx),
		Symbol:        fmt.Sprintf("%s(--%s)", scope, flagName),
		Reason:        "invalid_cli_flag",
		RequiredPlane: plane,
		AffectsKeys:   semanticKeys,
		Blocking:      true,
	})
}

func (e *kubeletEffective) taintAllConfig(plane ir.Plane, code, scope, reason string) {
	e.globalTainted = true
	e.gaps = append(e.gaps, ir.CoverageGap{
		ID:          fmt.Sprintf("gap-k8snode-cfg-%d", len(e.gaps)),
		Code:        code,
		Scope:       scope,
		Reason:      reason,
		AffectsKeys: allK8sNodeFactKeys(),
		Blocking:    true,
	})
	e.unknowns = append(e.unknowns, ir.SymbolicUnknown{
		ID:            fmt.Sprintf("unk-k8snode-cfg-%d", len(e.unknowns)),
		Symbol:        scope,
		Reason:        strings.ToLower(code),
		RequiredPlane: plane,
		AffectsKeys:   allK8sSemanticFactKeys(),
		Blocking:      true,
	})
}

func (e *kubeletEffective) loadKubeletYAMLFile(sfs snapshotfs.SnapshotFS, vpath string, layer string) {
	data, _, err := sfs.ReadFile(vpath)
	if err != nil {
		e.taintAllConfig(sfs.Plane(), "MISSING_KUBELET_CONFIG", vpath, fmt.Sprintf("kubelet %s file could not be read from snapshot", layer))
		return
	}
	parsed, err := parseYAMLSubset(data)
	if err != nil {
		e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, fmt.Sprintf("kubelet %s YAML parse error: %v", layer, err))
		return
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, fmt.Sprintf("kubelet %s root must be a YAML mapping", layer))
		return
	}

	// Leaf-level merge: only explicitly present leaf fields overwrite prior layers,
	// preserving sibling keys such as authentication.x509.clientCAFile across KEP-3983 drop-ins.
	if authRaw, exists := root["authentication"]; exists && authRaw != nil {
		authMap, ok := authRaw.(map[string]any)
		if !ok {
			e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authentication field must be a mapping")
			return
		}
		if anonRaw, exists := authMap["anonymous"]; exists && anonRaw != nil {
			anonMap, ok := anonRaw.(map[string]any)
			if !ok {
				e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authentication.anonymous field must be a mapping")
				return
			}
			if enabledRaw, exists := anonMap["enabled"]; exists && enabledRaw != nil {
				b, ok := enabledRaw.(bool)
				if !ok {
					e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authentication.anonymous.enabled must be a boolean")
					return
				}
				e.anonymousAuth = b
				e.anonymousAuthChain = append(e.anonymousAuthChain, fmt.Sprintf("%s:authentication.anonymous.enabled=%t", vpath, b))
			}
		}
		if x509Raw, exists := authMap["x509"]; exists && x509Raw != nil {
			x509Map, ok := x509Raw.(map[string]any)
			if !ok {
				e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authentication.x509 field must be a mapping")
				return
			}
			if caRaw, exists := x509Map["clientCAFile"]; exists {
				if caRaw == nil {
					e.clientCAFile = ""
					e.clientCAChain = append(e.clientCAChain, fmt.Sprintf("%s:authentication.x509.clientCAFile=empty", vpath))
				} else if s, ok := caRaw.(string); ok {
					e.clientCAFile = s
					e.clientCAChain = append(e.clientCAChain, fmt.Sprintf("%s:authentication.x509.clientCAFile", vpath))
				} else {
					e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authentication.x509.clientCAFile must be a string")
					return
				}
			}
		}
	}

	if authzRaw, exists := root["authorization"]; exists && authzRaw != nil {
		authzMap, ok := authzRaw.(map[string]any)
		if !ok {
			e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authorization field must be a mapping")
			return
		}
		if modeRaw, exists := authzMap["mode"]; exists && modeRaw != nil {
			s, ok := modeRaw.(string)
			if !ok {
				e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "authorization.mode must be a string")
				return
			}
			e.authorizationMode = s
			e.authzChain = append(e.authzChain, fmt.Sprintf("%s:authorization.mode=%s", vpath, s))
		}
	}

	if roRaw, exists := root["readOnlyPort"]; exists && roRaw != nil {
		port, ok := asInt64(roRaw)
		if !ok || port < 0 || port > 65535 {
			e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "readOnlyPort must be an integer in 0..65535")
			return
		}
		e.readOnlyPort = port
		e.readOnlyChain = append(e.readOnlyChain, fmt.Sprintf("%s:readOnlyPort=%d", vpath, port))
	}

	if spRaw, exists := root["staticPodPath"]; exists {
		if spRaw == nil {
			e.staticPodPath = ""
			e.staticPodPathChain = append(e.staticPodPathChain, fmt.Sprintf("%s:staticPodPath=empty", vpath))
		} else if s, ok := spRaw.(string); ok {
			e.staticPodPath = s
			e.staticPodPathChain = append(e.staticPodPathChain, fmt.Sprintf("%s:staticPodPath", vpath))
		} else {
			e.taintAllConfig(sfs.Plane(), "SYNTAX_ERROR", vpath, "staticPodPath must be a string")
			return
		}
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if x == float64(int64(x)) {
			return int64(x), true
		}
		return 0, false
	default:
		return 0, false
	}
}
