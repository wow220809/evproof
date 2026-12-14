package k8snode

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

const maxStaticPodFiles = 64

type apiserverEffective struct {
	present       bool
	presentPol    ir.TruthValue
	presentChain  []string

	anonymousAuth      bool
	anonymousAuthPol   ir.TruthValue
	anonymousAuthChain []string

	clientCA      bool
	clientCAPol   ir.TruthValue
	clientCAChain []string

	gaps     []ir.CoverageGap
	unknowns []ir.SymbolicUnknown
}

var apiserverFlagSpec = pflagSpec{
	boolFlags: map[string]bool{
		"anonymous-auth": true,
	},
	valueFlags: map[string]bool{
		"client-ca-file": true,
	},
}

var apiserverFactKeys = []string{
	"k8s.apiserver.static_pod_present",
	"k8s.apiserver.anonymous_auth",
	"k8s.apiserver.client_ca_configured",
}

// resolveStaticPodApiserver discovers and evaluates a kube-apiserver Static Pod
// strictly from Kubelet's effective staticPodPath (never hardcoded fallback paths).
func resolveStaticPodApiserver(sfs snapshotfs.SnapshotFS, staticPodPath string, upstreamTainted bool) apiserverEffective {
	if upstreamTainted {
		return apiserverEffective{
			present:            false,
			presentPol:         ir.TruthUnknown,
			presentChain:       []string{"tainted:upstream-kubelet-config-incomplete"},
			anonymousAuth:      false,
			anonymousAuthPol:   ir.TruthUnknown,
			anonymousAuthChain: []string{"tainted:upstream-kubelet-config-incomplete"},
			clientCA:           false,
			clientCAPol:        ir.TruthUnknown,
			clientCAChain:      []string{"tainted:upstream-kubelet-config-incomplete"},
		}
	}

	trimmedPath := strings.TrimSpace(staticPodPath)
	if trimmedPath == "" {
		// Healthy worker node with no staticPodPath configured.
		return apiserverEffective{
			present:            false,
			presentPol:         ir.TruthFalse,
			presentChain:       []string{"kubelet:staticPodPath=empty"},
			anonymousAuth:      false,
			anonymousAuthPol:   ir.TruthUnknown,
			anonymousAuthChain: []string{"kubelet:staticPodPath=empty"},
			clientCA:           false,
			clientCAPol:        ir.TruthUnknown,
			clientCAChain:      []string{"kubelet:staticPodPath=empty"},
		}
	}

	cleanPath := path.Clean("/" + strings.TrimLeft(trimmedPath, "/"))

	type manifestCandidate struct {
		vpath     string
		preloaded []byte
	}
	var candidates []manifestCandidate

	entries, listErr := sfs.ListDir(cleanPath)
	if listErr == nil {
		for _, ent := range entries {
			// Skip subdirectories and hidden dotfiles (per kubelet file source semantics).
			if ent.IsDir || strings.HasPrefix(ent.Name, ".") {
				continue
			}
			candidates = append(candidates, manifestCandidate{
				vpath: path.Join(cleanPath, ent.Name),
			})
		}
		if len(candidates) > maxStaticPodFiles {
			return degradeApiserver(sfs.Plane(), "STATIC_POD_BUDGET_EXCEEDED", cleanPath,
				fmt.Sprintf("staticPodPath exceeded %d manifest files", maxStaticPodFiles))
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].vpath < candidates[j].vpath })
	} else {
		// DirFS.ListDir returns a plain "not a directory" error when pointing at a single file.
		// On non-NotExist errors, attempt single-file manifest fallback per kubelet --pod-manifest-path semantics.
		if !errors.Is(listErr, os.ErrNotExist) {
			data, _, readErr := sfs.ReadFile(cleanPath)
			if readErr == nil {
				candidates = append(candidates, manifestCandidate{
					vpath:     cleanPath,
					preloaded: data,
				})
			} else {
				return degradeApiserver(sfs.Plane(), "MISSING_STATIC_POD_DIR", cleanPath,
					"configured staticPodPath could not be listed or read from snapshot")
			}
		} else {
			return degradeApiserver(sfs.Plane(), "MISSING_STATIC_POD_DIR", cleanPath,
				"configured staticPodPath does not exist in snapshot")
		}
	}

	var matchedManifests []string
	var foundCmd []string
	var foundArgs []string
	duplicateContainer := false
	var parseErrPath string
	var parseErrMsg string

	for _, cand := range candidates {
		data := cand.preloaded
		if data == nil {
			var err error
			data, _, err = sfs.ReadFile(cand.vpath)
			if err != nil {
				parseErrPath = cand.vpath
				parseErrMsg = "static pod manifest could not be read from snapshot"
				continue
			}
		}
		parsed, err := parseYAMLSubset(data)
		if err != nil {
			parseErrPath = cand.vpath
			parseErrMsg = fmt.Sprintf("static pod manifest YAML parse error: %v", err)
			continue
		}
		root, ok := parsed.(map[string]any)
		if !ok {
			parseErrPath = cand.vpath
			parseErrMsg = "static pod manifest root must be a YAML mapping"
			continue
		}

		cmd, args, matched, dupContainer, cerr := extractApiserverContainer(root)
		if cerr != nil {
			parseErrPath = cand.vpath
			parseErrMsg = fmt.Sprintf("static pod manifest container error: %v", cerr)
			continue
		}
		if matched {
			matchedManifests = append(matchedManifests, cand.vpath)
			foundCmd = cmd
			foundArgs = args
			if dupContainer {
				duplicateContainer = true
			}
		}
	}

	if parseErrPath != "" {
		return degradeApiserver(sfs.Plane(), "STATIC_POD_PARSE_ERROR", parseErrPath, parseErrMsg)
	}

	if len(matchedManifests) == 0 {
		return apiserverEffective{
			present:            false,
			presentPol:         ir.TruthFalse,
			presentChain:       []string{cleanPath},
			anonymousAuth:      false,
			anonymousAuthPol:   ir.TruthUnknown,
			anonymousAuthChain: []string{cleanPath},
			clientCA:           false,
			clientCAPol:        ir.TruthUnknown,
			clientCAChain:      []string{cleanPath},
		}
	}

	// Fail closed when multiple kube-apiserver manifests or containers coexist in staticPodPath
	// (e.g. kube-apiserver.yaml alongside kube-apiserver.yaml.bak).
	if len(matchedManifests) > 1 || duplicateContainer {
		reason := "DUPLICATE_APISERVER_MANIFEST"
		if len(matchedManifests) == 1 && duplicateContainer {
			reason = "DUPLICATE_APISERVER_CONTAINER"
		}
		return apiserverEffective{
			present:            true,
			presentPol:         ir.TruthTrue,
			presentChain:       matchedManifests,
			anonymousAuth:      false,
			anonymousAuthPol:   ir.TruthUnknown,
			anonymousAuthChain: matchedManifests,
			clientCA:           false,
			clientCAPol:        ir.TruthUnknown,
			clientCAChain:      matchedManifests,
			unknowns: []ir.SymbolicUnknown{
				{
					ID:            "unk-k8snode-apiserver-duplicate",
					Symbol:        strings.Join(matchedManifests, ","),
					Reason:        reason,
					RequiredPlane: ir.PlaneHostRuntime,
					AffectsKeys:   []string{"k8s.apiserver.anonymous_auth", "k8s.apiserver.client_ca_configured"},
					Blocking:      true,
				},
			},
		}
	}

	foundManifest := matchedManifests[0]

	res := apiserverEffective{
		present:      true,
		presentPol:   ir.TruthTrue,
		presentChain: []string{foundManifest},
	}

	argv := make([]string, 0, len(foundCmd)+len(foundArgs))
	argv = append(argv, foundCmd...)
	argv = append(argv, foundArgs...)

	// Detect shell-wrapped static pod commands (e.g. /bin/sh -c "...").
	if isShellWrappedCommand(argv) {
		res.anonymousAuth = false
		res.anonymousAuthPol = ir.TruthUnknown
		res.anonymousAuthChain = []string{foundManifest + ":shell-wrapped"}
		res.clientCA = false
		res.clientCAPol = ir.TruthUnknown
		res.clientCAChain = []string{foundManifest + ":shell-wrapped"}
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-apiserver-shell-wrapped",
			Symbol:        foundManifest,
			Reason:        "SHELL_WRAPPED_COMMAND",
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   []string{"k8s.apiserver.anonymous_auth", "k8s.apiserver.client_ca_configured"},
			Blocking:      true,
		})
		return res
	}

	// Skip executable name when command is specified; parse flags via shared Go pflag helper.
	flagTokens := argv
	if len(foundCmd) > 0 && len(flagTokens) > 0 && !strings.HasPrefix(flagTokens[0], "-") {
		flagTokens = flagTokens[1:]
	}
	flags := parsePFlags(flagTokens, apiserverFlagSpec)

	flagErrs := make(map[string]pflagError)
	for _, ferr := range flags.errors {
		flagErrs[ferr.flag] = ferr
	}

	// kube-apiserver default: --anonymous-auth=true unless explicitly disabled.
	if ferr, bad := flagErrs["anonymous-auth"]; bad {
		res.anonymousAuth = false
		res.anonymousAuthPol = ir.TruthUnknown
		res.anonymousAuthChain = []string{foundManifest + ":syntax-error"}
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          "gap-k8snode-apiserver-anon-syntax",
			Code:        "SYNTAX_ERROR",
			Scope:       foundManifest,
			Reason:      ferr.reason,
			AffectsKeys: []string{"k8s.apiserver.anonymous_auth", "k8s.node.config.complete"},
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-apiserver-anon-syntax",
			Symbol:        foundManifest + "(--anonymous-auth)",
			Reason:        "invalid_apiserver_flag",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   []string{"k8s.apiserver.anonymous_auth"},
			Blocking:      true,
		})
	} else if val, ok := flags.bools["anonymous-auth"]; ok {
		res.anonymousAuth = val
		res.anonymousAuthPol = boolToTruth(val)
		res.anonymousAuthChain = []string{fmt.Sprintf("%s(--anonymous-auth=%t)", foundManifest, val)}
	} else {
		res.anonymousAuth = true
		res.anonymousAuthPol = ir.TruthTrue
		res.anonymousAuthChain = []string{"built-in:apiserver-default(true)"}
	}

	// kube-apiserver default: --client-ca-file is empty (unconfigured).
	if ferr, bad := flagErrs["client-ca-file"]; bad {
		res.clientCA = false
		res.clientCAPol = ir.TruthUnknown
		res.clientCAChain = []string{foundManifest + ":syntax-error"}
		res.gaps = append(res.gaps, ir.CoverageGap{
			ID:          "gap-k8snode-apiserver-ca-syntax",
			Code:        "SYNTAX_ERROR",
			Scope:       foundManifest,
			Reason:      ferr.reason,
			AffectsKeys: []string{"k8s.apiserver.client_ca_configured", "k8s.node.config.complete"},
			Blocking:    true,
		})
		res.unknowns = append(res.unknowns, ir.SymbolicUnknown{
			ID:            "unk-k8snode-apiserver-ca-syntax",
			Symbol:        foundManifest + "(--client-ca-file)",
			Reason:        "invalid_apiserver_flag",
			RequiredPlane: sfs.Plane(),
			AffectsKeys:   []string{"k8s.apiserver.client_ca_configured"},
			Blocking:      true,
		})
	} else if val, ok := flags.values["client-ca-file"]; ok && strings.TrimSpace(val) != "" {
		res.clientCA = true
		res.clientCAPol = ir.TruthTrue
		res.clientCAChain = []string{foundManifest + "(--client-ca-file)"}
	} else {
		res.clientCA = false
		res.clientCAPol = ir.TruthFalse
		res.clientCAChain = []string{"built-in:apiserver-default(empty)"}
	}

	return res
}

func degradeApiserver(plane ir.Plane, code, scope, reason string) apiserverEffective {
	gapAffects := append(append([]string(nil), apiserverFactKeys...), "k8s.node.config.complete")
	return apiserverEffective{
		present:            false,
		presentPol:         ir.TruthUnknown,
		presentChain:       []string{scope},
		anonymousAuth:      false,
		anonymousAuthPol:   ir.TruthUnknown,
		anonymousAuthChain: []string{scope},
		clientCA:           false,
		clientCAPol:        ir.TruthUnknown,
		clientCAChain:      []string{scope},
		gaps: []ir.CoverageGap{
			{
				ID:          "gap-k8snode-staticpod",
				Code:        code,
				Scope:       scope,
				Reason:      reason,
				AffectsKeys: gapAffects,
				Blocking:    true,
			},
		},
		unknowns: []ir.SymbolicUnknown{
			{
				ID:            "unk-k8snode-staticpod",
				Symbol:        scope,
				Reason:        strings.ToLower(code),
				RequiredPlane: plane,
				AffectsKeys:   append([]string(nil), apiserverFactKeys...),
				Blocking:      true,
			},
		},
	}
}

func extractApiserverContainer(pod map[string]any) (cmd []string, args []string, matched bool, duplicate bool, err error) {
	if kindRaw, ok := pod["kind"]; ok && kindRaw != nil {
		if kindStr, ok := kindRaw.(string); ok && kindStr != "" && kindStr != "Pod" {
			return nil, nil, false, false, nil
		}
	}
	specRaw, ok := pod["spec"]
	if !ok || specRaw == nil {
		return nil, nil, false, false, nil
	}
	spec, ok := specRaw.(map[string]any)
	if !ok {
		return nil, nil, false, false, fmt.Errorf("pod spec must be a mapping")
	}
	containersRaw, ok := spec["containers"]
	if !ok || containersRaw == nil {
		return nil, nil, false, false, nil
	}
	containers, ok := containersRaw.([]any)
	if !ok {
		return nil, nil, false, false, fmt.Errorf("pod spec.containers must be a sequence")
	}

	matchCount := 0
	for _, cRaw := range containers {
		cMap, ok := cRaw.(map[string]any)
		if !ok {
			return nil, nil, false, false, fmt.Errorf("pod container entry must be a mapping")
		}
		name, _ := cMap["name"].(string)
		image, _ := cMap["image"].(string)
		cCmd, ok := toStringSliceStrict(cMap["command"])
		if !ok {
			return nil, nil, false, false, fmt.Errorf("container command must be a sequence of strings")
		}
		cArgs, ok := toStringSliceStrict(cMap["args"])
		if !ok {
			return nil, nil, false, false, fmt.Errorf("container args must be a sequence of strings")
		}

		if isApiserverContainer(name, image, cCmd) {
			matchCount++
			if matchCount == 1 {
				cmd = cCmd
				args = cArgs
			}
		}
	}
	if matchCount == 0 {
		return nil, nil, false, false, nil
	}
	return cmd, args, true, matchCount > 1, nil
}

func isApiserverContainer(name, image string, cmd []string) bool {
	if name == "kube-apiserver" {
		return true
	}
	if len(cmd) > 0 && path.Base(cmd[0]) == "kube-apiserver" {
		return true
	}
	if image != "" {
		// Strip digest (@sha256:...) and tag (:v1.30.0) before checking image basename.
		repo := image
		if idx := strings.IndexByte(repo, '@'); idx >= 0 {
			repo = repo[:idx]
		}
		if idx := strings.LastIndexByte(repo, ':'); idx >= 0 && idx > strings.LastIndexByte(repo, '/') {
			repo = repo[:idx]
		}
		if path.Base(repo) == "kube-apiserver" {
			return true
		}
	}
	return false
}

// isShellWrappedCommand detects any kube-apiserver invocation wrapped by a shell
// (including combined flags like `sh -ceu` / `bash -lc`, `env` wrappers with flags
// such as `env -i sh -c`, or shell script entrypoints like `/bin/sh /entrypoint.sh`).
func isShellWrappedCommand(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	idx := 0
	// Unwrap leading `env` (skipping options like -i, -0, -u NAME, --unset=NAME, -- and VAR=VAL).
	if path.Base(argv[idx]) == "env" {
		idx++
		for idx < len(argv) {
			tok := argv[idx]
			if tok == "--" {
				idx++
				break
			}
			if tok == "-u" || tok == "--unset" || tok == "-C" || tok == "--chdir" || tok == "-S" || tok == "--split-string" {
				idx += 2
				continue
			}
			if strings.HasPrefix(tok, "-") && len(tok) > 1 {
				idx++
				continue
			}
			if strings.Contains(tok, "=") {
				idx++
				continue
			}
			break
		}
	}
	if idx >= len(argv) {
		return false
	}
	base := path.Base(argv[idx])
	switch base {
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		return true
	case "busybox":
		if idx+1 < len(argv) {
			switch argv[idx+1] {
			case "sh", "ash":
				return true
			}
		}
	}
	return false
}

func toStringSliceStrict(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		switch x := item.(type) {
		case string:
			out = append(out, x)
		case int64:
			out = append(out, fmt.Sprintf("%d", x))
		case bool:
			out = append(out, fmt.Sprintf("%t", x))
		default:
			return nil, false
		}
	}
	return out, true
}
