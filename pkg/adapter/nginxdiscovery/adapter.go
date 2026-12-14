package nginxdiscovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

const evaluatorName = "readonly-nginx-discovery/nginx-v1"

// Findings mirrors the exact camelCase findings.json schema emitted by
// readonly-nginx-discovery (scripts/worker.py + scripts/service.py + scripts/discovery.py).
type Findings struct {
	SourceID            string             `json:"sourceId"`
	SourceSemantics     string             `json:"sourceSemantics"`
	AnalysisStatus      string             `json:"analysisStatus"`
	Outcome             string             `json:"outcome"`
	RuntimeVerified     bool               `json:"runtimeVerified"`
	RouteObservations   []RouteObservation `json:"routeObservations"`
	IncompleteTools     []IncompleteTool   `json:"incompleteTools"`
	SearchCoverage      []SearchCoverage   `json:"searchCoverage"`
	Projection          []ProjectionResult `json:"projection"`
	InferredPrefixes    []InferredPrefix   `json:"inferredPrefixes"`
	CoverageLimitations []string           `json:"coverageLimitations"`
}

type RouteObservation struct {
	Listen          [][]string        `json:"listen"`
	ServerNames     [][]string        `json:"serverNames"`
	Location        []string          `json:"location"`
	ProxyPass       string            `json:"proxyPass"`
	UpstreamMembers []string          `json:"upstreamMembers"`
	ForwardHost     [][]string        `json:"forwardHost"`
	PathTransform   PathTransform     `json:"pathTransform"`
	Rewrites        []json.RawMessage `json:"rewrites"`
	AccessControls  []json.RawMessage `json:"accessControls"`
	Evidence        FileLineEvidence  `json:"evidence"`
	Unresolved      []string          `json:"unresolved"`
	EvidenceLevel   string            `json:"evidenceLevel"`
	RuntimeVerified bool              `json:"runtimeVerified"`
}

type PathTransform struct {
	Kind string `json:"kind"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

type FileLineEvidence struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	SHA256 string `json:"sha256"`
}

type IncompleteTool struct {
	ToolIndex            int         `json:"toolIndex"`
	Issues               []PathIssue `json:"issues"`
	Error                string      `json:"error,omitempty"`
	UnresolvedContainers []string    `json:"unresolvedContainers,omitempty"`
}

type PathIssue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type SearchCoverage struct {
	Scope      map[string]any    `json:"scope"`
	Matches    []json.RawMessage `json:"matches"`
	Incomplete bool              `json:"incomplete"`
}

type ProjectionResult struct {
	Directory       string      `json:"directory"`
	Omitted         []PathIssue `json:"omitted"`
	Error           string      `json:"error,omitempty"`
	SourceSemantics string      `json:"sourceSemantics,omitempty"`
}

type InferredPrefix struct {
	Config string `json:"config"`
	Prefix string `json:"prefix"`
}

// IngestFile reads a readonly-nginx-discovery findings.json file and appends
// normalized EvidenceAtoms into w.
func IngestFile(w ledger.Writer, findingsPath string) ([]ir.EvidenceAtom, error) {
	raw, err := os.ReadFile(findingsPath)
	if err != nil {
		return nil, err
	}
	return IngestJSON(w, raw)
}

// IngestJSON parses findings.json bytes, validates ALL observations atomically
// before appending anything to w (zero partial ledger pollution), and produces
// deterministic content-addressed EvidenceAtoms.
func IngestJSON(w ledger.Writer, raw []byte) ([]ir.EvidenceAtom, error) {
	if w == nil {
		return nil, fmt.Errorf("ledger writer must be non-nil")
	}
	var f Findings
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("decode readonly-nginx-discovery findings.json: %w", err)
	}
	if f.RuntimeVerified {
		return nil, fmt.Errorf("fail-closed: readonly-nginx-discovery findings cannot assert runtimeVerified=true")
	}
	plane, isProjection, isUnverified, err := mapSourceSemantics(f.SourceSemantics)
	if err != nil {
		return nil, err
	}

	rawSum := sha256.Sum256(raw)
	rawSHA := hex.EncodeToString(rawSum[:])

	sharedGaps, sharedUnknowns, anyTruncated := collectRunLevelGaps(f, isProjection, isUnverified)

	// Stage and validate every candidate atom before writing any atom into Ledger.
	var candidates []ir.EvidenceAtom

	if len(f.RouteObservations) == 0 {
		strength := ir.StrengthInconclusive
		if anyTruncated {
			strength = ir.StrengthTruncated
		}
		path := f.SourceID
		if strings.TrimSpace(path) == "" {
			path = "findings.json"
		}
		summaryGaps := append([]ir.CoverageGap(nil), sharedGaps...)
		summaryGaps = append(summaryGaps, ir.CoverageGap{
			ID:       "gap-nginx-empty-scope",
			Code:     "NO_ROUTE_EVIDENCE_IN_INSPECTED_SCOPE",
			Scope:    path,
			Reason:   "no route evidence in inspected static scope does not prove absence of Nginx or runtime routes",
			Blocking: true,
		})
		atom := ir.EvidenceAtom{
			Plane:    plane,
			Strength: strength,
			Subject: ir.Subject{
				TargetID:  f.SourceID,
				Component: "nginx",
			},
			Provenance: ir.Provenance{
				Path:          path,
				ContentSHA256: rawSHA,
				Evaluator:     evaluatorName,
			},
			Facts: []ir.Fact{
				{Key: "nginx.route.present", Value: false, Polarity: ir.TruthUnknown},
			},
			CoverageGaps:     summaryGaps,
			SymbolicUnknowns: sharedUnknowns,
		}
		if err := ir.ValidateAtomFields(atom); err != nil {
			return nil, fmt.Errorf("validate empty-scope summary atom: %w", err)
		}
		candidates = append(candidates, atom)
	} else {
		candidates = make([]ir.EvidenceAtom, 0, len(f.RouteObservations))
		for i, r := range f.RouteObservations {
			if r.RuntimeVerified {
				return nil, fmt.Errorf("fail-closed: routeObservations[%d] cannot assert runtimeVerified=true", i)
			}
			sha := strings.TrimSpace(r.Evidence.SHA256)
			if sha == "" {
				sha = rawSHA
			}
			evPath := strings.TrimSpace(r.Evidence.Path)
			if evPath == "" {
				evPath = f.SourceID
			}

			routeGaps := append([]ir.CoverageGap(nil), sharedGaps...)
			routeUnknowns := append([]ir.SymbolicUnknown(nil), sharedUnknowns...)
			for uIdx, code := range r.Unresolved {
				g, u := mapUnresolvedCode(i, uIdx, code, evPath)
				if g != nil {
					routeGaps = append(routeGaps, *g)
				}
				if u != nil {
					routeUnknowns = append(routeUnknowns, *u)
				}
			}

			transformPolarity := ir.TruthTrue
			if r.PathTransform.Kind == "" || r.PathTransform.Kind == "unknown" {
				transformPolarity = ir.TruthUnknown
			}

			facts := []ir.Fact{
				{
					Key:           "nginx.route.present",
					Value:         true,
					Polarity:      ir.TruthTrue,
					OverrideChain: []string{fmt.Sprintf("%s:%d", evPath, r.Evidence.Line)},
				},
				{
					Key:      "nginx.route.proxy_pass",
					Value:    r.ProxyPass,
					Polarity: ir.TruthTrue,
				},
				{
					Key:      "nginx.route.location",
					Value:    strings.Join(r.Location, " "),
					Polarity: ir.TruthTrue,
				},
				{
					Key:      "nginx.route.path_transform",
					Value:    r.PathTransform.Kind,
					Polarity: transformPolarity,
				},
			}
			if len(r.AccessControls) > 0 {
				facts = append(facts, ir.Fact{
					Key:      "nginx.route.access_controls_evaluated",
					Value:    false,
					Polarity: ir.TruthUnknown,
				})
			}

			atom := ir.EvidenceAtom{
				Plane:    plane,
				Strength: ir.StrengthConfiguredIntent,
				Subject: ir.Subject{
					TargetID:  f.SourceID,
					Component: "nginx",
				},
				Provenance: ir.Provenance{
					Path:          evPath,
					ContentSHA256: sha,
					Evaluator:     evaluatorName,
				},
				Facts:            facts,
				CoverageGaps:     routeGaps,
				SymbolicUnknowns: routeUnknowns,
			}
			if err := ir.ValidateAtomFields(atom); err != nil {
				return nil, fmt.Errorf("validate routeObservations[%d]: %w", i, err)
			}
			candidates = append(candidates, atom)
		}
	}

	out := make([]ir.EvidenceAtom, 0, len(candidates))
	for i, atom := range candidates {
		written, err := w.Append(atom)
		if err != nil {
			return nil, fmt.Errorf("append candidate[%d]: %w", i, err)
		}
		out = append(out, written)
	}
	return out, nil
}

func mapSourceSemantics(sem string) (plane ir.Plane, isProjection bool, isUnverified bool, err error) {
	switch sem {
	case "borrowed_directory_snapshot":
		return ir.PlaneHostPersisted, false, false, nil
	case "partial_image_config_projection":
		return ir.PlaneContainerMerged, true, false, nil
	case "unverified_config_source":
		return ir.PlaneHostPersisted, false, true, nil
	default:
		return "", false, false, fmt.Errorf("fail-closed: unsupported sourceSemantics %q", sem)
	}
}

func collectRunLevelGaps(f Findings, isProjection, isUnverified bool) ([]ir.CoverageGap, []ir.SymbolicUnknown, bool) {
	var gaps []ir.CoverageGap
	var unknowns []ir.SymbolicUnknown
	anyTruncated := false

	if isProjection {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-partial-image-projection",
			Code:        "PARTIAL_IMAGE_PROJECTION",
			Scope:       f.SourceID,
			Reason:      "image config projection only extracts selected config directories, not full container rootfs",
			AffectsKeys: []string{"nginx.route.complete"},
			Blocking:    true,
		})
		unknowns = append(unknowns, ir.SymbolicUnknown{
			ID:            "unk-image-runtime-unrestored",
			Symbol:        "runtime_env_and_mounts",
			Reason:        "entrypoint rendering, environment variables, and ConfigMap/Secret mounts are not restored in static image projection",
			RequiredPlane: "control_plane.k8s",
			AffectsKeys:   []string{"nginx.route.runtime_effective", "nginx.route.complete"},
			Blocking:      true,
		})
	}
	if isUnverified {
		gaps = append(gaps, ir.CoverageGap{
			ID:          "gap-unverified-config-source",
			Code:        "UNVERIFIED_CONFIG_SOURCE",
			Scope:       f.SourceID,
			Reason:      "config subview is not attested as a complete merged rootfs",
			AffectsKeys: []string{"nginx.route.complete"},
			Blocking:    true,
		})
	}

	for pi, pr := range f.Projection {
		if pr.Error != "" {
			anyTruncated = true
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-proj-err-%d", pi),
				Code:        "PROJECTION_DIRECTORY_ERROR",
				Scope:       pr.Directory,
				Reason:      pr.Error,
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
		for oi, om := range pr.Omitted {
			anyTruncated = true
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-proj-omitted-%d-%d", pi, oi),
				Code:        "PROJECTION_FILE_OMITTED",
				Scope:       om.Path,
				Reason:      om.Reason,
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
	}

	for ii, pref := range f.InferredPrefixes {
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-inferred-prefix-%d", ii),
			Code:        "INFERRED_NGINX_PREFIX",
			Scope:       pref.Config,
			Reason:      fmt.Sprintf("prefix %q was inferred from config parent directory rather than verified startup flags", pref.Prefix),
			AffectsKeys: []string{"nginx.route.complete"},
			Blocking:    true,
		})
	}

	for ti, inc := range f.IncompleteTools {
		anyTruncated = true
		if inc.Error != "" {
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-tool-err-%d", ti),
				Code:        "DISCOVERY_TOOL_ERROR",
				Scope:       fmt.Sprintf("tool#%d", inc.ToolIndex),
				Reason:      inc.Error,
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
		for ji, iss := range inc.Issues {
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-tool-issue-%d-%d", ti, ji),
				Code:        "DISCOVERY_ISSUE",
				Scope:       iss.Path,
				Reason:      iss.Reason,
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
		for ci, cid := range inc.UnresolvedContainers {
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-unresolved-container-%d-%d", ti, ci),
				Code:        "UNRESOLVED_CONTAINER_METADATA",
				Scope:       cid,
				Reason:      "container metadata was unreadable during static discovery",
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
	}

	for si, sc := range f.SearchCoverage {
		if sc.Incomplete {
			anyTruncated = true
			scopePath := "/"
			if p, ok := sc.Scope["path"].(string); ok && p != "" {
				scopePath = p
			}
			gaps = append(gaps, ir.CoverageGap{
				ID:          fmt.Sprintf("gap-search-incomplete-%d", si),
				Code:        "SEARCH_COVERAGE_INCOMPLETE",
				Scope:       scopePath,
				Reason:      "bounded directory search hit depth, file, or permission limit",
				AffectsKeys: []string{"nginx.route.complete"},
				Blocking:    true,
			})
		}
	}

	for li, lim := range f.CoverageLimitations {
		if strings.TrimSpace(lim) == "" {
			continue
		}
		gaps = append(gaps, ir.CoverageGap{
			ID:          fmt.Sprintf("gap-coverage-limitation-%d", li),
			Code:        "COVERAGE_LIMITATION",
			Scope:       f.SourceID,
			Reason:      lim,
			AffectsKeys: []string{"nginx.route.complete"},
			Blocking:    true,
		})
	}

	return gaps, unknowns, anyTruncated
}

func mapUnresolvedCode(routeIdx, idx int, code, evPath string) (*ir.CoverageGap, *ir.SymbolicUnknown) {
	idBase := fmt.Sprintf("r%d-%d-%s", routeIdx, idx, code)
	switch code {
	case "access_controls_recorded_not_evaluated":
		return nil, &ir.SymbolicUnknown{
			ID:            "unk-" + idBase,
			Symbol:        "access_controls",
			Reason:        code,
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   []string{"nginx.route.access_controls_evaluated"},
			Blocking:      true,
		}
	case "dynamic_proxy_target":
		return nil, &ir.SymbolicUnknown{
			ID:            "unk-" + idBase,
			Symbol:        "proxy_pass_variable",
			Reason:        code,
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   []string{"nginx.route.proxy_pass", "nginx.route.path_transform"},
			Blocking:      true,
		}
	case "rewrite_requires_request_simulation",
		"dynamic_or_internal_redirect",
		"non_simple_location",
		"unix_socket_target_not_supported",
		"conditional_or_unsupported_context",
		"server_context_missing":
		return nil, &ir.SymbolicUnknown{
			ID:            "unk-" + idBase,
			Symbol:        evPath,
			Reason:        code,
			RequiredPlane: ir.PlaneHostRuntime,
			AffectsKeys:   []string{"nginx.route.path_transform"},
			Blocking:      true,
		}
	case "configuration_expansion_incomplete":
		return &ir.CoverageGap{
			ID:          "gap-" + idBase,
			Code:        "CONFIG_EXPANSION_INCOMPLETE",
			Scope:       evPath,
			Reason:      code,
			AffectsKeys: []string{"nginx.route.path_transform", "nginx.route.complete"},
			Blocking:    true,
		}, nil
	default:
		// Fail-closed: any unrecognized unresolved token becomes an unscoped blocking SymbolicUnknown.
		return nil, &ir.SymbolicUnknown{
			ID:            "unk-" + idBase,
			Symbol:        evPath,
			Reason:        code,
			RequiredPlane: ir.PlaneHostRuntime,
			Blocking:      true,
		}
	}
}
