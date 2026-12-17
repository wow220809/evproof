package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/wow220809/evproof/pkg/evaluator/k8setcd"
	"github.com/wow220809/evproof/pkg/evaluator/k8snode"
	"github.com/wow220809/evproof/pkg/evaluator/nginx"
	"github.com/wow220809/evproof/pkg/evaluator/redis"
	"github.com/wow220809/evproof/pkg/evaluator/sshd"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

const (
	MaxRequestLineBytes = 4 << 20 // 4 MiB hard cap per JSON-RPC line
	ProtocolVersion     = "2024-11-05"
	ServerName          = "evproof-mcp"
	ServerVersion       = "0.5.0"

	maxDiskReadLines      = 500
	defaultDiskReadLine   = 100
	maxDirEntriesLimit    = 200
	defaultDirEntries     = 100
	maxGlobMatchesLimit   = 200
	defaultGlobMatches    = 100
	maxGrepMatchesArg     = 200
	defaultGrepMatchesArg = 50
	maxGrepDepthArg       = 6
	defaultGrepDepthArg   = 3
	maxGrepContextArg     = 3
	maxPkgPatternsArg     = 50
	maxServiceDirsArg     = 16
	maxEtcdLimitArg       = 200
	defaultEtcdLimitArg   = 50
)

// Server is a minimal, zero-dependency stdio MCP (JSON-RPC 2.0) server.
// Trust invariant: untrusted agents can NEVER submit raw or forged EvidenceAtoms.
// By default (NewServer / NewServerWithCatalog), Server holds ONLY a read-only
// ledger.Reader, PolicyRegistry, and optional CapabilityCatalog.
// When an operator explicitly binds a root-confined read-only SnapshotFS and
// session ledger.Writer via NewServerWithOptions, the 12 built-in deterministic
// snapshot tools (nginx/sshd/redis/k8snode_eval_config, k8setcd_eval_routes,
// disk_list_dir, disk_glob, disk_stat, disk_grep, disk_pkg_info, disk_pe_meta,
// and disk_read_range) are exposed and append verified atoms to the session ledger.
type Server struct {
	reader   ledger.Reader
	writer   ledger.Writer
	registry *verifier.PolicyRegistry
	catalog  *verifier.CapabilityCatalog
	snapshot snapshotfs.SnapshotFS
}

// ServerOptions configures an MCP Server with optional read-only SnapshotFS tools.
type ServerOptions struct {
	Reader   ledger.Reader
	Writer   ledger.Writer // optional; must be paired with Snapshot
	Registry *verifier.PolicyRegistry
	Catalog  *verifier.CapabilityCatalog
	Snapshot snapshotfs.SnapshotFS // optional; must be paired with Writer
}

func NewServer(reader ledger.Reader, registry *verifier.PolicyRegistry) *Server {
	return &Server{
		reader:   reader,
		registry: registry,
	}
}

func NewServerWithCatalog(reader ledger.Reader, registry *verifier.PolicyRegistry, catalog *verifier.CapabilityCatalog) *Server {
	return &Server{
		reader:   reader,
		registry: registry,
		catalog:  catalog,
	}
}

// NewServerWithOptions constructs a Server with fail-closed validation of its
// dependencies (rejecting nil/typed-nil Reader, nil Registry, or unpaired Snapshot/Writer).
func NewServerWithOptions(opts ServerOptions) (*Server, error) {
	if isNilInterface(opts.Reader) {
		return nil, fmt.Errorf("ledger reader must be non-nil")
	}
	if opts.Registry == nil {
		return nil, fmt.Errorf("policy registry must be non-nil")
	}
	snapNil := isNilInterface(opts.Snapshot)
	writerNil := isNilInterface(opts.Writer)
	if snapNil != writerNil {
		return nil, fmt.Errorf("snapshot and ledger writer must either both be set or both be nil")
	}
	s := &Server{
		reader:   opts.Reader,
		registry: opts.Registry,
		catalog:  opts.Catalog,
	}
	if !snapNil {
		s.snapshot = opts.Snapshot
		s.writer = opts.Writer
	}
	return s, nil
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func (s *Server) snapshotEnabled() bool {
	return s.snapshot != nil && s.writer != nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Serve processes newline-delimited JSON-RPC 2.0 MCP messages from r and writes responses to w.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for {
		line, err := readBoundedLine(br, MaxRequestLineBytes)
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: err.Error()},
			})
			return err
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if resp := s.handleLine(trimmed); resp != nil {
				if werr := enc.Encode(resp); werr != nil {
					return werr
				}
			}
		}

		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func (s *Server) handleLine(raw []byte) *rpcResponse {
	// Reject non-object JSON values (e.g. literal "null", arrays, primitives) with -32600.
	if len(raw) == 0 || raw[0] != '{' {
		var probe any
		if err := json.Unmarshal(raw, &probe); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid request: expected JSON-RPC request object"},
		}
	}

	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		respID := req.ID
		if len(bytes.TrimSpace(respID)) == 0 {
			respID = json.RawMessage("null")
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      respID,
			Error:   &rpcError{Code: -32600, Message: "invalid request: requires jsonrpc=\"2.0\" and non-empty method"},
		}
	}

	// JSON-RPC notifications omit "id" and MUST NOT produce any response.
	if len(bytes.TrimSpace(req.ID)) == 0 {
		return nil
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": ServerVersion,
				},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.toolSpecs(),
			},
		}
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		res, rpcErr := s.callTool(params)
		if rpcErr != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) toolSpecs() []toolSpec {
	specs := []toolSpec{
		{
			Name:        "list_evidence",
			Description: "List read-only summaries of all EvidenceAtoms currently recorded in the Ledger (ID, plane, strength, subject, fact keys, and gap/unknown IDs).",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "get_evidence",
			Description: "Retrieve a single full EvidenceAtom by evidence_id from the Ledger.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"evidence_id": map[string]any{"type": "string"},
				},
				"required": []string{"evidence_id"},
			},
		},
		{
			Name:        "list_policies",
			Description: "List all registered admission rules (claim_type, verdict, required_planes_cnf, allowed_strengths, require_closed_world).",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "list_capabilities",
			Description: "List available read-only evidence producer capabilities (planes, cost tier, approval requirement) for gap-driven follow-up queries.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "submit_claim",
			Description: "Submit a structured ClaimBundle to the deterministic Proof Verifier (G1-G6) and receive a VerificationReport with remediation hints.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"claim_id":           map[string]any{"type": "string"},
					"claim_type":         map[string]any{"type": "string"},
					"verdict":            map[string]any{"type": "string"},
					"cited_evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"derivation":         map[string]any{"type": "object"},
					"acknowledged_gaps":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"summary":            map[string]any{"type": "string"},
				},
				"required": []string{"claim_type", "verdict", "cited_evidence_ids", "derivation"},
			},
		},
	}

	if s.snapshotEnabled() {
		specs = append(specs,
			toolSpec{
				Name:        "nginx_eval_config",
				Description: "Run deterministic Nginx AST evaluator over the mounted read-only SnapshotFS and append the resulting EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"main_config": map[string]any{"type": "string", "description": "Virtual path to nginx.conf (default /etc/nginx/nginx.conf)"},
						"prefix":      map[string]any{"type": "string", "description": "Virtual prefix directory for relative includes"},
					},
				},
			},
			toolSpec{
				Name:        "sshd_eval_config",
				Description: "Run deterministic OpenSSH sshd_config first-match-wins evaluator over the mounted read-only SnapshotFS and append the resulting EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"main_config": map[string]any{"type": "string", "description": "Virtual path to sshd_config (default /etc/ssh/sshd_config)"},
						"base_dir":    map[string]any{"type": "string", "description": "Virtual base directory for relative Include patterns (default /etc/ssh)"},
					},
				},
			},
			toolSpec{
				Name:        "redis_eval_config",
				Description: "Run deterministic Redis redis.conf & aclfile evaluator over the mounted read-only SnapshotFS and append the resulting EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"main_config": map[string]any{"type": "string", "description": "Virtual path to redis.conf (default /etc/redis/redis.conf)"},
						"base_dir":    map[string]any{"type": "string", "description": "Virtual base directory for relative include/aclfile paths"},
					},
				},
			},
			toolSpec{
				Name:        "k8snode_eval_config",
				Description: "Run deterministic Kubernetes node evaluator (systemd drop-ins, Kubelet 4-layer precedence & KEP-3983 --config-dir, dynamic kube-apiserver Static Pod) over the mounted read-only SnapshotFS and append the EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"unit_name":    map[string]any{"type": "string", "description": "Systemd unit name (default kubelet.service)"},
						"service_dirs": map[string]any{"type": "array", "maxItems": maxServiceDirsArg, "items": map[string]any{"type": "string"}, "description": "Virtual systemd search directories in highest-to-lowest priority order"},
					},
				},
			},
			toolSpec{
				Name:        "k8setcd_eval_routes",
				Description: "Run deterministic read-only offline Kubernetes etcd BoltDB route extractor over the mounted SnapshotFS strictly under a compile-time hardcoded routing key-prefix allowlist (hard-refusing /registry/secrets/), appending an EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"db_path":       map[string]any{"type": "string", "description": "Virtual path to etcd BoltDB snapshot file (default /var/lib/etcd/member/snap/db)"},
						"prefix_filter": map[string]any{"type": "string", "description": "Optional sub-prefix filter; MUST be a sub-prefix of the hardcoded routing allowlist"},
						"offset":        map[string]any{"type": "integer", "minimum": 0, "description": "0-based sorted object offset for pagination (default 0)"},
						"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": maxEtcdLimitArg, "description": "Maximum objects to return (default 50, max 200)"},
					},
				},
			},
			toolSpec{
				Name:        "disk_list_dir",
				Description: "List regular files, subdirectories, and symlinks (with link targets) inside a virtual directory of the mounted read-only SnapshotFS with bounded pagination, appending an observed_raw_excerpt EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path":        map[string]any{"type": "string", "description": "Virtual directory path inside the mounted SnapshotFS (e.g. / or /etc)"},
						"offset":      map[string]any{"type": "integer", "minimum": 0, "description": "0-based entry offset for pagination (default 0)"},
						"max_entries": map[string]any{"type": "integer", "minimum": 1, "maximum": maxDirEntriesLimit, "description": "Maximum entries to return (default 100, max 200)"},
					},
					"required": []string{"path"},
				},
			},
			toolSpec{
				Name:        "disk_glob",
				Description: "Match virtual paths inside the mounted read-only SnapshotFS using path.Match glob segments (following chroot-safe in-root symlinks, skipping dangling/escaping symlinks, and failing closed if matches exceed SnapshotFS MaxGlobMatches), appending an observed_raw_excerpt EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"pattern":     map[string]any{"type": "string", "description": "Virtual glob pattern inside the mounted SnapshotFS (e.g. /etc/nginx/conf.d/*.conf)"},
						"max_matches": map[string]any{"type": "integer", "minimum": 1, "maximum": maxGlobMatchesLimit, "description": "Maximum matched paths to return (default 100, max 200)"},
					},
					"required": []string{"pattern"},
				},
			},
			toolSpec{
				Name:        "disk_stat",
				Description: "Inspect lstat metadata, chroot-safe symlink resolution details, and bounded streaming SHA-256 (<= 64 MiB) for a virtual path inside the mounted read-only SnapshotFS, appending an observed_raw_excerpt EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path": map[string]any{"type": "string", "description": "Virtual path inside the mounted SnapshotFS (e.g. /etc/os-release or /etc/nginx/conf.d/frappe-bench.conf)"},
					},
					"required": []string{"path"},
				},
			},
			toolSpec{
				Name:        "disk_grep",
				Description: "Run a bounded, read-only streaming RE2 regex search over a file (including >1 MiB files) or directory tree inside the mounted SnapshotFS with secret redaction and PEM/shadow refusal, appending an observed_raw_excerpt EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path":             map[string]any{"type": "string", "description": "Virtual file or directory path inside the mounted SnapshotFS"},
						"pattern":          map[string]any{"type": "string", "description": "RE2 regular expression pattern (max 512 bytes)"},
						"case_insensitive": map[string]any{"type": "boolean", "description": "Perform case-insensitive matching (default false)"},
						"context_lines":    map[string]any{"type": "integer", "minimum": 0, "maximum": maxGrepContextArg, "description": "Before/after context lines per match (default 0, max 3)"},
						"max_matches":      map[string]any{"type": "integer", "minimum": 1, "maximum": maxGrepMatchesArg, "description": "Maximum matches to return (default 50, max 200)"},
						"max_depth":        map[string]any{"type": "integer", "minimum": 0, "maximum": maxGrepDepthArg, "description": "Maximum subdirectory recursion depth when path is a directory (default 3, max 6)"},
					},
					"required": []string{"path", "pattern"},
				},
			},
			toolSpec{
				Name:        "disk_pkg_info",
				Description: "Stream-parse Debian/Ubuntu dpkg status database (bypassing 1 MiB ReadFile limits) to extract exact installed package versions and status, appending a proven_present EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"packages":    map[string]any{"type": "array", "minItems": 1, "maxItems": maxPkgPatternsArg, "items": map[string]any{"type": "string"}, "description": "Package names or path.Match globs to query (e.g. [\"nginx*\", \"openssl\"])"},
						"status_path": map[string]any{"type": "string", "description": "Virtual path to dpkg status file (default /var/lib/dpkg/status)"},
					},
					"required": []string{"packages"},
				},
			},
			toolSpec{
				Name:        "disk_pe_meta",
				Description: "Extract read-only Windows PE (.dll/.exe/.sys) binary metadata (streaming SHA-256, machine arch, timestamp, and RT_VERSION FileVersion/ProductVersion/StringFileInfo) without returning raw binary bytes, appending a proven_present EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path": map[string]any{"type": "string", "description": "Virtual path to PE binary inside the mounted SnapshotFS (e.g. /Windows/Microsoft.NET/Framework64/v4.0.30319/System.Web.dll)"},
					},
					"required": []string{"path"},
				},
			},
			toolSpec{
				Name:        "disk_read_range",
				Description: "Read a bounded, secret-redacted line range from a file inside the mounted read-only SnapshotFS and append an observed_raw_excerpt EvidenceAtom to the session Ledger.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path":       map[string]any{"type": "string", "description": "Virtual path inside the mounted SnapshotFS (never a host path)"},
						"start_line": map[string]any{"type": "integer", "minimum": 1, "description": "1-based starting line number (default 1)"},
						"max_lines":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxDiskReadLines, "description": "Maximum lines to read (default 100, max 500)"},
					},
					"required": []string{"path"},
				},
			},
		)
	}

	return specs
}

type evidenceSummary struct {
	ID         string      `json:"evidence_id"`
	Plane      ir.Plane    `json:"plane"`
	Strength   ir.Strength `json:"strength"`
	Subject    ir.Subject  `json:"subject"`
	FactKeys   []string    `json:"fact_keys"`
	GapIDs     []string    `json:"gap_ids,omitempty"`
	UnknownIDs []string    `json:"unknown_ids,omitempty"`
}

func (s *Server) callTool(params toolCallParams) (toolCallResult, *rpcError) {
	switch params.Name {
	case "list_evidence":
		if s.reader == nil {
			return toolCallResult{}, &rpcError{Code: -32603, Message: "internal error: ledger reader is nil"}
		}
		atoms := s.reader.List()
		summaries := make([]evidenceSummary, 0, len(atoms))
		for _, a := range atoms {
			fkeys := make([]string, 0, len(a.Facts))
			for _, f := range a.Facts {
				fkeys = append(fkeys, f.Key)
			}
			gids := make([]string, 0, len(a.CoverageGaps))
			for _, g := range a.CoverageGaps {
				gids = append(gids, g.ID)
			}
			uids := make([]string, 0, len(a.SymbolicUnknowns))
			for _, u := range a.SymbolicUnknowns {
				uids = append(uids, u.ID)
			}
			summaries = append(summaries, evidenceSummary{
				ID:         a.ID,
				Plane:      a.Plane,
				Strength:   a.Strength,
				Subject:    a.Subject,
				FactKeys:   fkeys,
				GapIDs:     gids,
				UnknownIDs: uids,
			})
		}
		return jsonTextResult(summaries, false)

	case "get_evidence":
		if s.reader == nil {
			return toolCallResult{}, &rpcError{Code: -32603, Message: "internal error: ledger reader is nil"}
		}
		var args struct {
			EvidenceID string `json:"evidence_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.EvidenceID == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "get_evidence requires evidence_id"}
		}
		atom, ok := s.reader.Get(args.EvidenceID)
		if !ok {
			return jsonTextResult(map[string]any{"error": "evidence_id not found", "evidence_id": args.EvidenceID}, true)
		}
		return jsonTextResult(atom, false)

	case "list_policies":
		if s.registry == nil {
			return toolCallResult{}, &rpcError{Code: -32603, Message: "internal error: policy registry is nil"}
		}
		return jsonTextResult(s.registry.ListRules(), false)

	case "list_capabilities":
		return jsonTextResult(s.catalog.List(), false)

	case "submit_claim":
		if s.reader == nil || s.registry == nil {
			return toolCallResult{}, &rpcError{Code: -32603, Message: "internal error: server ledger reader or policy registry is nil"}
		}
		var bundle verifier.ClaimBundle
		dec := json.NewDecoder(bytes.NewReader(params.Arguments))
		dec.UseNumber()
		if err := dec.Decode(&bundle); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid ClaimBundle arguments: " + err.Error()}
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid ClaimBundle arguments: unexpected trailing content"}
		}
		report := verifier.Verify(s.reader, bundle, s.registry)
		if s.catalog != nil {
			report = verifier.EnrichRemediation(report, s.catalog)
		}
		return jsonTextResult(report, false)

	case "nginx_eval_config", "sshd_eval_config", "redis_eval_config", "k8snode_eval_config", "k8setcd_eval_routes",
		"disk_list_dir", "disk_glob", "disk_stat", "disk_grep", "disk_pkg_info", "disk_pe_meta", "disk_read_range":
		if !s.snapshotEnabled() {
			return toolCallResult{}, &rpcError{
				Code:    -32602,
				Message: fmt.Sprintf("snapshot tool %q is disabled: configure --snapshot-root to enable read-only snapshot tools", params.Name),
			}
		}
		return s.callSnapshotTool(params)

	default:
		return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}
	}
}

func (s *Server) callSnapshotTool(params toolCallParams) (toolCallResult, *rpcError) {
	switch params.Name {
	case "nginx_eval_config":
		var args struct {
			MainConfig *string `json:"main_config"`
			Prefix     *string `json:"prefix"`
		}
		if err := decodeStrictObject(params.Arguments, &args, true); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid nginx_eval_config arguments: " + err.Error()}
		}
		var opts nginx.Options
		if args.MainConfig != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.MainConfig)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid main_config: " + err.Error()}
			}
			opts.MainConfig = clean
		}
		if args.Prefix != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.Prefix)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid prefix: " + err.Error()}
			}
			opts.Prefix = clean
		}
		atom, err := nginx.Evaluate(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "sshd_eval_config":
		var args struct {
			MainConfig *string `json:"main_config"`
			BaseDir    *string `json:"base_dir"`
		}
		if err := decodeStrictObject(params.Arguments, &args, true); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid sshd_eval_config arguments: " + err.Error()}
		}
		var opts sshd.Options
		if args.MainConfig != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.MainConfig)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid main_config: " + err.Error()}
			}
			opts.MainConfig = clean
		}
		if args.BaseDir != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.BaseDir)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid base_dir: " + err.Error()}
			}
			opts.BaseDir = clean
		}
		atom, err := sshd.Evaluate(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "redis_eval_config":
		var args struct {
			MainConfig *string `json:"main_config"`
			BaseDir    *string `json:"base_dir"`
		}
		if err := decodeStrictObject(params.Arguments, &args, true); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid redis_eval_config arguments: " + err.Error()}
		}
		var opts redis.Options
		if args.MainConfig != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.MainConfig)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid main_config: " + err.Error()}
			}
			opts.MainConfig = clean
		}
		if args.BaseDir != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.BaseDir)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid base_dir: " + err.Error()}
			}
			opts.BaseDir = clean
		}
		atom, err := redis.Evaluate(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "k8snode_eval_config":
		var args struct {
			UnitName    *string  `json:"unit_name"`
			ServiceDirs []string `json:"service_dirs"`
		}
		if err := decodeStrictObject(params.Arguments, &args, true); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid k8snode_eval_config arguments: " + err.Error()}
		}
		var opts k8snode.Options
		if args.UnitName != nil {
			u := strings.TrimSpace(*args.UnitName)
			if u == "" || strings.ContainsAny(u, "/\\\x00") || u == "." || u == ".." || strings.Contains(u, "..") {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid unit_name"}
			}
			opts.UnitName = u
		}
		if len(args.ServiceDirs) > maxServiceDirsArg {
			return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("service_dirs exceeds maximum of %d entries", maxServiceDirsArg)}
		}
		if len(args.ServiceDirs) > 0 {
			cleanDirs := make([]string, 0, len(args.ServiceDirs))
			for _, dir := range args.ServiceDirs {
				clean, err := snapshotfs.ValidateVirtualPath(dir)
				if err != nil {
					return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid service_dirs entry: " + err.Error()}
				}
				cleanDirs = append(cleanDirs, clean)
			}
			opts.ServiceDirs = cleanDirs
		}
		atom, err := k8snode.Evaluate(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "k8setcd_eval_routes":
		var args struct {
			DBPath       *string `json:"db_path"`
			PrefixFilter *string `json:"prefix_filter"`
			Offset       *int    `json:"offset"`
			Limit        *int    `json:"limit"`
		}
		if err := decodeStrictObject(params.Arguments, &args, true); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid k8setcd_eval_routes arguments: " + err.Error()}
		}
		opts := k8setcd.Options{Limit: defaultEtcdLimitArg}
		if args.DBPath != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.DBPath)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid db_path: " + err.Error()}
			}
			opts.DBPath = clean
		}
		if args.PrefixFilter != nil {
			opts.PrefixFilter = *args.PrefixFilter
		}
		if args.Offset != nil {
			if *args.Offset < 0 {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "offset must be >= 0"}
			}
			opts.Offset = *args.Offset
		}
		if args.Limit != nil {
			if *args.Limit < 1 || *args.Limit > maxEtcdLimitArg {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("limit must be between 1 and %d", maxEtcdLimitArg)}
			}
			opts.Limit = *args.Limit
		}
		atom, err := k8setcd.Evaluate(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_list_dir":
		var args struct {
			Path       string `json:"path"`
			Offset     *int   `json:"offset"`
			MaxEntries *int   `json:"max_entries"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_list_dir arguments: " + err.Error()}
		}
		cleanPath, err := snapshotfs.ValidateVirtualPath(args.Path)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid path: " + err.Error()}
		}
		offset := 0
		if args.Offset != nil {
			if *args.Offset < 0 {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "offset must be >= 0"}
			}
			offset = *args.Offset
		}
		maxEntries := defaultDirEntries
		if args.MaxEntries != nil {
			if *args.MaxEntries < 1 || *args.MaxEntries > maxDirEntriesLimit {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("max_entries must be between 1 and %d", maxDirEntriesLimit)}
			}
			maxEntries = *args.MaxEntries
		}
		atom, err := snapshotfs.ObserveDirListing(s.writer, s.snapshot, cleanPath, offset, maxEntries)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_glob":
		var args struct {
			Pattern    string `json:"pattern"`
			MaxMatches *int   `json:"max_matches"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_glob arguments: " + err.Error()}
		}
		cleanPattern, err := snapshotfs.ValidateVirtualPath(args.Pattern)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid pattern: " + err.Error()}
		}
		maxMatches := defaultGlobMatches
		if args.MaxMatches != nil {
			if *args.MaxMatches < 1 || *args.MaxMatches > maxGlobMatchesLimit {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("max_matches must be between 1 and %d", maxGlobMatchesLimit)}
			}
			maxMatches = *args.MaxMatches
		}
		atom, err := snapshotfs.ObserveGlob(s.writer, s.snapshot, cleanPattern, maxMatches)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_stat":
		var args struct {
			Path string `json:"path"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_stat arguments: " + err.Error()}
		}
		cleanPath, err := snapshotfs.ValidateVirtualPath(args.Path)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid path: " + err.Error()}
		}
		atom, err := snapshotfs.ObserveStat(s.writer, s.snapshot, cleanPath)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_grep":
		var args struct {
			Path            string `json:"path"`
			Pattern         string `json:"pattern"`
			CaseInsensitive bool   `json:"case_insensitive"`
			ContextLines    *int   `json:"context_lines"`
			MaxMatches      *int   `json:"max_matches"`
			MaxDepth        *int   `json:"max_depth"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_grep arguments: " + err.Error()}
		}
		cleanPath, err := snapshotfs.ValidateVirtualPath(args.Path)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid path: " + err.Error()}
		}
		if args.Pattern == "" {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "pattern must be non-empty"}
		}
		ctxLines := 0
		if args.ContextLines != nil {
			if *args.ContextLines < 0 || *args.ContextLines > maxGrepContextArg {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("context_lines must be between 0 and %d", maxGrepContextArg)}
			}
			ctxLines = *args.ContextLines
		}
		maxMatches := defaultGrepMatchesArg
		if args.MaxMatches != nil {
			if *args.MaxMatches < 1 || *args.MaxMatches > maxGrepMatchesArg {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("max_matches must be between 1 and %d", maxGrepMatchesArg)}
			}
			maxMatches = *args.MaxMatches
		}
		maxDepth := defaultGrepDepthArg
		if args.MaxDepth != nil {
			if *args.MaxDepth < 0 || *args.MaxDepth > maxGrepDepthArg {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("max_depth must be between 0 and %d", maxGrepDepthArg)}
			}
			maxDepth = *args.MaxDepth
		}
		atom, err := snapshotfs.ObserveGrep(s.writer, s.snapshot, snapshotfs.GrepOptions{
			Path:            cleanPath,
			Pattern:         args.Pattern,
			CaseInsensitive: args.CaseInsensitive,
			ContextLines:    ctxLines,
			MaxMatches:      maxMatches,
			MaxDepth:        maxDepth,
		})
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_pkg_info":
		var args struct {
			Packages   []string `json:"packages"`
			StatusPath *string  `json:"status_path"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_pkg_info arguments: " + err.Error()}
		}
		if len(args.Packages) == 0 || len(args.Packages) > maxPkgPatternsArg {
			return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("packages must contain between 1 and %d items", maxPkgPatternsArg)}
		}
		opts := snapshotfs.PkgInfoOptions{Packages: args.Packages}
		if args.StatusPath != nil {
			clean, err := snapshotfs.ValidateVirtualPath(*args.StatusPath)
			if err != nil {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid status_path: " + err.Error()}
			}
			opts.StatusPath = clean
		}
		atom, err := snapshotfs.ObservePkgInfo(s.writer, s.snapshot, opts)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_pe_meta":
		var args struct {
			Path string `json:"path"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_pe_meta arguments: " + err.Error()}
		}
		cleanPath, err := snapshotfs.ValidateVirtualPath(args.Path)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid path: " + err.Error()}
		}
		atom, err := snapshotfs.ObservePEMeta(s.writer, s.snapshot, cleanPath)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	case "disk_read_range":
		var args struct {
			Path      string `json:"path"`
			StartLine *int   `json:"start_line"`
			MaxLines  *int   `json:"max_lines"`
		}
		if err := decodeStrictObject(params.Arguments, &args, false); err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid disk_read_range arguments: " + err.Error()}
		}
		cleanPath, err := snapshotfs.ValidateVirtualPath(args.Path)
		if err != nil {
			return toolCallResult{}, &rpcError{Code: -32602, Message: "invalid path: " + err.Error()}
		}
		startLine := 1
		if args.StartLine != nil {
			if *args.StartLine < 1 {
				return toolCallResult{}, &rpcError{Code: -32602, Message: "start_line must be >= 1"}
			}
			startLine = *args.StartLine
		}
		maxLines := defaultDiskReadLine
		if args.MaxLines != nil {
			if *args.MaxLines < 1 || *args.MaxLines > maxDiskReadLines {
				return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("max_lines must be between 1 and %d", maxDiskReadLines)}
			}
			maxLines = *args.MaxLines
		}
		atom, err := snapshotfs.ObserveRawExcerpt(s.writer, s.snapshot, cleanPath, startLine, maxLines)
		if err != nil {
			return jsonTextResult(map[string]any{"tool": params.Name, "error": err.Error()}, true)
		}
		return jsonTextResult(atom, false)

	default:
		return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}
	}
}

// decodeStrictObject decodes a JSON object strictly (DisallowUnknownFields + EOF check).
// If allowEmptyOrNull is true, omitted/empty/null payloads succeed with zero-value dst.
func decodeStrictObject(raw json.RawMessage, dst any, allowEmptyOrNull bool) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		if allowEmptyOrNull {
			return nil
		}
		return fmt.Errorf("expected JSON object arguments")
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("expected JSON object arguments")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing content")
	}
	return nil
}

func jsonTextResult(v any, isErr bool) (toolCallResult, *rpcError) {
	b, err := json.Marshal(v)
	if err != nil {
		return toolCallResult{}, &rpcError{Code: -32603, Message: "internal error: failed to marshal tool response: " + err.Error()}
	}
	return toolCallResult{
		Content: []textContent{{Type: "text", Text: string(b)}},
		IsError: isErr,
	}, nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > maxBytes {
			return nil, fmt.Errorf("request line exceeds %d byte limit", maxBytes)
		}
		out = append(out, frag...)
		if err == nil {
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}
