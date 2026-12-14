package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/verifier"
)

const (
	MaxRequestLineBytes = 4 << 20 // 4 MiB hard cap per JSON-RPC line
	ProtocolVersion     = "2024-11-05"
	ServerName          = "evproof-mcp"
	ServerVersion       = "0.3.0"
)

// Server is a minimal, zero-dependency stdio MCP (JSON-RPC 2.0) server.
// By design it holds ONLY a read-only ledger.Reader, PolicyRegistry, and optional CapabilityCatalog —
// untrusted agents can NEVER write EvidenceAtoms through MCP.
type Server struct {
	reader   ledger.Reader
	registry *verifier.PolicyRegistry
	catalog  *verifier.CapabilityCatalog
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
	return []toolSpec{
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

	default:
		return toolCallResult{}, &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}
	}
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
