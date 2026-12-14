package mcp_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/mcp"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func TestMCPServer_EndToEndStdioWorkflow(t *testing.T) {
	l := ledger.New([]byte("mcp-test-key"))
	ev, err := l.Append(ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthConfiguredIntent,
		Subject:  ir.Subject{TargetID: "img-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx/nginx.conf",
			ContentSHA256: "abc123",
			Evaluator:     "nginx-ast@0.1.0",
			CollectedAt:   time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC),
		},
		Facts: []ir.Fact{{Key: "nginx.http2.enabled", Value: true, Polarity: ir.TruthTrue}},
		SymbolicUnknowns: []ir.SymbolicUnknown{
			{
				ID:            "unk-confd",
				Symbol:        "/etc/nginx/conf.d",
				Reason:        "external_mount_masks_path",
				RequiredPlane: "control_plane.k8s",
				AffectsKeys:   []string{"nginx.route.complete"},
				Blocking:      true,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
		t.Fatal(err)
	}

	// Build a multi-message stdio session:
	// 1. initialize (numeric id=1)
	// 2. notifications/initialized (NO id -> MUST produce NO response!)
	// 3. tools/list (string id="t-list")
	// 4. tools/call list_evidence (id=2)
	// 5. tools/call submit_claim overreaching (id=3 -> accepted=false)
	// 6. tools/call submit_claim downgraded + gap acknowledged (id=4 -> accepted=true)
	reqLines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"t-list","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_evidence","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c1","claim_type":"core.public_exploitability","verdict":"CONFIRMED","cited_evidence_ids":["` + ev.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + ev.ID + `"],"fact_key":"nginx.http2.enabled"}}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c2","claim_type":"core.static_config_intent","verdict":"INTENT_ONLY","cited_evidence_ids":["` + ev.ID + `"],"acknowledged_gaps":["unk-confd"],"derivation":{"kind":"fact_ref","evidence_ids":["` + ev.ID + `"],"fact_key":"nginx.http2.enabled"}}}}`,
	}

	in := strings.NewReader(strings.Join(reqLines, "\n") + "\n")
	var out bytes.Buffer

	srv := mcp.NewServer(l, reg)
	if err := srv.Serve(in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses (notification must emit none), got %d:\n%s", len(lines), out.String())
	}

	// Verify string ID preserved on tools/list response
	var respList struct {
		ID     json.RawMessage `json:"id"`
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &respList); err != nil {
		t.Fatalf("decode tools/list response: %v", err)
	}
	if string(respList.ID) != `"t-list"` {
		t.Fatalf("expected string id \"t-list\", got %s", string(respList.ID))
	}
	if len(respList.Result.Tools) < 4 {
		t.Fatalf("expected >=4 tools, got %d", len(respList.Result.Tools))
	}

	// Check submit_claim #1 rejected & #2 accepted
	parseToolReport := func(line string) verifier.VerificationReport {
		t.Helper()
		var wrap struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &wrap); err != nil {
			t.Fatalf("decode tool call response: %v", err)
		}
		if len(wrap.Result.Content) == 0 {
			t.Fatalf("empty tool content in %s", line)
		}
		var rep verifier.VerificationReport
		if err := json.Unmarshal([]byte(wrap.Result.Content[0].Text), &rep); err != nil {
			t.Fatalf("decode VerificationReport: %v", err)
		}
		return rep
	}

	r1 := parseToolReport(lines[3])
	if r1.Accepted {
		t.Fatalf("expected first submit_claim to be rejected, got %+v", r1)
	}
	r2 := parseToolReport(lines[4])
	if !r2.Accepted {
		t.Fatalf("expected recovered submit_claim to be accepted, got %+v", r2)
	}
}

func TestMCPServer_ToolsAndErrorEdgeCases(t *testing.T) {
	l := ledger.New(nil)
	ev, err := l.Append(ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "t1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx/nginx.conf",
			ContentSHA256: "abc",
			Evaluator:     "e@1",
		},
		Facts: []ir.Fact{{Key: "k", Polarity: ir.TruthTrue}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}

	reqLines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_evidence","arguments":{"evidence_id":"` + ev.ID + `"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_policies","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
		`null`,
		`{bad json`,
	}
	var out bytes.Buffer
	srv := mcp.NewServer(l, reg)
	if err := srv.Serve(strings.NewReader(strings.Join(reqLines, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (including null -> -32600 and bad json -> -32700), got %d:\n%s", len(lines), out.String())
	}

	checkErrCode := func(line string, want int) {
		t.Helper()
		var r struct {
			Error *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil || r.Error == nil || r.Error.Code != want {
			t.Fatalf("expected error code %d in %s", want, line)
		}
	}
	checkErrCode(lines[3], -32601)
	checkErrCode(lines[4], -32600)
	checkErrCode(lines[5], -32700)

	// Nil reader must return -32603 instead of panicking
	var nilOut bytes.Buffer
	nilSrv := mcp.NewServer(nil, reg)
	if err := nilSrv.Serve(strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_evidence","arguments":{}}}`+"\n"), &nilOut); err != nil {
		t.Fatalf("nilSrv Serve failed: %v", err)
	}
	checkErrCode(strings.TrimSpace(nilOut.String()), -32603)
}

func TestMCPServer_WithCapabilityCatalog(t *testing.T) {
	l := ledger.New(nil)
	ev, err := l.Append(ir.EvidenceAtom{
		Plane:    ir.PlaneContainerMerged,
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "img-1", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/usr/sbin/nginx",
			ContentSHA256: "abc",
			Evaluator:     "bin@1",
		},
		Facts: []ir.Fact{{Key: "nginx.cve_affected", Polarity: ir.TruthTrue}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := verifier.NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c-cat","claim_type":"core.public_exploitability","verdict":"CONFIRMED","cited_evidence_ids":["` + ev.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + ev.ID + `"],"fact_key":"nginx.cve_affected"}}}}`,
	}
	var out bytes.Buffer
	srv := mcp.NewServerWithCatalog(l, reg, cat)
	if err := srv.Serve(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "hids_query_runtime") {
		t.Fatalf("expected list_capabilities to contain hids_query_runtime, got %s", lines[0])
	}
	if !strings.Contains(lines[1], "suggested_producers") || !strings.Contains(lines[1], "hids_query_runtime") {
		t.Fatalf("expected submit_claim remediation to be enriched with suggested_producers, got %s", lines[1])
	}
}
