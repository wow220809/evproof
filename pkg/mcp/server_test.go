package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/mcp"
	"github.com/wow220809/evproof/pkg/snapshotfs"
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

func TestMCPServer_SnapshotToolsClosedLoop(t *testing.T) {
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
		t.Fatal(err)
	}
	cat, err := verifier.NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}

	// Build a single combined snapshot tree by copying corpus fixtures for all 4 evaluators + an app script for disk_read_range.
	root := t.TempDir()
	corpusRoots := []string{
		filepath.Join("..", "..", "corpus", "nginx", "case-001-add-header-reset", "fs"),
		filepath.Join("..", "..", "corpus", "sshd", "case-001-first-match-wins", "fs"),
		filepath.Join("..", "..", "corpus", "redis", "case-001-bind-override-and-empty-pass", "fs"),
		filepath.Join("..", "..", "corpus", "k8snode", "case-001-systemd-dropin-cli-overrides-yaml", "fs"),
	}
	for _, srcRoot := range corpusRoots {
		err := filepath.Walk(srcRoot, func(p string, info os.FileInfo, werr error) error {
			if werr != nil {
				return werr
			}
			rel, err := filepath.Rel(srcRoot, p)
			if err != nil {
				return err
			}
			dst := filepath.Join(root, rel)
			if info.IsDir() {
				return os.MkdirAll(dst, 0o755)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, data, 0o644)
		})
		if err != nil {
			t.Fatalf("copy corpus %s: %v", srcRoot, err)
		}
	}
	// Add a custom file for disk_read_range + a sensitive file that must be refused.
	if err := os.MkdirAll(filepath.Join(root, "opt", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "opt", "app", "start.sh"), []byte("#!/bin/sh\nAPI_TOKEN=SYNTH_LEAK_GUARD_42\nexec /usr/bin/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "shadow"), []byte("root:$6$fakehash:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "node-closed-loop", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("closed-loop-key"))
	srv, err := mcp.NewServerWithOptions(mcp.ServerOptions{
		Reader:   l,
		Writer:   l,
		Registry: reg,
		Catalog:  cat,
		Snapshot: sfs,
	})
	if err != nil {
		t.Fatalf("NewServerWithOptions: %v", err)
	}

	// Step 1: tools/list must advertise all 13 tools.
	var out1 bytes.Buffer
	if err := srv.Serve(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out1); err != nil {
		t.Fatal(err)
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out1.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 13 {
		t.Fatalf("expected 13 tools in snapshot mode, got %d: %+v", len(listResp.Result.Tools), listResp.Result.Tools)
	}

	// Step 2: Run all 4 evaluators + disk_list_dir + disk_glob + disk_read_range and parse returned EvidenceAtoms.
	callToolAtom := func(id int, tool string, argsJSON string) ir.EvidenceAtom {
		t.Helper()
		req := `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + argsJSON + `}}` + "\n"
		var buf bytes.Buffer
		if err := srv.Serve(strings.NewReader(req), &buf); err != nil {
			t.Fatalf("Serve %s: %v", tool, err)
		}
		var wrap struct {
			Error *struct {
				Code    int
				Message string
			} `json:"error"`
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(buf.Bytes(), &wrap); err != nil {
			t.Fatalf("decode %s response: %v (%s)", tool, err, buf.String())
		}
		if wrap.Error != nil || wrap.Result.IsError || len(wrap.Result.Content) == 0 {
			t.Fatalf("tool %s failed unexpectedly: %s", tool, buf.String())
		}
		var atom ir.EvidenceAtom
		if err := json.Unmarshal([]byte(wrap.Result.Content[0].Text), &atom); err != nil {
			t.Fatalf("decode atom from %s: %v", tool, err)
		}
		return atom
	}

	nginxAtom := callToolAtom(1, "nginx_eval_config", `{}`)
	sshdAtom := callToolAtom(2, "sshd_eval_config", `{}`)
	redisAtom := callToolAtom(3, "redis_eval_config", `{}`)
	k8sAtom := callToolAtom(4, "k8snode_eval_config", `{}`)
	dirAtom := callToolAtom(5, "disk_list_dir", `{"path":"/opt/app","offset":0,"max_entries":50}`)
	globAtom := callToolAtom(6, "disk_glob", `{"pattern":"/opt/app/*.sh","max_matches":50}`)
	excerptAtom := callToolAtom(7, "disk_read_range", `{"path":"/opt/app/start.sh","start_line":1,"max_lines":10}`)

	if dirAtom.Strength != ir.StrengthObservedRawExcerpt || globAtom.Strength != ir.StrengthObservedRawExcerpt {
		t.Fatalf("expected observed_raw_excerpt for dir/glob, got %s / %s", dirAtom.Strength, globAtom.Strength)
	}
	dirObs, _ := dirAtom.FindFact("fs.dir.observed")
	globMatched, _ := globAtom.FindFact("fs.glob.matched")
	if dirObs.Value != true || globMatched.Value != true {
		t.Fatalf("expected dir observed=true & glob matched=true, got %+v / %+v", dirObs, globMatched)
	}

	if nginxAtom.Subject.Component != "nginx" || sshdAtom.Subject.Component != "sshd" || redisAtom.Subject.Component != "redis" || k8sAtom.Subject.Component != "k8snode" {
		t.Fatalf("unexpected evaluator components: %s %s %s %s", nginxAtom.Subject.Component, sshdAtom.Subject.Component, redisAtom.Subject.Component, k8sAtom.Subject.Component)
	}
	if excerptAtom.Strength != ir.StrengthObservedRawExcerpt {
		t.Fatalf("expected observed_raw_excerpt, got %s", excerptAtom.Strength)
	}
	excerptRaw, _ := json.Marshal(excerptAtom)
	if strings.Contains(string(excerptRaw), "SYNTH_LEAK_GUARD_42") {
		t.Fatalf("secret leaked in disk_read_range atom: %s", string(excerptRaw))
	}

	// Step 3: Verify closed-loop submit_claim on k8snode atom (runtime overreach rejected -> static intent accepted)
	// and disk_read_range atom (ai_assisted_finding accepted, static_config_intent rejected).
	claims := []string{
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c-over","claim_type":"core.effective_runtime_cfg","verdict":"CONFIRMED","cited_evidence_ids":["` + k8sAtom.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + k8sAtom.ID + `"],"fact_key":"k8s.kubelet.anonymous_auth"}}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c-ok","claim_type":"core.static_config_intent","verdict":"INTENT_ONLY","cited_evidence_ids":["` + k8sAtom.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + k8sAtom.ID + `"],"fact_key":"k8s.kubelet.anonymous_auth"}}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c-ai","claim_type":"core.ai_assisted_finding","verdict":"CONFIRMED","cited_evidence_ids":["` + excerptAtom.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + excerptAtom.ID + `"],"fact_key":"fs.excerpt.observed"}}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"submit_claim","arguments":{"claim_id":"c-ai-over","claim_type":"core.static_config_intent","verdict":"INTENT_ONLY","cited_evidence_ids":["` + excerptAtom.ID + `"],"derivation":{"kind":"fact_ref","evidence_ids":["` + excerptAtom.ID + `"],"fact_key":"fs.excerpt.observed"}}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/shadow"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{"main_config":"/etc/nginx/no-such-file.conf"}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/no/such/dir"}}}`,
		`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/nonexistent/[bad"}}}`,
	}
	var outClaims bytes.Buffer
	if err := srv.Serve(strings.NewReader(strings.Join(claims, "\n")+"\n"), &outClaims); err != nil {
		t.Fatal(err)
	}
	respLines := strings.Split(strings.TrimSpace(outClaims.String()), "\n")
	if len(respLines) != 8 {
		t.Fatalf("expected 8 responses, got %d:\n%s", len(respLines), outClaims.String())
	}

	decodeReport := func(line string) verifier.VerificationReport {
		t.Helper()
		var w struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &w); err != nil {
			t.Fatal(err)
		}
		var rep verifier.VerificationReport
		if err := json.Unmarshal([]byte(w.Result.Content[0].Text), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}

	if rep := decodeReport(respLines[0]); rep.Accepted || !strings.Contains(respLines[0], "hids_query_runtime") {
		t.Fatalf("expected c-over rejected with hids_query_runtime remediation, got %s", respLines[0])
	}
	if rep := decodeReport(respLines[1]); !rep.Accepted || rep.ComputedTruth != ir.TruthTrue {
		t.Fatalf("expected c-ok accepted TRUE, got %+v", rep)
	}
	if rep := decodeReport(respLines[2]); !rep.Accepted {
		t.Fatalf("expected c-ai accepted, got %+v", rep)
	}
	if rep := decodeReport(respLines[3]); rep.Accepted {
		t.Fatalf("expected observed_raw_excerpt rejected for core.static_config_intent")
	}

	// Sensitive /etc/shadow refusal, missing-file evaluator error, missing-dir listing, and malformed glob
	// must return IsError=true without leaking host root!
	realRoot, _ := filepath.EvalSymlinks(root)
	for _, errResp := range []string{respLines[4], respLines[5], respLines[6], respLines[7]} {
		if !strings.Contains(errResp, `"isError":true`) {
			t.Errorf("expected isError:true in %s", errResp)
		}
		if strings.Contains(errResp, root) || (realRoot != "" && strings.Contains(errResp, realRoot)) {
			t.Errorf("tool error leaked host snapshot root path: %s", errResp)
		}
	}
}

func TestMCPServer_SnapshotToolsValidationAndSecurity(t *testing.T) {
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(nil)
	root := t.TempDir()
	sfs, err := snapshotfs.NewDirFS(root, "node-val", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	// 1. NewServerWithOptions fail-closed invariants (including typed-nil interface!).
	var typedNilSFS *snapshotfs.DirFS
	var typedNilLedger *ledger.Ledger
	badOpts := []mcp.ServerOptions{
		{Reader: nil, Registry: reg},
		{Reader: typedNilLedger, Registry: reg},
		{Reader: l, Registry: nil},
		{Reader: l, Registry: reg, Snapshot: sfs, Writer: nil},
		{Reader: l, Registry: reg, Snapshot: sfs, Writer: typedNilLedger},
		{Reader: l, Registry: reg, Snapshot: nil, Writer: l},
		{Reader: l, Registry: reg, Snapshot: typedNilSFS, Writer: l},
	}
	for i, opts := range badOpts {
		if _, err := mcp.NewServerWithOptions(opts); err == nil {
			t.Errorf("badOpts[%d]: expected NewServerWithOptions to fail closed", i)
		}
	}

	// 2. Read-only mode: tools/list returns exactly 5 tools; calling snapshot tools returns -32602; nil catalog list_capabilities returns [].
	roSrv := mcp.NewServer(l, reg)
	roReqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/hostname"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/*"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{}}}`,
	}
	var roOut bytes.Buffer
	if err := roSrv.Serve(strings.NewReader(strings.Join(roReqs, "\n")+"\n"), &roOut); err != nil {
		t.Fatal(err)
	}
	roLines := strings.Split(strings.TrimSpace(roOut.String()), "\n")
	if len(roLines) != 7 {
		t.Fatalf("expected 7 responses, got %d", len(roLines))
	}
	if strings.Contains(roLines[0], "nginx_eval_config") || strings.Contains(roLines[0], "k8setcd_eval_routes") || strings.Contains(roLines[0], "disk_read_range") || strings.Contains(roLines[0], "disk_list_dir") || strings.Contains(roLines[0], "disk_glob") {
		t.Fatalf("read-only mode must NOT advertise snapshot tools: %s", roLines[0])
	}
	if !strings.Contains(roLines[1], `[]`) {
		t.Fatalf("expected nil catalog list_capabilities to return [], got %s", roLines[1])
	}
	for _, idx := range []int{2, 3, 4, 5, 6} {
		if !strings.Contains(roLines[idx], `-32602`) {
			t.Errorf("expected -32602 when calling disabled snapshot tool, got %s", roLines[idx])
		}
	}

	// 3. Snapshot mode adversarial argument validation -> all must return JSON-RPC -32602.
	snapSrv, err := mcp.NewServerWithOptions(mcp.ServerOptions{
		Reader:   l,
		Writer:   l,
		Registry: reg,
		Snapshot: sfs,
	})
	if err != nil {
		t.Fatal(err)
	}
	tooManyDirs := make([]string, 17)
	for i := range tooManyDirs {
		tooManyDirs[i] = "/etc/systemd/system"
	}
	tooManyJSON, _ := json.Marshal(tooManyDirs)

	badCalls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"disk_read_range","arguments":null}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"disk_read_range","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/hosts","start_line":0}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/hosts","max_lines":0}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/hosts","max_lines":501}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"disk_read_range","arguments":{"path":"/etc/hosts","unknown_field":true}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{"main_config":"/etc/nginx/../../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{"prefix":"   "}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{"typo_field":"/etc/nginx/nginx.conf"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sshd_eval_config","arguments":{"base_dir":"/etc/../../ssh"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"redis_eval_config","arguments":{"main_config":"/etc/redis/../../redis.conf"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"k8snode_eval_config","arguments":{"service_dirs":[""]}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"k8snode_eval_config","arguments":{"service_dirs":["/etc/systemd/../../etc"]}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"k8snode_eval_config","arguments":{"service_dirs":` + string(tooManyJSON) + `}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"k8snode_eval_config","arguments":{"unit_name":"../kubelet.service"}}}`,
		`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"disk_list_dir","arguments":null}}`,
		`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/","offset":-1}}}`,
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/","max_entries":0}}}`,
		`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/","max_entries":201}}}`,
		`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/etc/../../etc"}}}`,
		`{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"disk_list_dir","arguments":{"path":"/","unknown":1}}}`,
		`{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"disk_glob","arguments":null}}`,
		`{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"disk_glob","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/*","max_matches":0}}}`,
		`{"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/*","max_matches":201}}}`,
		`{"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/etc/../*"}}}`,
		`{"jsonrpc":"2.0","id":29,"method":"tools/call","params":{"name":"disk_glob","arguments":{"pattern":"/*","unknown":true}}}`,
		`{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"db_path":"/var/../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"offset":-1}}}`,
		`{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"limit":0}}}`,
		`{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"limit":201}}}`,
		`{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"unknown_arg":true}}}`,
	}
	var badOut bytes.Buffer
	if err := snapSrv.Serve(strings.NewReader(strings.Join(badCalls, "\n")+"\n"), &badOut); err != nil {
		t.Fatal(err)
	}
	badLines := strings.Split(strings.TrimSpace(badOut.String()), "\n")
	if len(badLines) != len(badCalls) {
		t.Fatalf("expected %d responses, got %d", len(badCalls), len(badLines))
	}
	for i, line := range badLines {
		if !strings.Contains(line, `-32602`) {
			t.Errorf("badCalls[%d] expected -32602, got %s", i, line)
		}
	}

	// Verify k8setcd_eval_routes rejects /registry/secrets/ prefix_filter fail-closed (isError=true)
	// and cleanly emits db_valid=false atom when default db is absent.
	var etcdOut bytes.Buffer
	etcdReqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{"prefix_filter":"/registry/secrets/"}}}`,
		`{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"k8setcd_eval_routes","arguments":{}}}`,
	}, "\n") + "\n"
	if err := snapSrv.Serve(strings.NewReader(etcdReqs), &etcdOut); err != nil {
		t.Fatal(err)
	}
	etcdLines := strings.Split(strings.TrimSpace(etcdOut.String()), "\n")
	if len(etcdLines) != 2 {
		t.Fatalf("expected 2 k8setcd responses, got %d", len(etcdLines))
	}
	if !strings.Contains(etcdLines[0], `"isError":true`) || !strings.Contains(etcdLines[0], `outside hardcoded routing allowlist`) {
		t.Fatalf("expected /registry/secrets/ refusal, got %s", etcdLines[0])
	}
	if strings.Contains(etcdLines[1], `"isError":true`) || !strings.Contains(etcdLines[1], `ETCD_DB_UNREADABLE`) {
		t.Fatalf("expected missing db_path to append ETCD_DB_UNREADABLE atom, got %s", etcdLines[1])
	}
}
