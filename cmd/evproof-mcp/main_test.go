package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
)

func TestRun_CLIFlagsAndSnapshotLifecycle(t *testing.T) {
	// 1. Missing/non-existent --snapshot-root fails closed (exit 1).
	var out, errBuf bytes.Buffer
	if code := run([]string{"--snapshot-root", filepath.Join(t.TempDir(), "does-not-exist")}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for non-existent --snapshot-root, got %d", code)
	}

	// 2. Explicit whitespace-only --snapshot-root fails closed (exit 1).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--snapshot-root", "   "}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for whitespace-only --snapshot-root, got %d", code)
	}

	// 3. Orphan --snapshot-id or --snapshot-plane without --snapshot-root fails closed (exit 1).
	for _, args := range [][]string{
		{"--snapshot-id", "prod-node-1"},
		{"--snapshot-plane", "container_merged"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 for orphan flag %v, got %d", args, code)
		}
	}

	// 4. Non-offline --snapshot-plane (host_runtime) fails closed (exit 1).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--snapshot-root", t.TempDir(), "--snapshot-plane", "host_runtime"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for host_runtime --snapshot-plane, got %d", code)
	}

	// 5. Read-only mode (no --snapshot-root): tools/list exposes 5 tools, exit 0.
	out.Reset()
	errBuf.Reset()
	if code := run(nil, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out, &errBuf); code != 0 {
		t.Fatalf("read-only mode expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var roResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &roResp); err != nil {
		t.Fatalf("decode read-only tools/list: %v", err)
	}
	if len(roResp.Result.Tools) != 5 {
		t.Fatalf("expected 5 tools in read-only CLI mode, got %d", len(roResp.Result.Tools))
	}

	// 6. Snapshot-enabled mode against real nginx corpus fs: tools/list exposes 12 tools and nginx_eval_config succeeds!
	nginxFS := filepath.Join("..", "..", "corpus", "nginx", "case-001-add-header-reset", "fs")
	inReqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nginx_eval_config","arguments":{}}}`,
	}, "\n") + "\n"
	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"--snapshot-root", nginxFS,
		"--snapshot-plane", "container_merged",
		"--snapshot-id", "img-nginx-demo",
	}, strings.NewReader(inReqs), &out, &errBuf)
	if code != 0 {
		t.Fatalf("snapshot mode expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d:\n%s", len(lines), out.String())
	}
	var snapList struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &snapList); err != nil {
		t.Fatal(err)
	}
	if len(snapList.Result.Tools) != 12 {
		t.Fatalf("expected 12 tools in snapshot CLI mode, got %d", len(snapList.Result.Tools))
	}
	var callWrap struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &callWrap); err != nil {
		t.Fatalf("decode nginx_eval_config response: %v", err)
	}
	if callWrap.Result.IsError || len(callWrap.Result.Content) == 0 {
		t.Fatalf("expected successful nginx_eval_config tool call, got %s", lines[1])
	}
	var atom ir.EvidenceAtom
	if err := json.Unmarshal([]byte(callWrap.Result.Content[0].Text), &atom); err != nil {
		t.Fatalf("decode EvidenceAtom: %v", err)
	}
	if atom.Subject.TargetID != "img-nginx-demo" || atom.Plane != ir.PlaneContainerMerged {
		t.Fatalf("expected target_id=img-nginx-demo plane=container_merged, got %+v", atom)
	}
}
