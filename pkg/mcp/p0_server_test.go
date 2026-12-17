package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/mcp"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

func buildMinimalPE32PlusNoRsrc() []byte {
	putU16 := func(b []byte, off int, v uint16) {
		b[off] = byte(v)
		b[off+1] = byte(v >> 8)
	}
	putU32 := func(b []byte, off int, v uint32) {
		b[off] = byte(v)
		b[off+1] = byte(v >> 8)
		b[off+2] = byte(v >> 16)
		b[off+3] = byte(v >> 24)
	}
	peOff := 0x80
	img := make([]byte, 0x200)
	img[0], img[1] = 'M', 'Z'
	putU32(img, 0x3c, uint32(peOff))
	copy(img[peOff:], []byte{'P', 'E', 0, 0})
	putU16(img, peOff+4+0, 0x8664)
	putU16(img, peOff+4+16, 240)
	putU16(img, peOff+4+18, 0x2022)
	putU16(img, peOff+24, 0x20b)
	putU32(img, peOff+24+108, 16)
	return img
}

func TestMCP_P0ForensicToolsEndToEndAndValidation(t *testing.T) {
	root := t.TempDir()
	mustW := func(rel string, data []byte) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustW("usr/lib/os-release", []byte("PRETTY_NAME=\"Ubuntu 22.04.1 LTS\"\n"))
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		// ensure /etc exists
		_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		if err := os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
			t.Fatal(err)
		}
	}
	mustW("etc/nginx/nginx.conf", []byte("http {\n  map $host $backend { default 127.0.0.1; }\n}\n"))
	mustW("var/lib/dpkg/status", []byte("Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.18.0-6ubuntu14.21\n\n"))
	mustW("Windows/System32/sample.dll", buildMinimalPE32PlusNoRsrc())

	sfs, err := snapshotfs.NewDirFS(root, "mcp-p0-snap", ir.PlaneHostPersisted, snapshotfs.Limits{MaxFiles: 256})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("mcp-p0-hmac"))
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.NewServerWithOptions(mcp.ServerOptions{
		Reader:   l,
		Writer:   l,
		Registry: reg,
		Snapshot: sfs,
	})
	if err != nil {
		t.Fatal(err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"disk_stat","arguments":{"path":"/etc/os-release"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"disk_grep","arguments":{"path":"/etc/nginx","pattern":"map\\s+\\$host","max_matches":10}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"disk_pkg_info","arguments":{"packages":["nginx"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"disk_pe_meta","arguments":{"path":"/Windows/System32/sample.dll"}}}`,
		// Invalid argument checks (-32602)
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"disk_stat","arguments":{"path":"/etc/os-release","extra":1}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"disk_grep","arguments":{"path":"/etc/nginx","pattern":"","max_depth":99}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"disk_pkg_info","arguments":{"packages":[]}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"disk_pe_meta","arguments":{"path":"/etc/../../passwd"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 9 {
		t.Fatalf("expected 9 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	// 1. tools/list contains all 4 new tools
	for _, name := range []string{"disk_stat", "disk_grep", "disk_pkg_info", "disk_pe_meta"} {
		if !strings.Contains(lines[0], `"`+name+`"`) {
			t.Fatalf("tools/list missing %s: %s", name, lines[0])
		}
	}

	// 2..5: all 4 calls succeed and produce non-error EvidenceAtoms in ledger
	for idx, wantSub := range []string{
		`"fs.stat.resolved_path"`,
		`"fs.grep.matched"`,
		`"1.18.0-6ubuntu14.21"`,
		`"pe.machine"`,
	} {
		var resp struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
			Error any `json:"error"`
		}
		if err := json.Unmarshal([]byte(lines[idx+1]), &resp); err != nil {
			t.Fatalf("unmarshal resp %d: %v", idx+2, err)
		}
		if resp.Error != nil || resp.Result.IsError || len(resp.Result.Content) == 0 || !strings.Contains(resp.Result.Content[0].Text, wantSub) {
			t.Fatalf("resp %d unexpected: %s", idx+2, lines[idx+1])
		}
	}

	// 6..9: all invalid arg calls return JSON-RPC -32602
	for idx := 5; idx < 9; idx++ {
		if !strings.Contains(lines[idx], `-32602`) {
			t.Fatalf("expected -32602 for invalid call %d, got: %s", idx+1, lines[idx])
		}
	}

	// Disabled snapshot mode hides and rejects all 4 new tools
	roSrv := mcp.NewServer(l, reg)
	roReqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"disk_stat","arguments":{"path":"/"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"disk_grep","arguments":{"path":"/","pattern":"x"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"disk_pkg_info","arguments":{"packages":["nginx"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"disk_pe_meta","arguments":{"path":"/a.dll"}}}`,
	}, "\n") + "\n"
	var roOut bytes.Buffer
	if err := roSrv.Serve(strings.NewReader(roReqs), &roOut); err != nil {
		t.Fatalf("roSrv.Serve: %v", err)
	}
	roLines := strings.Split(strings.TrimSpace(roOut.String()), "\n")
	for _, name := range []string{"disk_stat", "disk_grep", "disk_pkg_info", "disk_pe_meta"} {
		if strings.Contains(roLines[0], name) {
			t.Fatalf("read-only tools/list must not expose %s", name)
		}
	}
	for i := 1; i <= 4; i++ {
		if !strings.Contains(roLines[i], `-32602`) {
			t.Fatalf("expected -32602 in disabled mode for call %d, got %s", i+1, roLines[i])
		}
	}
}
