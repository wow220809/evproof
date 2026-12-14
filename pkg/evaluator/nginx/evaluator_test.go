package nginx_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/nginx"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

func mkFS(t *testing.T, files map[string]string) snapshotfs.SnapshotFS {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(strings.TrimLeft(rel, "/")))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sfs, err := snapshotfs.NewDirFS(root, "nginx-unit", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return sfs
}

func TestNginxEvaluator_AdversarialAndEdgeCases(t *testing.T) {
	// 1. Repeated non-cyclic shared snippet across two servers must NOT falsely trigger INCLUDE_CYCLE,
	//    and server-level "http2 off;" must override http-level "http2 on;".
	sfs := mkFS(t, map[string]string{
		"/etc/nginx/nginx.conf": `http {
    http2 on;
    server {
        listen 443 ssl;
        http2 off;
        include snippets/hsts.conf;
    }
    server {
        listen 8443 ssl;
        http2 off;
        include snippets/hsts.conf;
    }
}`,
		"/etc/nginx/snippets/hsts.conf": `add_header strict-transport-security "max-age=31536000";`,
	})
	atom, err := nginx.Evaluate(ledger.New(nil), sfs, nginx.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if len(atom.CoverageGaps) != 0 {
		t.Fatalf("shared snippet falsely produced gaps: %+v", atom.CoverageGaps)
	}
	hsts, _ := atom.FindFact("nginx.security_header.hsts_effective")
	if hsts.Polarity != ir.TruthTrue {
		t.Fatalf("expected HSTS TRUE across both servers via shared snippet, got %+v", hsts)
	}
	h2, _ := atom.FindFact("nginx.http2.enabled")
	if h2.Polarity != ir.TruthFalse || h2.Value != false {
		t.Fatalf("expected server-level http2 off to override http-level http2 on, got %+v", h2)
	}

	// 2. Empty config (0 servers) must NOT produce vacuous TRUE on hsts_effective or http2.
	emptyFS := mkFS(t, map[string]string{
		"/etc/nginx/nginx.conf": `http { add_header Strict-Transport-Security "max-age=1"; }`,
	})
	emptyAtom, err := nginx.Evaluate(ledger.New(nil), emptyFS, nginx.Options{})
	if err != nil {
		t.Fatalf("Evaluate empty failed: %v", err)
	}
	eh, _ := emptyAtom.FindFact("nginx.security_header.hsts_effective")
	if eh.Polarity != ir.TruthUnknown {
		t.Fatalf("expected UNKNOWN (no vacuous TRUE) for 0 scopes, got %+v", eh)
	}

	// 3. True include cycle a -> b -> a must emit INCLUDE_CYCLE gap and config.complete=FALSE.
	cycFS := mkFS(t, map[string]string{
		"/etc/nginx/nginx.conf": "http { include a.conf; }",
		"/etc/nginx/a.conf":     "include b.conf;",
		"/etc/nginx/b.conf":     "include a.conf;",
	})
	cycAtom, err := nginx.Evaluate(ledger.New(nil), cycFS, nginx.Options{})
	if err != nil {
		t.Fatalf("Evaluate cycle failed: %v", err)
	}
	foundCycle := false
	for _, g := range cycAtom.CoverageGaps {
		if g.Code == "INCLUDE_CYCLE" {
			foundCycle = true
		}
	}
	if !foundCycle {
		t.Fatalf("expected INCLUDE_CYCLE gap, got %+v", cycAtom.CoverageGaps)
	}

	// 4. Unterminated quote and depth > 64 fail cleanly.
	if _, err := nginx.Parse(`http { add_header X "unclosed; }`, "/etc/nginx/nginx.conf"); err == nil {
		t.Fatal("expected error for unclosed quote")
	}
	deep := strings.Repeat("a { ", 70) + strings.Repeat("}", 70)
	if _, err := nginx.Parse(deep, "/etc/nginx/nginx.conf"); err == nil {
		t.Fatal("expected error for block depth > 64")
	}
}

func TestNginxEvaluator_NestedLocationIfEmptyQuoteRegexDollarAndListenHTTP2(t *testing.T) {
	// Nested location + if block add_header reset + empty quoted "" + regex "$ {" + legacy listen http2
	sfs := mkFS(t, map[string]string{
		"/etc/nginx/nginx.conf": `http {
    add_header Strict-Transport-Security "max-age=31536000";
    server {
        listen 443 ssl http2;
        location / {
            location ~ ^/api${
                add_header X-Cleared "";
                return 200 "http://example.test/#frag";
            }
        }
    }
}`,
	})
	atom, err := nginx.Evaluate(ledger.New(nil), sfs, nginx.Options{MainConfig: "etc/nginx/nginx.conf"})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	hsts, _ := atom.FindFact("nginx.security_header.hsts_effective")
	if hsts.Polarity != ir.TruthFalse || hsts.Value != false {
		t.Fatalf("nested location add_header \"\" must reset parent HSTS to FALSE, got %+v", hsts)
	}
	h2, _ := atom.FindFact("nginx.http2.enabled")
	if h2.Polarity != ir.TruthTrue || h2.Value != true {
		t.Fatalf("expected legacy listen ... http2 to enable HTTP/2, got %+v", h2)
	}

	// if block inside location defining add_header must also detect HSTS reset!
	ifFS := mkFS(t, map[string]string{
		"/etc/nginx/nginx.conf": `http {
    add_header Strict-Transport-Security "max-age=31536000";
    server {
        listen 443 ssl;
        location / {
            if ($request_method = OPTIONS) {
                add_header X-CORS "1";
            }
        }
    }
}`,
	})
	ifAtom, err := nginx.Evaluate(ledger.New(nil), ifFS, nginx.Options{})
	if err != nil {
		t.Fatalf("Evaluate if-block failed: %v", err)
	}
	ifHSTS, _ := ifAtom.FindFact("nginx.security_header.hsts_effective")
	if ifHSTS.Polarity != ir.TruthFalse {
		t.Fatalf("if block defining add_header must reset parent HSTS to FALSE, got %+v", ifHSTS)
	}
}
