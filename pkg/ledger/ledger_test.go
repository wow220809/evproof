package ledger_test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
)

func TestLedgerAppendJSONLRoundTripAndIntegrity(t *testing.T) {
	hmacKey := []byte("session-secret-key")
	l := ledger.New(hmacKey)

	loc := time.FixedZone("CST", 8*3600)
	atom := ir.EvidenceAtom{
		Plane:    "control_plane.gateway",
		Strength: ir.StrengthProvenPresent,
		Subject:  ir.Subject{TargetID: "gw-1", Component: "apisix"},
		Provenance: ir.Provenance{
			Path:          "/apisix/admin/routes/42",
			ByteRange:     &[2]int64{0, 64},
			ContentSHA256: "0123456789abcdef",
			Evaluator:     "apisix-ro@0.1.0",
			CollectedAt:   time.Date(2026, 12, 13, 22, 15, 0, 500000000, loc),
		},
		Facts: []ir.Fact{
			{Key: "route.public", Value: true, Polarity: ir.TruthTrue},
			{Key: "route.port", Value: int(443), Polarity: ir.TruthTrue},
		},
		CoverageGaps: []ir.CoverageGap{},
	}

	written, err := l.Append(atom)
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if written.ID == "" || written.Digest == "" || written.Signature == "" {
		t.Fatalf("expected populated ID/Digest/Signature, got %+v", written)
	}
	if err := l.VerifyIntegrity(written); err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}

	// Mutating returned atom must not affect ledger state
	written.Facts[0].Polarity = ir.TruthFalse
	got, ok := l.Get(written.ID)
	if !ok {
		t.Fatalf("Get(%s) not found", written.ID)
	}
	if got.Facts[0].Polarity != ir.TruthTrue {
		t.Fatal("mutation of Append return value leaked into ledger")
	}
	if err := l.VerifyIntegrity(written); err == nil {
		t.Fatal("expected VerifyIntegrity to fail on tampered atom")
	}

	// SaveJSONL -> LoadJSONL -> VerifyIntegrity round-trip
	tmp := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := l.SaveJSONL(tmp); err != nil {
		t.Fatalf("SaveJSONL failed: %v", err)
	}
	loaded, err := ledger.LoadJSONL(tmp, hmacKey)
	if err != nil {
		t.Fatalf("LoadJSONL failed: %v", err)
	}
	gotLoaded, ok := loaded.Get(written.ID)
	if !ok {
		t.Fatalf("loaded ledger missing %s", written.ID)
	}
	if err := loaded.VerifyIntegrity(gotLoaded); err != nil {
		t.Fatalf("loaded VerifyIntegrity failed: %v", err)
	}

	// Wrong HMAC key must reject LoadJSONL
	if _, err := ledger.LoadJSONL(tmp, []byte("wrong-key")); err == nil {
		t.Fatal("expected LoadJSONL to fail with wrong HMAC key")
	}

	// Tampered JSONL file must fail-closed on LoadJSONL
	raw, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(tampered, append(raw[:len(raw)-2], []byte("X}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.LoadJSONL(tampered, hmacKey); err == nil {
		t.Fatal("expected LoadJSONL to fail on tampered JSONL")
	}

	// Trailing JSON token on a JSONL line must be rejected
	trailing := filepath.Join(t.TempDir(), "trailing.jsonl")
	trimmedRaw := raw
	for len(trimmedRaw) > 0 && (trimmedRaw[len(trimmedRaw)-1] == '\n' || trimmedRaw[len(trimmedRaw)-1] == '\r') {
		trimmedRaw = trimmedRaw[:len(trimmedRaw)-1]
	}
	if err := os.WriteFile(trailing, append(trimmedRaw, []byte(" {}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.LoadJSONL(trailing, hmacKey); err == nil {
		t.Fatal("expected LoadJSONL to fail on trailing JSON token")
	}

	// Stream exceeding maxTotalBytes must error instead of silently truncating
	if _, err := ledger.LoadJSONLReader(bytes.NewReader(raw), hmacKey, ledger.MaxJSONLLineBytes, len(raw)-1); err == nil {
		t.Fatal("expected LoadJSONLReader to fail when stream exceeds maxTotalBytes")
	}
}

func TestLedgerConcurrentSaveAndAppend(t *testing.T) {
	l := ledger.New([]byte("conc-key"))
	tmp := filepath.Join(t.TempDir(), "conc.jsonl")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := l.Append(ir.EvidenceAtom{
				Plane:    ir.PlaneHostPersisted,
				Strength: ir.StrengthProvenPresent,
				Subject:  ir.Subject{TargetID: "t", Component: "c"},
				Provenance: ir.Provenance{
					Path:          "/etc/f",
					ContentSHA256: "abc",
					Evaluator:     "e@1",
				},
				Facts: []ir.Fact{{Key: "idx", Value: int64(idx), Polarity: ir.TruthTrue}},
			})
			if err != nil {
				t.Errorf("concurrent Append failed: %v", err)
			}
			if err := l.SaveJSONL(tmp); err != nil {
				t.Errorf("concurrent SaveJSONL failed: %v", err)
			}
		}(i)
	}
	wg.Wait()
}
