package evaluator_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/k8snode"
	"github.com/wow220809/evproof/pkg/evaluator/nginx"
	"github.com/wow220809/evproof/pkg/evaluator/redis"
	"github.com/wow220809/evproof/pkg/evaluator/sshd"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/logic"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

type corpusMeta struct {
	CaseID    string   `json:"case_id"`
	Component string   `json:"component"`
	Plane     ir.Plane `json:"plane"`
}

type expectedFact struct {
	Value    any           `json:"value"`
	Polarity ir.TruthValue `json:"polarity"`
}

type corpusExpected struct {
	ExpectedFacts            map[string]expectedFact  `json:"expected_facts"`
	ExpectedLiftedTruth      map[string]ir.TruthValue `json:"expected_lifted_truth"`
	ExpectedOverrideContains map[string]string        `json:"expected_override_contains"`
	ExpectedGapCodes         []string                 `json:"expected_gap_codes"`
	ExpectedUnknownReasons   []string                 `json:"expected_unknown_reasons"`
}

// TestGoldenForensicCorpus automatically discovers every corpus/<component>/case-*
// directory, mounts its fs/ via root-confined SnapshotFS, runs the matching deterministic
// Evaluator, and verifies both exact semantic facts and Proof Verifier integration.
func TestGoldenForensicCorpus(t *testing.T) {
	corpusRoot := filepath.Join("..", "..", "corpus")
	components, err := os.ReadDir(corpusRoot)
	if err != nil {
		t.Fatalf("read corpus root %s: %v", corpusRoot, err)
	}

	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}

	totalCases := 0
	for _, compEnt := range components {
		if !compEnt.IsDir() {
			continue
		}
		compDir := filepath.Join(corpusRoot, compEnt.Name())
		cases, err := os.ReadDir(compDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, caseEnt := range cases {
			if !caseEnt.IsDir() || !strings.HasPrefix(caseEnt.Name(), "case-") {
				continue
			}
			totalCases++
			caseDir := filepath.Join(compDir, caseEnt.Name())
			t.Run(compEnt.Name()+"/"+caseEnt.Name(), func(t *testing.T) {
				runCorpusCase(t, caseDir, reg)
			})
		}
	}
	if totalCases < 10 {
		t.Fatalf("expected at least 10 golden corpus cases, discovered %d", totalCases)
	}
}

func runCorpusCase(t *testing.T, caseDir string, reg *verifier.PolicyRegistry) {
	t.Helper()
	var meta corpusMeta
	rawMeta, err := os.ReadFile(filepath.Join(caseDir, "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		t.Fatal(err)
	}

	var exp corpusExpected
	rawExp, err := os.ReadFile(filepath.Join(caseDir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawExp, &exp); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(filepath.Join(caseDir, "fs"), meta.CaseID, meta.Plane, snapshotfs.Limits{})
	if err != nil {
		t.Fatalf("NewDirFS failed: %v", err)
	}
	l := ledger.New([]byte("corpus-key"))

	var atom ir.EvidenceAtom
	switch meta.Component {
	case "k8snode":
		atom, err = k8snode.Evaluate(l, sfs, k8snode.Options{})
	case "nginx":
		atom, err = nginx.Evaluate(l, sfs, nginx.Options{})
	case "redis":
		atom, err = redis.Evaluate(l, sfs, redis.Options{})
	case "sshd":
		atom, err = sshd.Evaluate(l, sfs, sshd.Options{})
	default:
		t.Fatalf("unsupported corpus component %q", meta.Component)
	}
	if err != nil {
		t.Fatalf("Evaluate(%s) failed: %v", meta.Component, err)
	}

	for key, want := range exp.ExpectedFacts {
		got, ok := atom.FindFact(key)
		if !ok {
			t.Errorf("missing expected fact %q", key)
			continue
		}
		if got.Polarity != want.Polarity {
			t.Errorf("fact %q polarity=%s, want %s", key, got.Polarity, want.Polarity)
		}
		eq, err := ir.ValuesEqual(got.Value, want.Value)
		if err != nil || !eq {
			t.Errorf("fact %q value=%v (%T), want %v (%T)", key, got.Value, got.Value, want.Value, want.Value)
		}
	}

	for key, wantTruth := range exp.ExpectedLiftedTruth {
		gotTruth, _ := logic.Lift(atom, key)
		if gotTruth != wantTruth {
			t.Errorf("Lift(%q) = %s, want %s", key, gotTruth, wantTruth)
		}
	}

	for key, wantSub := range exp.ExpectedOverrideContains {
		got, ok := atom.FindFact(key)
		if !ok {
			t.Errorf("missing fact %q for override check", key)
			continue
		}
		joined := strings.Join(got.OverrideChain, ",")
		if !strings.Contains(joined, wantSub) {
			t.Errorf("fact %q override_chain=%q does not contain %q", key, joined, wantSub)
		}
	}

	if len(atom.CoverageGaps) != len(exp.ExpectedGapCodes) {
		t.Errorf("gap count=%d (%+v), want %d (%v)", len(atom.CoverageGaps), atom.CoverageGaps, len(exp.ExpectedGapCodes), exp.ExpectedGapCodes)
	} else {
		for i, code := range exp.ExpectedGapCodes {
			if atom.CoverageGaps[i].Code != code {
				t.Errorf("gap[%d].Code=%q, want %q", i, atom.CoverageGaps[i].Code, code)
			}
		}
	}

	if len(atom.SymbolicUnknowns) != len(exp.ExpectedUnknownReasons) {
		t.Errorf("unknown count=%d (%+v), want %d", len(atom.SymbolicUnknowns), atom.SymbolicUnknowns, len(exp.ExpectedUnknownReasons))
	} else {
		for i, reason := range exp.ExpectedUnknownReasons {
			if atom.SymbolicUnknowns[i].Reason != reason {
				t.Errorf("unknown[%d].Reason=%q, want %q", i, atom.SymbolicUnknowns[i].Reason, reason)
			}
		}
	}

	// End-to-end Verifier integration check: static intent must be accepted when gaps/unknowns are acknowledged,
	// and MUST be rejected if trying to claim effective_runtime_cfg=CONFIRMED from offline SnapshotFS!
	var ack []string
	for _, g := range atom.CoverageGaps {
		ack = append(ack, g.ID)
	}
	for _, u := range atom.SymbolicUnknowns {
		ack = append(ack, u.ID)
	}
	repOver := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "over-" + meta.CaseID,
		ClaimType:        verifier.ClaimEffectiveRuntimeCfg,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{atom.ID},
		AcknowledgedGaps: ack,
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{atom.ID},
			FactKey:     atom.Facts[0].Key,
		},
	}, reg)
	if repOver.Accepted {
		t.Fatalf("offline evaluator atom must NOT pass core.effective_runtime_cfg=CONFIRMED")
	}
}
