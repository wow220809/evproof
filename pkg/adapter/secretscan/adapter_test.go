package secretscan_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/adapter/secretscan"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/verifier"
	"github.com/wow220809/evproof/policies"
)

func mustReg(t *testing.T) *verifier.PolicyRegistry {
	t.Helper()
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.LoadPackJSON(policies.DomainCloudSecPackJSON); err != nil {
		t.Fatal(err)
	}
	return reg
}

func collectGapIDs(a ir.EvidenceAtom) []string {
	var ids []string
	for _, g := range a.CoverageGaps {
		ids = append(ids, g.ID)
	}
	for _, u := range a.SymbolicUnknowns {
		ids = append(ids, u.ID)
	}
	return ids
}

func TestSecretScan_LeadVsSecretPublicMaterialAndInfraPathTraversal(t *testing.T) {
	raw := []byte(`[
  {
    "id": "f1",
    "rule_id": "aliyun-access-key-id",
    "path": "/srv/app/.env",
    "line": 3,
    "start_offset": 10,
    "end_offset": 34,
    "snippet": "ALIYUN_ACCESS_KEY_ID=LTAI5tSUPERSECRETVALUE",
    "severity": "LOW",
    "type": "CLOUD_KEY",
    "datas": [{"type": "cloud_key", "cloud_key_type": "access_key_id"}]
  },
  {
    "id": "f2",
    "rule_id": "ssh-private-key",
    "path": "/etc/pki/tls/private/../../../../root/.ssh/so.key",
    "line": 1,
    "start_offset": 0,
    "end_offset": 128,
    "snippet": "-----BEGIN RSA PRIVATE KEY-----\nRAW_PRIVATE_KEY_MATERIAL",
    "severity": "CRITICAL",
    "type": "PRIVATE_KEY",
    "datas": [{"type": "private_key", "key_algorithm": "RSA", "key_bit_length": 2048, "encrypted": false, "key_sha256": "deadbeef01"}]
  },
  {
    "id": "f3",
    "rule_id": "ssh-private-key",
    "path": "/etc/ssh/ssh_host_rsa_key",
    "line": 1,
    "snippet": "-----BEGIN OPENSSH PRIVATE KEY-----",
    "severity": "CRITICAL",
    "type": "PRIVATE_KEY",
    "datas": [{"type": "private_key", "key_algorithm": "RSA", "key_sha256": "deadbeef02"}]
  },
  {
    "id": "f4",
    "rule_id": "x509-certificate",
    "path": "/etc/ssl/certs/ca.crt",
    "line": 1,
    "snippet": "-----BEGIN CERTIFICATE-----",
    "severity": "INFO",
    "type": "CERTIFICATE"
  }
]`)

	l := ledger.New([]byte("sec-key"))
	atoms, err := secretscan.IngestJSON(l, raw, secretscan.Options{TargetID: "disk-01"})
	if err != nil {
		t.Fatalf("IngestJSON failed: %v", err)
	}
	if len(atoms) != 4 {
		t.Fatalf("expected 4 atoms, got %d", len(atoms))
	}

	// Hard hygiene check: NO raw snippet text may appear anywhere in serialized atoms!
	encoded, _ := json.Marshal(atoms)
	if strings.Contains(string(encoded), "SUPERSECRETVALUE") || strings.Contains(string(encoded), "RAW_PRIVATE_KEY_MATERIAL") {
		t.Fatal("secret hygiene violation: raw snippet leaked into EvidenceAtom")
	}

	reg := mustReg(t)

	// f1: standalone public lead -> REJECTED by core.secret_exposure=CONFIRMED (ERR_LEAD_NOT_SECRET), PASSES LEAD_ONLY!
	aLead := atoms[0]
	repLeadConf := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-lead-conf",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{aLead.ID},
		AcknowledgedGaps: collectGapIDs(aLead),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aLead.ID}, FactKey: "secret.detected"},
	}, reg)
	if repLeadConf.Accepted {
		t.Fatal("standalone lead must fail core.secret_exposure=CONFIRMED")
	}
	repLeadOK := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-lead-ok",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictLeadOnly,
		CitedEvidenceIDs: []string{aLead.ID},
		AcknowledgedGaps: collectGapIDs(aLead),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aLead.ID}, FactKey: "secret.detected"},
	}, reg)
	if !repLeadOK.Accepted {
		t.Fatalf("standalone lead should pass LEAD_ONLY, got %+v", repLeadOK.Violations)
	}

	// f2: path traversal under /etc/pki/tls/private/../../../root/.ssh/so.key MUST normalize to /root/.ssh/so.key
	// and classify as application_or_user (anomalous_leak=true), NOT expected_infrastructure!
	aPriv := atoms[1]
	if aPriv.Provenance.Path != "/root/.ssh/so.key" {
		t.Fatalf("expected normalized path /root/.ssh/so.key, got %s", aPriv.Provenance.Path)
	}
	ctxFact, _ := aPriv.FindFact("secret.context")
	if ctxFact.Value != "application_or_user" {
		t.Fatalf("path traversal evasion! expected application_or_user, got %v", ctxFact.Value)
	}
	encFact, ok := aPriv.FindFact("secret.private_key.passphrase_protected")
	if !ok || encFact.Value != false || encFact.Polarity != ir.TruthFalse {
		t.Fatalf("expected passphrase_protected=false/FALSE, got (%+v, %v)", encFact, ok)
	}
	// Passes core.secret_exposure=CONFIRMED, blocked on secret.active_high_priv without cloud_iam!
	repPrivOK := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-priv-ok",
		ClaimType:        verifier.ClaimSecretExposure,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{aPriv.ID},
		AcknowledgedGaps: collectGapIDs(aPriv),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aPriv.ID}, FactKey: "secret.detected"},
	}, reg)
	if !repPrivOK.Accepted {
		t.Fatalf("expected private key secret to pass core.secret_exposure=CONFIRMED, got %+v", repPrivOK.Violations)
	}
	repLiveFail := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-priv-live",
		ClaimType:        "secret.active_high_priv",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{aPriv.ID},
		AcknowledgedGaps: collectGapIDs(aPriv),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aPriv.ID}, FactKey: "secret.detected"},
	}, reg)
	if repLiveFail.Accepted {
		t.Fatal("static secret finding must NOT pass secret.active_high_priv without control_plane.cloud_iam")
	}

	// f3: /etc/ssh/ssh_host_rsa_key -> expected_infrastructure + nil Encrypted -> unk-enc symbolic unknown
	aHost := atoms[2]
	hostCtx, _ := aHost.FindFact("secret.context")
	if hostCtx.Value != "expected_infrastructure" {
		t.Fatalf("expected expected_infrastructure for ssh_host_rsa_key, got %v", hostCtx.Value)
	}
	foundUnkEnc := false
	for _, u := range aHost.SymbolicUnknowns {
		if strings.HasPrefix(u.ID, "unk-enc-") {
			foundUnkEnc = true
		}
	}
	if !foundUnkEnc {
		t.Fatalf("expected unk-enc-* SymbolicUnknown for nil Encrypted on PRIVATE_KEY, got %+v", aHost.SymbolicUnknowns)
	}

	// f4: CERTIFICATE -> public_material, rejected by BOTH CONFIRMED and LEAD_ONLY!
	aCert := atoms[3]
	for _, v := range []verifier.Verdict{verifier.VerdictConfirmed, verifier.VerdictLeadOnly} {
		repCert := verifier.Verify(l, verifier.ClaimBundle{
			ClaimID:          "c-cert-" + string(v),
			ClaimType:        verifier.ClaimSecretExposure,
			Verdict:          v,
			CitedEvidenceIDs: []string{aCert.ID},
			AcknowledgedGaps: collectGapIDs(aCert),
			Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aCert.ID}, FactKey: "secret.detected"},
		}, reg)
		if repCert.Accepted {
			t.Fatalf("CERTIFICATE must not pass core.secret_exposure=%s", v)
		}
	}
}

func TestSecretScan_Overlay2ShadowedResidualAndTruncatedFindings(t *testing.T) {
	raw := []byte(`{
  "target_id": "img@sha256:aaaa",
  "plane": "container_merged",
  "truncated": true,
  "truncation_reason": "max_file_bytes exceeded on /var/log/huge.log",
  "findings": [
    {
      "id": "s1",
      "rule_id": "github-pat",
      "path": "/app/.env",
      "line": 2,
      "severity": "CRITICAL",
      "type": "TOKEN",
      "layer_digest": "sha256:lower111",
      "shadowed_by": "sha256:upper222"
    }
  ]
}`)

	l := ledger.New(nil)
	atoms, err := secretscan.IngestJSON(l, raw, secretscan.Options{})
	if err != nil {
		t.Fatalf("IngestJSON failed: %v", err)
	}
	a := atoms[0]
	if a.Plane != ir.PlaneContainerMerged || a.Provenance.LayerDigest != "sha256:lower111" {
		t.Fatalf("unexpected container_merged provenance: %+v", a)
	}
	gaps := collectGapIDs(a)
	hasTruncGap := false
	for _, id := range gaps {
		if id == "gap-scan-truncated" {
			hasTruncGap = true
		}
	}
	if !hasTruncGap {
		t.Fatalf("expected gap-scan-truncated on truncated non-empty scan, got %v", gaps)
	}

	reg := mustReg(t)
	// Must pass container.shadowed_secret_residual=CONFIRMED once gap-scan-truncated + liveness unknown are disclosed!
	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "c-shadowed",
		ClaimType:        "container.shadowed_secret_residual",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{a.ID},
		AcknowledgedGaps: gaps,
		Derivation: verifier.Expr{
			Kind: verifier.ExprAnd,
			Children: []verifier.Expr{
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{a.ID}, FactKey: "secret.detected"},
				{Kind: verifier.ExprFactRef, EvidenceIDs: []string{a.ID}, FactKey: "overlay2.residual_in_lower_layer"},
			},
		},
	}, reg)
	if !rep.Accepted {
		t.Fatalf("expected container.shadowed_secret_residual=CONFIRMED to pass, got %+v", rep.Violations)
	}
}

func TestSecretScan_EmptyScopeClosedWorldAndUnrelatedAtomDefense(t *testing.T) {
	reg := mustReg(t)

	// 1. Bare [] (unattested scope) -> MUST NOT pass secret.offline_scan_clean=REFUTED; passes PARTIAL_NOT_FOUND.
	l1 := ledger.New(nil)
	a1, err := secretscan.IngestJSON(l1, []byte(`[]`), secretscan.Options{TargetID: "disk-bare"})
	if err != nil {
		t.Fatal(err)
	}
	repBare := verifier.Verify(l1, verifier.ClaimBundle{
		ClaimID:          "c-bare-refuted",
		ClaimType:        "secret.offline_scan_clean",
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{a1[0].ID},
		AcknowledgedGaps: collectGapIDs(a1[0]),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{a1[0].ID}, FactKey: "secret.detected"},
	}, reg)
	if repBare.Accepted {
		t.Fatal("bare [] findings must NOT pass closed-world secret.offline_scan_clean=REFUTED")
	}
	repBarePartial := verifier.Verify(l1, verifier.ClaimBundle{
		ClaimID:          "c-bare-partial",
		ClaimType:        "secret.offline_scan_clean",
		Verdict:          verifier.VerdictPartialNotFound,
		CitedEvidenceIDs: []string{a1[0].ID},
		AcknowledgedGaps: collectGapIDs(a1[0]),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{a1[0].ID}, FactKey: "secret.detected"},
	}, reg)
	if !repBarePartial.Accepted {
		t.Fatalf("bare [] should pass PARTIAL_NOT_FOUND, got %+v", repBarePartial.Violations)
	}

	// 2. complete_scope=true && truncated=false -> PASSES secret.offline_scan_clean=REFUTED!
	l2 := ledger.New(nil)
	a2, err := secretscan.IngestJSON(l2, []byte(`{"target_id":"disk-clean","complete_scope":true,"truncated":false,"findings":[]}`), secretscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	repClean := verifier.Verify(l2, verifier.ClaimBundle{
		ClaimID:          "c-clean",
		ClaimType:        "secret.offline_scan_clean",
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{a2[0].ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{a2[0].ID}, FactKey: "secret.detected"},
	}, reg)
	if !repClean.Accepted {
		t.Fatalf("complete_scope empty scan should pass secret.offline_scan_clean=REFUTED, got %+v", repClean.Violations)
	}

	// 3. Unrelated proven_absent atom lacking secret.detected MUST NOT satisfy secret.offline_scan_clean!
	l3 := ledger.New(nil)
	unrelated, err := l3.Append(ir.EvidenceAtom{
		Plane:    ir.PlaneHostPersisted,
		Strength: ir.StrengthProvenAbsent,
		Subject:  ir.Subject{TargetID: "disk-x", Component: "nginx"},
		Provenance: ir.Provenance{
			Path:          "/etc/nginx",
			ContentSHA256: "abc",
			Evaluator:     "other@1",
		},
		Facts: []ir.Fact{{Key: "nginx.present", Polarity: ir.TruthFalse}},
	})
	if err != nil {
		t.Fatal(err)
	}
	repUnrel := verifier.Verify(l3, verifier.ClaimBundle{
		ClaimID:          "c-unrelated",
		ClaimType:        "secret.offline_scan_clean",
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{unrelated.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{unrelated.ID}, FactKey: "nginx.present"},
	}, reg)
	if repUnrel.Accepted {
		t.Fatal("unrelated proven_absent atom must NOT pass secret.offline_scan_clean=REFUTED")
	}
}

func TestSecretScan_FailClosedBoundariesGzipAndAtomicity(t *testing.T) {
	// 1. Plane forgery rejected (host_runtime, control_plane.cloud_iam, network_live)
	for _, p := range []ir.Plane{ir.PlaneHostRuntime, "control_plane.cloud_iam", ir.PlaneNetworkLive} {
		if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`{"plane":"`+string(p)+`","findings":[]}`), secretscan.Options{}); err == nil {
			t.Fatalf("expected non-artifact plane %q to fail closed", p)
		}
	}

	// 2. host_persisted with LayerDigest or ShadowedBy rejected
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`{
		"plane": "host_persisted",
		"findings": [{"rule_id":"r","path":"/a","layer_digest":"sha256:111"}]
	}`), secretscan.Options{}); err == nil {
		t.Fatal("expected host_persisted + layer_digest mismatch to fail")
	}

	// 3. ShadowedBy without LayerDigest rejected
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`{
		"plane": "container_merged",
		"findings": [{"rule_id":"r","path":"/a","shadowed_by":"sha256:222"}]
	}`), secretscan.Options{}); err == nil {
		t.Fatal("expected shadowed_by without layer_digest to fail")
	}

	// 4. complete_scope=true && truncated=true contradiction rejected
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`{"complete_scope":true,"truncated":true,"findings":[]}`), secretscan.Options{}); err == nil {
		t.Fatal("expected complete_scope && truncated contradiction to fail")
	}

	// 5. Escalating CERTIFICATE to class="secret" rejected
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`[{"rule_id":"c","path":"/a.crt","type":"CERTIFICATE","class":"secret"}]`), secretscan.Options{}); err == nil {
		t.Fatal("expected CERTIFICATE escalation to class=secret to fail")
	}

	// 6. JSON null, trailing JSON tokens, and inverted ByteRange rejected
	for _, bad := range []string{
		`null`,
		`[] {}`,
		`[{"rule_id":"r","path":"/a","start_offset":20,"end_offset":10}]`,
	} {
		if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(bad), secretscan.Options{}); err == nil {
			t.Fatalf("expected malformed input %q to fail", bad)
		}
	}

	// 7. Atomic rollback: late invalid finding must leave 0 atoms in ledger
	lAtom := ledger.New(nil)
	if _, err := secretscan.IngestJSON(lAtom, []byte(`[
		{"rule_id":"r1","path":"/ok","type":"TOKEN"},
		{"rule_id":"r2","path":"/bad","start_offset":-5,"end_offset":10}
	]`), secretscan.Options{}); err == nil {
		t.Fatal("expected late negative start_offset to fail")
	}
	if len(lAtom.List()) != 0 {
		t.Fatalf("atomic rollback failed: expected 0 atoms, got %d", len(lAtom.List()))
	}

	// 8. Gzip .json.gz round-trip + deterministic ID + gzip bomb cap
	tmpDir := t.TempDir()
	gzPath := filepath.Join(tmpDir, "secrets.json.gz")
	payload := []byte(`[{"rule_id":"github-pat","path":"/app/.env","line":4,"type":"TOKEN"}]`)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(payload)
	_ = gw.Close()
	if err := os.WriteFile(gzPath, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	lG1 := ledger.New(nil)
	aG1, err := secretscan.IngestFile(lG1, gzPath, secretscan.Options{})
	if err != nil {
		t.Fatalf("IngestFile(.json.gz) failed: %v", err)
	}
	lG2 := ledger.New(nil)
	aG2, err := secretscan.IngestFile(lG2, gzPath, secretscan.Options{})
	if err != nil {
		t.Fatalf("second IngestFile(.json.gz) failed: %v", err)
	}
	if aG1[0].ID != aG2[0].ID {
		t.Fatalf("expected deterministic ID across gzip ingests, got %s vs %s", aG1[0].ID, aG2[0].ID)
	}

	// Tiny maxBytes cap simulates gzip bomb rejection
	if _, err := secretscan.IngestReader(ledger.New(nil), bytes.NewReader(gzBuf.Bytes()), true, secretscan.Options{MaxBytes: 16}); err == nil {
		t.Fatal("expected gzip stream exceeding MaxBytes to fail closed")
	}
	// Tiny maxBytes cap on uncompressed .json stream
	if _, err := secretscan.IngestReader(ledger.New(nil), bytes.NewReader(payload), false, secretscan.Options{MaxBytes: 16}); err == nil {
		t.Fatal("expected uncompressed stream exceeding MaxBytes to fail closed")
	}
}

func TestSecretScan_CodeReviewRegressions(t *testing.T) {
	reg := mustReg(t)

	// 1. Missing or null "findings" in object-root ScanReport MUST fail closed (prevent false clean proof).
	for _, badObj := range []string{
		`{}`,
		`{"complete_scope":true}`,
		`{"complete_scope":true,"findings":null}`,
		`{"sourceId":"/mnt/x","routeObservations":[]}`, // unrelated nginx-findings.json
	} {
		if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(badObj), secretscan.Options{}); err == nil {
			t.Fatalf("expected object without non-null findings array to fail closed: %s", badObj)
		}
	}

	// 2. Self-shadowing (shadowed_by == layer_digest), negative line, PRIVATE_KEY->public_material, report.plane!=opts.plane.
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`[{"rule_id":"r","path":"/a","layer_digest":"sha256:same","shadowed_by":"sha256:same"}]`), secretscan.Options{}); err == nil {
		t.Fatal("expected self-shadowing layer_digest==shadowed_by to fail")
	}
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`[{"rule_id":"r","path":"/a","line":-1}]`), secretscan.Options{}); err == nil {
		t.Fatal("expected negative line number to fail")
	}
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`[{"rule_id":"r","path":"/a.key","type":"PRIVATE_KEY","class":"public_material"}]`), secretscan.Options{}); err == nil {
		t.Fatal("expected PRIVATE_KEY downgrade to public_material to fail")
	}
	if _, err := secretscan.IngestJSON(ledger.New(nil), []byte(`{"plane":"host_persisted","findings":[]}`), secretscan.Options{Plane: ir.PlaneContainerMerged}); err == nil {
		t.Fatal("expected report.plane vs opts.plane conflict to fail")
	}

	// 3. Nested path under /etc/ssh/ssh_host_foo/sub/app_key MUST NOT be misclassified as expected_infrastructure!
	lPath := ledger.New(nil)
	aNested, err := secretscan.IngestJSON(lPath, []byte(`[{"rule_id":"ssh-private-key","path":"/etc/ssh/ssh_host_foo/sub/app_key","type":"PRIVATE_KEY","datas":[{"encrypted":true}]}]`), secretscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctxF, _ := aNested[0].FindFact("secret.context")
	if ctxF.Value != "application_or_user" {
		t.Fatalf("nested /etc/ssh/ssh_host_* path evaded classification! got %v", ctxF.Value)
	}
	encF, _ := aNested[0].FindFact("secret.private_key.passphrase_protected")
	if encF.Value != true || encF.Polarity != ir.TruthTrue {
		t.Fatalf("expected encrypted=true/TRUE, got %+v", encF)
	}

	// 4. Conflicting Datas[].Encrypted entries -> Polarity=UNKNOWN + unk-enc-conflict-0; test_or_example -> unk-test-context-0.
	lConf := ledger.New(nil)
	aConf, err := secretscan.IngestJSON(lConf, []byte(`[{"rule_id":"ssh-private-key","path":"/repo/testdata/id_rsa","type":"PRIVATE_KEY","datas":[{"encrypted":true},{"encrypted":false}]}]`), secretscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	confEnc, _ := aConf[0].FindFact("secret.private_key.passphrase_protected")
	if confEnc.Polarity != ir.TruthUnknown {
		t.Fatalf("expected UNKNOWN for conflicting encrypted datas, got %+v", confEnc)
	}
	hasEncConf, hasTestUnk := false, false
	for _, u := range aConf[0].SymbolicUnknowns {
		if u.ID == "unk-enc-conflict-0" {
			hasEncConf = true
		}
		if u.ID == "unk-test-context-0" {
			hasTestUnk = true
		}
	}
	if !hasEncConf || !hasTestUnk {
		t.Fatalf("expected unk-enc-conflict-0 and unk-test-context-0, got %+v", aConf[0].SymbolicUnknowns)
	}

	// 5. Active (unshadowed) container_merged secret MUST be REJECTED by container.shadowed_secret_residual=CONFIRMED.
	lAct := ledger.New(nil)
	aAct, err := secretscan.IngestJSON(lAct, []byte(`[{"rule_id":"github-pat","path":"/app/.env","type":"TOKEN","layer_digest":"sha256:active1"}]`), secretscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	repAct := verifier.Verify(lAct, verifier.ClaimBundle{
		ClaimID:          "cr-active-not-shadowed",
		ClaimType:        "container.shadowed_secret_residual",
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{aAct[0].ID},
		AcknowledgedGaps: collectGapIDs(aAct[0]),
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{aAct[0].ID}, FactKey: "secret.detected"},
	}, reg)
	if repAct.Accepted {
		t.Fatal("active unshadowed container secret must fail container.shadowed_secret_residual=CONFIRMED")
	}

	// 6. Empty truncated report emits StrengthTruncated + gap-scan-truncated and fails closed-world REFUTED.
	lTr := ledger.New(nil)
	aTr, err := secretscan.IngestJSON(lTr, []byte(`{"target_id":"disk-tr","truncated":true,"findings":[]}`), secretscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if aTr[0].Strength != ir.StrengthTruncated {
		t.Fatalf("expected truncated strength, got %s", aTr[0].Strength)
	}

	// 7. Compressed gzip stream with oversized FNAME header (0 decompressed bytes) MUST fail MaxBytes cap!
	var bomb bytes.Buffer
	gw := gzip.NewWriter(&bomb)
	gw.Name = strings.Repeat("A", 512)
	_, _ = gw.Write([]byte("[]"))
	_ = gw.Close()
	if _, err := secretscan.IngestReader(ledger.New(nil), bytes.NewReader(bomb.Bytes()), true, secretscan.Options{MaxBytes: 128}); err == nil {
		t.Fatal("expected gzip stream with oversized compressed header to fail closed")
	}
}
