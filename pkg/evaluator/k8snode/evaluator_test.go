package k8snode_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/k8snode"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/logic"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		clean := strings.TrimPrefix(rel, "/")
		dst := filepath.Join(root, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dst, err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}
	return root
}

func evalTree(t *testing.T, files map[string]string, opts k8snode.Options) (ir.EvidenceAtom, *ledger.Ledger, error) {
	t.Helper()
	root := writeFiles(t, files)
	sfs, err := snapshotfs.NewDirFS(root, "node-test", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatalf("NewDirFS: %v", err)
	}
	l := ledger.New([]byte("test-key"))
	atom, err := k8snode.Evaluate(l, sfs, opts)
	return atom, l, err
}

func assertFact(t *testing.T, atom ir.EvidenceAtom, key string, wantVal any, wantPol ir.TruthValue) {
	t.Helper()
	f, ok := atom.FindFact(key)
	if !ok {
		t.Fatalf("missing fact %q in atom", key)
	}
	if f.Polarity != wantPol {
		t.Errorf("fact %q polarity=%s, want %s (value=%v, chain=%v)", key, f.Polarity, wantPol, f.Value, f.OverrideChain)
	}
	eq, err := ir.ValuesEqual(f.Value, wantVal)
	if err != nil || !eq {
		t.Errorf("fact %q value=%v (%T), want %v (%T)", key, f.Value, f.Value, wantVal, wantVal)
	}
}

func TestEvaluate_SystemdDropInCLIOverridesYAML(t *testing.T) {
	files := map[string]string{
		"/usr/lib/systemd/system/kubelet.service": `[Unit]
Description=kubelet

[Service]
ExecStart=/usr/bin/kubelet
`,
		"/etc/systemd/system/kubelet.service.d/10-kubeadm.conf": `[Service]
Environment="KUBELET_CONFIG_ARGS=--config=/var/lib/kubelet/config.yaml"
EnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env
EnvironmentFile=-/etc/sysconfig/kubelet
ExecStart=
ExecStart=/usr/bin/kubelet $KUBELET_CONFIG_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS
`,
		"/var/lib/kubelet/kubeadm-flags.env": `KUBELET_KUBEADM_ARGS="--pod-infra-container-image=registry.k8s.io/pause:3.9"
`,
		"/etc/sysconfig/kubelet": `KUBELET_EXTRA_ARGS="--anonymous-auth=true --read-only-port=10255"
`,
		"/var/lib/kubelet/config.yaml": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
readOnlyPort: 0
staticPodPath: /etc/kubernetes/manifests
`,
		"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --authorization-mode=Node,RBAC
    image: registry.k8s.io/kube-apiserver:v1.30.0
    name: kube-apiserver
`,
	}

	atom, _, err := evalTree(t, files, k8snode.Options{})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if !atom.Provenance.CollectedAt.IsZero() {
		t.Errorf("expected zero Provenance.CollectedAt for deterministic replay, got %v", atom.Provenance.CollectedAt)
	}
	if atom.Provenance.ContentSHA256 == "" {
		t.Errorf("expected non-empty ContentSHA256")
	}
	if atom.Strength != ir.StrengthConfiguredIntent {
		t.Errorf("strength=%s, want %s", atom.Strength, ir.StrengthConfiguredIntent)
	}
	if len(atom.CoverageGaps) != 0 || len(atom.SymbolicUnknowns) != 0 {
		t.Fatalf("expected 0 gaps & 0 unknowns, got gaps=%+v unknowns=%+v", atom.CoverageGaps, atom.SymbolicUnknowns)
	}

	assertFact(t, atom, "k8s.kubelet.anonymous_auth", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.kubelet.authorization_mode", "Webhook", ir.TruthFalse)
	assertFact(t, atom, "k8s.kubelet.read_only_port_enabled", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.kubelet.client_ca_configured", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.kubelet.static_pod_path", "/etc/kubernetes/manifests", ir.TruthTrue)
	assertFact(t, atom, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.apiserver.anonymous_auth", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.apiserver.client_ca_configured", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.node.config.complete", true, ir.TruthTrue)

	fAnon, _ := atom.FindFact("k8s.kubelet.anonymous_auth")
	if !strings.Contains(strings.Join(fAnon.OverrideChain, ","), "10-kubeadm.conf") {
		t.Errorf("expected CLI override provenance in chain, got %v", fAnon.OverrideChain)
	}
}

func TestEvaluate_ConfigDirKEP3983IgnoresYAMLAndLeafMerges(t *testing.T) {
	files := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml --config-dir=/etc/kubernetes/kubelet.conf.d
`,
		"/var/lib/kubelet/config.yaml": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: AlwaysAllow
readOnlyPort: 10255
staticPodPath: /etc/kubernetes/manifests
`,
		// Must apply (KEP-3983: *.conf only) and leaf-merge without wiping authentication.x509.clientCAFile.
		"/etc/kubernetes/kubelet.conf.d/10-hardening.conf": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
authorization:
  mode: Webhook
readOnlyPort: 0
`,
		// Must be IGNORED per KEP-3983 because extension is .yaml, not .conf.
		"/etc/kubernetes/kubelet.conf.d/99-ignored.yaml": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: true
authorization:
  mode: AlwaysAllow
readOnlyPort: 10255
`,
		"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --anonymous-auth=false
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
`,
	}

	atom, _, err := evalTree(t, files, k8snode.Options{})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if len(atom.CoverageGaps) != 0 || len(atom.SymbolicUnknowns) != 0 {
		t.Fatalf("expected 0 gaps & 0 unknowns, got gaps=%+v unknowns=%+v", atom.CoverageGaps, atom.SymbolicUnknowns)
	}

	assertFact(t, atom, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atom, "k8s.kubelet.authorization_mode", "Webhook", ir.TruthFalse)
	assertFact(t, atom, "k8s.kubelet.read_only_port_enabled", false, ir.TruthFalse)
	assertFact(t, atom, "k8s.kubelet.client_ca_configured", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.apiserver.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atom, "k8s.apiserver.client_ca_configured", true, ir.TruthTrue)
	assertFact(t, atom, "k8s.node.config.complete", true, ir.TruthTrue)
}

func TestEvaluate_MissingRequiredEnvFileTaintsKubeletAndApiserver(t *testing.T) {
	files := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=/etc/kubernetes/missing.env
ExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml $EXTRA_ARGS
`,
		"/var/lib/kubelet/config.yaml": `authentication:
  anonymous:
    enabled: false
authorization:
  mode: Webhook
readOnlyPort: 0
staticPodPath: /etc/kubernetes/manifests
`,
		"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=false"]
`,
	}

	atom, _, err := evalTree(t, files, k8snode.Options{})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}

	for _, key := range []string{
		"k8s.kubelet.anonymous_auth",
		"k8s.kubelet.authorization_mode",
		"k8s.kubelet.read_only_port_enabled",
		"k8s.kubelet.client_ca_configured",
		"k8s.kubelet.static_pod_path",
		"k8s.apiserver.static_pod_present",
		"k8s.apiserver.anonymous_auth",
		"k8s.apiserver.client_ca_configured",
	} {
		f, ok := atom.FindFact(key)
		if !ok {
			t.Fatalf("missing fact %q", key)
		}
		if f.Polarity != ir.TruthUnknown {
			t.Errorf("expected tainted fact %q to be UNKNOWN, got %s", key, f.Polarity)
		}
		if lifted, _ := logic.Lift(atom, key); lifted != ir.TruthUnknown {
			t.Errorf("expected Lift(%q)=UNKNOWN, got %s", key, lifted)
		}
	}
	assertFact(t, atom, "k8s.node.config.complete", false, ir.TruthFalse)

	foundGap := false
	for _, g := range atom.CoverageGaps {
		if g.Code == "MISSING_ENV_FILE" && g.Blocking {
			foundGap = true
		}
	}
	if !foundGap {
		t.Errorf("expected blocking MISSING_ENV_FILE gap, got %+v", atom.CoverageGaps)
	}
}

func TestEvaluate_OptionalEnvFileNotExistIgnoredVsSymlinkError(t *testing.T) {
	// Part A: Absent optional EnvironmentFile=-... is healthy and ignored.
	filesA := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=-/etc/sysconfig/does-not-exist
ExecStart=/usr/bin/kubelet --anonymous-auth=false --authorization-mode=Webhook --read-only-port=0
`,
	}
	atomA, _, err := evalTree(t, filesA, k8snode.Options{})
	if err != nil {
		t.Fatalf("Part A error: %v", err)
	}
	if len(atomA.CoverageGaps) != 0 {
		t.Fatalf("expected 0 gaps for missing optional env file, got %+v", atomA.CoverageGaps)
	}
	assertFact(t, atomA, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atomA, "k8s.node.config.complete", true, ir.TruthTrue)

	// Part B: Optional EnvironmentFile=-... pointing to a symlink fails closed with UNREADABLE_ENV_FILE.
	rootB := writeFiles(t, map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=-/etc/sysconfig/symlinked.env
ExecStart=/usr/bin/kubelet --anonymous-auth=false --authorization-mode=Webhook --read-only-port=0
`,
		"/etc/sysconfig/real.env": "FOO=bar\n",
	})
	if err := os.Symlink(filepath.Join(rootB, "etc/sysconfig/real.env"), filepath.Join(rootB, "etc/sysconfig/symlinked.env")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	sfsB, err := snapshotfs.NewDirFS(rootB, "node-symlink-env", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatalf("NewDirFS: %v", err)
	}
	atomB, err := k8snode.Evaluate(ledger.New([]byte("k")), sfsB, k8snode.Options{})
	if err != nil {
		t.Fatalf("Part B error: %v", err)
	}
	foundUnreadable := false
	for _, g := range atomB.CoverageGaps {
		if g.Code == "UNREADABLE_ENV_FILE" && g.Blocking {
			foundUnreadable = true
		}
	}
	if !foundUnreadable {
		t.Errorf("expected blocking UNREADABLE_ENV_FILE gap, got %+v", atomB.CoverageGaps)
	}
	assertFact(t, atomB, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
	assertFact(t, atomB, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)
}

func TestEvaluate_BaseUnitSymlinkFailsClosed(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"/usr/lib/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth=false
`,
	})
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Masked unit symlink in higher-priority directory MUST fail closed instead of falling through.
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system/kubelet.service")); err != nil {
		t.Fatal(err)
	}
	sfs, err := snapshotfs.NewDirFS(root, "node-masked", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = k8snode.Evaluate(ledger.New([]byte("k")), sfs, k8snode.Options{})
	if err == nil {
		t.Fatalf("expected fail-closed error when higher-priority base unit is a symlink")
	}
}

func TestEvaluate_InvalidUnitNameRejected(t *testing.T) {
	files := map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet\n",
	}
	for _, bad := range []string{"../kubelet.service", "foo/bar.service", "foo\\bar.service", ".."} {
		if _, _, err := evalTree(t, files, k8snode.Options{UnitName: bad}); err == nil {
			t.Errorf("expected error for invalid UnitName %q", bad)
		}
	}
}

func TestEvaluate_SystemdExecStartSemantics(t *testing.T) {
	// Part A: ExecStart reset, executable prefixes (-/@), $$ escape, Environment overridden by EnvironmentFile,
	// $VAR word splitting vs ${VAR} single word.
	filesA := map[string]string{
		"/usr/lib/systemd/system/kubelet.service": `[Service]
Environment="AUTH_ARGS=--anonymous-auth=true"
Environment="PORT_ARG=--read-only-port=10255"
EnvironmentFile=/etc/sysconfig/kubelet
ExecStart=/usr/bin/old-kubelet --anonymous-auth=true
`,
		"/etc/systemd/system/kubelet.service.d/20-override.conf": `[Service]
ExecStart=
ExecStart=-@/usr/bin/kubelet kubelet $AUTH_ARGS ${PORT_ARG} --hostname-override=node$$1
`,
		"/etc/sysconfig/kubelet": `AUTH_ARGS="--anonymous-auth=false --authorization-mode=Webhook"
PORT_ARG=--read-only-port=0
`,
	}
	atomA, _, err := evalTree(t, filesA, k8snode.Options{})
	if err != nil {
		t.Fatalf("Part A error: %v", err)
	}
	if len(atomA.CoverageGaps) != 0 {
		t.Fatalf("unexpected gaps: %+v", atomA.CoverageGaps)
	}
	assertFact(t, atomA, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atomA, "k8s.kubelet.authorization_mode", "Webhook", ir.TruthFalse)
	assertFact(t, atomA, "k8s.kubelet.read_only_port_enabled", false, ir.TruthFalse)

	// Part B: Missing ExecStart -> MISSING_EXECSTART + UNKNOWN.
	filesB := map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nEnvironment=FOO=bar\n",
	}
	atomB, _, err := evalTree(t, filesB, k8snode.Options{})
	if err != nil {
		t.Fatalf("Part B error: %v", err)
	}
	if len(atomB.CoverageGaps) == 0 || atomB.CoverageGaps[0].Code != "MISSING_EXECSTART" {
		t.Errorf("expected MISSING_EXECSTART gap, got %+v", atomB.CoverageGaps)
	}
	assertFact(t, atomB, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
	assertFact(t, atomB, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)

	// Part C: Multiple non-reset ExecStart -> MULTIPLE_EXECSTART + UNKNOWN.
	filesC := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth=false
ExecStart=/usr/bin/kubelet --anonymous-auth=true
`,
	}
	atomC, _, err := evalTree(t, filesC, k8snode.Options{})
	if err != nil {
		t.Fatalf("Part C error: %v", err)
	}
	if len(atomC.CoverageGaps) == 0 || atomC.CoverageGaps[0].Code != "MULTIPLE_EXECSTART" {
		t.Errorf("expected MULTIPLE_EXECSTART gap, got %+v", atomC.CoverageGaps)
	}
	assertFact(t, atomC, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
}

func TestEvaluate_PflagEdgeCases(t *testing.T) {
	// 1. Space-separated `--anonymous-auth false` MUST NOT consume `false` (remains true per Go pflag).
	// 2. `--` stops flag parsing so `--read-only-port=10255` after `--` is ignored.
	files1 := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth false --authorization-mode Webhook -- --read-only-port=10255
`,
	}
	atom1, _, err := evalTree(t, files1, k8snode.Options{})
	if err != nil {
		t.Fatalf("case 1 error: %v", err)
	}
	assertFact(t, atom1, "k8s.kubelet.anonymous_auth", true, ir.TruthTrue)
	assertFact(t, atom1, "k8s.kubelet.authorization_mode", "Webhook", ir.TruthFalse)
	assertFact(t, atom1, "k8s.kubelet.read_only_port_enabled", false, ir.TruthFalse)

	// 3. Invalid bool value `--anonymous-auth=maybe` -> SYNTAX_ERROR + anonymous_auth UNKNOWN.
	files2 := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth=maybe --read-only-port=70000
`,
	}
	atom2, _, err := evalTree(t, files2, k8snode.Options{})
	if err != nil {
		t.Fatalf("case 2 error: %v", err)
	}
	assertFact(t, atom2, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
	assertFact(t, atom2, "k8s.kubelet.read_only_port_enabled", false, ir.TruthUnknown)
	assertFact(t, atom2, "k8s.node.config.complete", false, ir.TruthFalse)

	// 4. Truncated value flag at end of argv -> SYNTAX_ERROR + taint.
	files3 := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth=false --authorization-mode
`,
	}
	atom3, _, err := evalTree(t, files3, k8snode.Options{})
	if err != nil {
		t.Fatalf("case 3 error: %v", err)
	}
	assertFact(t, atom3, "k8s.kubelet.authorization_mode", "", ir.TruthUnknown)
	assertFact(t, atom3, "k8s.node.config.complete", false, ir.TruthFalse)
}

func TestEvaluate_YAMLSubsetAndFailClosed(t *testing.T) {
	// Valid JSON kubelet config (YAML 1.2) + flow sequence static pod.
	filesOK := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.json
`,
		"/var/lib/kubelet/config.json": `{
  "authentication": {
    "anonymous": {"enabled": false},
    "x509": {"clientCAFile": "/etc/kubernetes/pki/ca.crt"}
  },
  "authorization": {"mode": "Webhook"},
  "readOnlyPort": 0,
  "staticPodPath": "/etc/kubernetes/manifests"
}`,
		"/etc/kubernetes/manifests/kube-apiserver.yaml": `---
# leading comment
apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver # inline comment
    command: ["kube-apiserver", "--anonymous-auth=false", "--client-ca-file=/etc/kubernetes/pki/ca.crt"]
`,
	}
	atomOK, _, err := evalTree(t, filesOK, k8snode.Options{})
	if err != nil {
		t.Fatalf("JSON/flow YAML error: %v", err)
	}
	if len(atomOK.CoverageGaps) != 0 {
		t.Fatalf("expected 0 gaps, got %+v", atomOK.CoverageGaps)
	}
	assertFact(t, atomOK, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atomOK, "k8s.apiserver.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atomOK, "k8s.apiserver.client_ca_configured", true, ir.TruthTrue)

	// Fail-closed rejection cases: anchors, aliases, merge keys, tabs, multi-doc, unclosed quotes.
	badYAMLs := map[string]string{
		"anchor":    "defaults: &def\n  mode: Webhook\nauthorization:\n  mode: Webhook\n",
		"alias":     "authorization:\n  mode: *def\n",
		"merge":     "authorization:\n  <<: *def\n",
		"tab":       "authorization:\n\tmode: Webhook\n",
		"multidoc":  "authorization:\n  mode: Webhook\n---\nreadOnlyPort: 0\n",
		"unclosed":  "authorization:\n  mode: \"Webhook\n",
	}
	for name, content := range badYAMLs {
		t.Run("reject_"+name, func(t *testing.T) {
			files := map[string]string{
				"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml\n",
				"/var/lib/kubelet/config.yaml":        content,
			}
			atom, _, err := evalTree(t, files, k8snode.Options{})
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			assertFact(t, atom, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
			assertFact(t, atom, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)
			assertFact(t, atom, "k8s.node.config.complete", false, ir.TruthFalse)
		})
	}
}

func TestEvaluate_StaticPodEdgeCases(t *testing.T) {
	// 1. Empty staticPodPath -> static_pod_present=FALSE, apiserver flags UNKNOWN, 0 gaps.
	atomEmpty, _, err := evalTree(t, map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --anonymous-auth=false\n",
	}, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(atomEmpty.CoverageGaps) != 0 {
		t.Fatalf("expected 0 gaps for worker node without staticPodPath, got %+v", atomEmpty.CoverageGaps)
	}
	assertFact(t, atomEmpty, "k8s.kubelet.static_pod_path", "", ir.TruthFalse)
	assertFact(t, atomEmpty, "k8s.apiserver.static_pod_present", false, ir.TruthFalse)
	assertFact(t, atomEmpty, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)
	assertFact(t, atomEmpty, "k8s.apiserver.client_ca_configured", false, ir.TruthUnknown)

	// 2. Single-file staticPodPath fallback + multi-container pod targeting kube-apiserver.
	atomSingle, _, err := evalTree(t, map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/apiserver.yaml\n",
		"/etc/kubernetes/apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: log-sidecar
    command:
    - /bin/logger
    - --anonymous-auth=true
  - name: kube-apiserver
    command:
    - kube-apiserver
    args:
    - --anonymous-auth=false
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
`,
	}, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertFact(t, atomSingle, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
	assertFact(t, atomSingle, "k8s.apiserver.anonymous_auth", false, ir.TruthFalse)
	assertFact(t, atomSingle, "k8s.apiserver.client_ca_configured", true, ir.TruthTrue)

	// 3. Shell-wrapped kube-apiserver command -> blocking SymbolicUnknown SHELL_WRAPPED_COMMAND.
	atomShell, _, err := evalTree(t, map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
		"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command:
    - /bin/sh
    - -c
    - exec kube-apiserver --anonymous-auth=false
`,
	}, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertFact(t, atomShell, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
	assertFact(t, atomShell, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)
	assertFact(t, atomShell, "k8s.apiserver.client_ca_configured", false, ir.TruthUnknown)
	foundShellUnk := false
	for _, u := range atomShell.SymbolicUnknowns {
		if u.Reason == "SHELL_WRAPPED_COMMAND" && u.RequiredPlane == ir.PlaneHostRuntime && u.Blocking {
			foundShellUnk = true
		}
	}
	if !foundShellUnk {
		t.Errorf("expected blocking SHELL_WRAPPED_COMMAND unknown targeting host_runtime, got %+v", atomShell.SymbolicUnknowns)
	}

	// 4. Missing staticPodPath directory -> MISSING_STATIC_POD_DIR + apiserver UNKNOWN.
	atomMiss, _, err := evalTree(t, map[string]string{
		"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/missing-manifests\n",
	}, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertFact(t, atomMiss, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)
	assertFact(t, atomMiss, "k8s.node.config.complete", false, ir.TruthFalse)
}

func TestEvaluate_NoSecretLeakageFromEnvFile(t *testing.T) {
	sentinel := "SYNTH_TOKEN_DO_NOT_LEAK_998877"
	files := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=/etc/sysconfig/kubelet
ExecStart=/usr/bin/kubelet --anonymous-auth=maybe $EXTRA_ARGS
`,
		"/etc/sysconfig/kubelet": "CLOUD_SECRET=" + sentinel + "\nEXTRA_ARGS=\"--client-ca-file=/etc/kubernetes/pki/ca.crt\"\nMALFORMED_LINE_" + sentinel + "\n",
	}
	atom, _, err := evalTree(t, files, k8snode.Options{})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	raw, err := json.Marshal(atom)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), sentinel) {
		t.Fatalf("secret sentinel leaked into serialized EvidenceAtom: %s", string(raw))
	}
}

func TestEvaluate_VerifierIntegration(t *testing.T) {
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}

	// Hardened node -> core.static_config_intent=INTENT_ONLY ACCEPTED, k8s_cis.offline_pass=REFUTED REJECTED.
	hardenedFiles := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=/usr/bin/kubelet --anonymous-auth=false --authorization-mode=Webhook --read-only-port=0
`,
	}
	atomOK, lOK, err := evalTree(t, hardenedFiles, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	repIntent := verifier.Verify(lOK, verifier.ClaimBundle{
		ClaimID:          "k8snode-intent-ok",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{atomOK.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{atomOK.ID},
			FactKey:     "k8s.kubelet.anonymous_auth",
		},
	}, reg)
	if !repIntent.Accepted || repIntent.ComputedTruth != ir.TruthFalse {
		t.Fatalf("expected INTENT_ONLY ACCEPTED with FALSE, got accepted=%v truth=%s violations=%+v",
			repIntent.Accepted, repIntent.ComputedTruth, repIntent.Violations)
	}

	// Offline StrengthConfiguredIntent MUST be rejected for k8s_cis.offline_pass=REFUTED.
	repCIS := verifier.Verify(lOK, verifier.ClaimBundle{
		ClaimID:          "k8snode-cis-refuted-reject",
		ClaimType:        "k8s_cis.offline_pass",
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{atomOK.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{atomOK.ID},
			FactKey:     "k8s.kubelet.anonymous_auth",
		},
	}, reg)
	if repCIS.Accepted {
		t.Fatalf("expected k8s_cis.offline_pass=REFUTED to reject StrengthConfiguredIntent atom")
	}

	// Tainted node (missing env file) -> core.static_config_intent=INTENT_ONLY REJECTED with UNKNOWN.
	taintedFiles := map[string]string{
		"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=/etc/kubernetes/missing.env
ExecStart=/usr/bin/kubelet --anonymous-auth=false
`,
	}
	atomBad, lBad, err := evalTree(t, taintedFiles, k8snode.Options{})
	if err != nil {
		t.Fatal(err)
	}
	repBad := verifier.Verify(lBad, verifier.ClaimBundle{
		ClaimID:          "k8snode-intent-tainted",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{atomBad.ID},
		Derivation: verifier.Expr{
			Kind:        verifier.ExprFactRef,
			EvidenceIDs: []string{atomBad.ID},
			FactKey:     "k8s.kubelet.anonymous_auth",
		},
	}, reg)
	if repBad.Accepted || repBad.ComputedTruth != ir.TruthUnknown {
		t.Fatalf("expected tainted INTENT_ONLY REJECTED with UNKNOWN, got accepted=%v truth=%s",
			repBad.Accepted, repBad.ComputedTruth)
	}
}

func TestEvaluate_CodeReviewRegressions(t *testing.T) {
	// 1. Optional EnvironmentFile glob loads matching files instead of skipping via os.ErrNotExist.
	t.Run("optional_envfile_glob_expands", func(t *testing.T) {
		atom, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=-/etc/sysconfig/kubelet.d/*.env
ExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml $EXTRA_ARGS
`,
			"/var/lib/kubelet/config.yaml": `authentication:
  anonymous:
    enabled: false
authorization:
  mode: Webhook
readOnlyPort: 0
`,
			"/etc/sysconfig/kubelet.d/10-override.env": `EXTRA_ARGS="--anonymous-auth=true --read-only-port=10255"
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(atom.CoverageGaps) != 0 {
			t.Fatalf("unexpected gaps: %+v", atom.CoverageGaps)
		}
		assertFact(t, atom, "k8s.kubelet.anonymous_auth", true, ir.TruthTrue)
		assertFact(t, atom, "k8s.kubelet.read_only_port_enabled", true, ir.TruthTrue)
	})

	// 2. Optional glob with 0 matches is healthy; required glob with 0 matches fails closed.
	t.Run("envfile_glob_zero_matches", func(t *testing.T) {
		atomOpt, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=-/etc/sysconfig/kubelet.d/*.env
ExecStart=/usr/bin/kubelet --anonymous-auth=false
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(atomOpt.CoverageGaps) != 0 {
			t.Fatalf("expected 0 gaps for optional 0-match glob, got %+v", atomOpt.CoverageGaps)
		}
		assertFact(t, atomOpt, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)

		atomReq, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=/etc/sysconfig/kubelet.d/*.env
ExecStart=/usr/bin/kubelet --anonymous-auth=false
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomReq, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
		assertFact(t, atomReq, "k8s.node.config.complete", false, ir.TruthFalse)
	})

	// 3. Malformed Environment= and unclosed quotes in EnvironmentFile= fail closed without leaking secrets.
	t.Run("malformed_env_and_unclosed_envfile_quote", func(t *testing.T) {
		sentinel := "SYNTH_UNCLOSED_SECRET_554433"
		atomEnv, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
Environment="BROKEN=` + sentinel + `
ExecStart=/usr/bin/kubelet --anonymous-auth=false
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomEnv, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
		assertFact(t, atomEnv, "k8s.node.config.complete", false, ir.TruthFalse)
		rawEnv, _ := json.Marshal(atomEnv)
		if strings.Contains(string(rawEnv), sentinel) {
			t.Fatalf("secret leaked in Environment= syntax error: %s", string(rawEnv))
		}

		atomEF, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
EnvironmentFile=/etc/sysconfig/kubelet
ExecStart=/usr/bin/kubelet --anonymous-auth=false $EXTRA
`,
			"/etc/sysconfig/kubelet": "EXTRA=\"--anonymous-auth=true\nSECRET=\"" + sentinel + "\n",
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomEF, "k8s.kubelet.anonymous_auth", false, ir.TruthUnknown)
		assertFact(t, atomEF, "k8s.node.config.complete", false, ir.TruthFalse)
		rawEF, _ := json.Marshal(atomEF)
		if strings.Contains(string(rawEF), sentinel) {
			t.Fatalf("secret leaked in EnvironmentFile= syntax error: %s", string(rawEF))
		}
	})

	// 4. systemd ':' prefix disables env expansion; '@' prefix consumes token 2 as argv[0].
	t.Run("systemd_colon_and_at_prefixes", func(t *testing.T) {
		atomColon, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
Environment="AUTH_ARGS=--anonymous-auth=false"
ExecStart=:/usr/bin/kubelet $AUTH_ARGS
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		// Because ':' disables variable expansion, $AUTH_ARGS is literal, so kubelet keeps default anonymous_auth=true.
		assertFact(t, atomColon, "k8s.kubelet.anonymous_auth", true, ir.TruthTrue)

		atomAt, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": `[Service]
ExecStart=@/usr/bin/kubelet --anonymous-auth=false
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		// Per systemd.service(5), '@' passes "--anonymous-auth=false" as argv[0], leaving empty CLI args (default true).
		assertFact(t, atomAt, "k8s.kubelet.anonymous_auth", true, ir.TruthTrue)
	})

	// 5. Duplicate kube-apiserver manifests and containers fail closed with blocking host_runtime SymbolicUnknown.
	t.Run("duplicate_apiserver_manifests_and_containers", func(t *testing.T) {
		atomDupFile, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
			"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=true"]
`,
			"/etc/kubernetes/manifests/kube-apiserver.yaml.bak": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=false"]
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomDupFile, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
		assertFact(t, atomDupFile, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)
		assertFact(t, atomDupFile, "k8s.apiserver.client_ca_configured", false, ir.TruthUnknown)
		if len(atomDupFile.SymbolicUnknowns) == 0 || atomDupFile.SymbolicUnknowns[0].Reason != "DUPLICATE_APISERVER_MANIFEST" || atomDupFile.SymbolicUnknowns[0].RequiredPlane != ir.PlaneHostRuntime {
			t.Errorf("expected DUPLICATE_APISERVER_MANIFEST host_runtime unknown, got %+v", atomDupFile.SymbolicUnknowns)
		}

		atomDupCont, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
			"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=true"]
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=false"]
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomDupCont, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)
		if len(atomDupCont.SymbolicUnknowns) == 0 || atomDupCont.SymbolicUnknowns[0].Reason != "DUPLICATE_APISERVER_CONTAINER" {
			t.Errorf("expected DUPLICATE_APISERVER_CONTAINER unknown, got %+v", atomDupCont.SymbolicUnknowns)
		}
	})

	// 6. Shell-wrapped apiserver variants (sh -ceu, env -i bash -lc, /bin/sh /entrypoint.sh) + non-list command.
	t.Run("shell_wrapped_variants_and_malformed_command", func(t *testing.T) {
		shellCmds := map[string]string{
			"sh_ceu":      `["/bin/sh", "-ceu", "exec kube-apiserver --anonymous-auth=false"]`,
			"env_bash_lc": `["/usr/bin/env", "-i", "FOO=bar", "bash", "-lc", "kube-apiserver"]`,
			"sh_script":   `["/bin/sh", "/usr/local/bin/start-apiserver.sh"]`,
		}
		for name, cmdFlow := range shellCmds {
			t.Run(name, func(t *testing.T) {
				atom, _, err := evalTree(t, map[string]string{
					"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
					"/etc/kubernetes/manifests/kube-apiserver.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: kube-apiserver\n    command: " + cmdFlow + "\n",
				}, k8snode.Options{})
				if err != nil {
					t.Fatal(err)
				}
				assertFact(t, atom, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
				assertFact(t, atom, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)
				if len(atom.SymbolicUnknowns) == 0 || atom.SymbolicUnknowns[0].Reason != "SHELL_WRAPPED_COMMAND" {
					t.Errorf("expected SHELL_WRAPPED_COMMAND, got %+v", atom.SymbolicUnknowns)
				}
			})
		}

		// Non-sequence command must fail closed as STATIC_POD_PARSE_ERROR.
		atomBadCmd, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
			"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: "kube-apiserver --anonymous-auth=false"
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomBadCmd, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)
		if len(atomBadCmd.CoverageGaps) == 0 || atomBadCmd.CoverageGaps[0].Code != "STATIC_POD_PARSE_ERROR" {
			t.Errorf("expected STATIC_POD_PARSE_ERROR, got %+v", atomBadCmd.CoverageGaps)
		}
	})

	// 7. YAML JSON-style inline flow map (no space after ':') accepted; malformed multi-quoted scalar rejected.
	t.Run("yaml_flow_map_json_style_and_multiquoted_rejection", func(t *testing.T) {
		atomFlow, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml\n",
			"/var/lib/kubelet/config.yaml": `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
featureGates: {"RotateKubeletServerCertificate":true,"GracefulNodeShutdown":true}
authentication:
  anonymous:
    enabled: false
authorization:
  mode: Webhook
readOnlyPort: 0
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(atomFlow.CoverageGaps) != 0 {
			t.Fatalf("valid JSON-style inline flow map should parse cleanly, got gaps: %+v", atomFlow.CoverageGaps)
		}
		assertFact(t, atomFlow, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)

		for _, badVal := range []string{`"Webhook" "AlwaysAllow"`, `'Webhook' 'AlwaysAllow'`} {
			atomBad, _, err := evalTree(t, map[string]string{
				"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml\n",
				"/var/lib/kubelet/config.yaml":        "authorization:\n  mode: " + badVal + "\n",
			}, k8snode.Options{})
			if err != nil {
				t.Fatal(err)
			}
			assertFact(t, atomBad, "k8s.kubelet.authorization_mode", "", ir.TruthUnknown)
			assertFact(t, atomBad, "k8s.node.config.complete", false, ir.TruthFalse)
		}
	})

	// 8. Additional robustness: repeated invalid --read-only-port, drop-in priority shadowing,
	//    corrupt static pod YAML, invalid apiserver flag, and nil writer/sfs errors.
	t.Run("robustness_and_coverage_extras", func(t *testing.T) {
		// Repeated --read-only-port=abc --read-only-port=0 must fail closed.
		atomRep, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --read-only-port=abc --read-only-port=0\n",
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomRep, "k8s.kubelet.read_only_port_enabled", false, ir.TruthUnknown)

		// Higher-priority /etc drop-in shadows same-basename /usr/lib drop-in + line continuation.
		atomShadow, _, err := evalTree(t, map[string]string{
			"/usr/lib/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet\n",
			"/usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/kubelet --anonymous-auth=true\n",
			"/etc/systemd/system/kubelet.service.d/10-kubeadm.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/kubelet \\\n  --anonymous-auth=false \\\n  --authorization-mode=Webhook\n",
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomShadow, "k8s.kubelet.anonymous_auth", false, ir.TruthFalse)
		assertFact(t, atomShadow, "k8s.kubelet.authorization_mode", "Webhook", ir.TruthFalse)

		// Corrupt static pod YAML -> STATIC_POD_PARSE_ERROR + apiserver UNKNOWN.
		atomCorrupt, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
			"/etc/kubernetes/manifests/kube-apiserver.yaml": "apiVersion: v1\n\tbad_tab: true\n",
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomCorrupt, "k8s.apiserver.static_pod_present", false, ir.TruthUnknown)
		if len(atomCorrupt.CoverageGaps) == 0 || atomCorrupt.CoverageGaps[0].Code != "STATIC_POD_PARSE_ERROR" {
			t.Errorf("expected STATIC_POD_PARSE_ERROR, got %+v", atomCorrupt.CoverageGaps)
		}

		// Invalid apiserver flag (--anonymous-auth=bogus) -> SYNTAX_ERROR + anonymous_auth UNKNOWN.
		atomBadAPI, _, err := evalTree(t, map[string]string{
			"/etc/systemd/system/kubelet.service": "[Service]\nExecStart=/usr/bin/kubelet --pod-manifest-path=/etc/kubernetes/manifests\n",
			"/etc/kubernetes/manifests/kube-apiserver.yaml": `apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command: ["kube-apiserver", "--anonymous-auth=bogus"]
`,
		}, k8snode.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertFact(t, atomBadAPI, "k8s.apiserver.static_pod_present", true, ir.TruthTrue)
		assertFact(t, atomBadAPI, "k8s.apiserver.anonymous_auth", false, ir.TruthUnknown)

		// Nil writer and nil SnapshotFS must return errors.
		if _, err := k8snode.Evaluate(nil, nil, k8snode.Options{}); err == nil {
			t.Errorf("expected error for nil ledger writer")
		}
		if _, err := k8snode.Evaluate(ledger.New([]byte("k")), nil, k8snode.Options{}); err == nil {
			t.Errorf("expected error for nil snapshotfs")
		}
	})
}
