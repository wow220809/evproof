package k8setcd_test

import (
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/k8setcd"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

// --- Wire-exact BoltDB v2 & Protobuf test image builders (zero external deps) ---
// Cross-referenced with go.etcd.io/bbolt/internal/common/{page,meta,bucket}.go.

const (
	testBboltMagic   uint32 = 0xED0CDAED
	testBboltVersion uint32 = 2
	testFlagBranch   uint16 = 0x01
	testFlagLeaf     uint16 = 0x02
	testFlagMeta     uint16 = 0x04
	testLeafBucket   uint32 = 0x01
)

type kvPair struct {
	key   []byte
	val   []byte
	flags uint32
}

func makeMetaPage(pgid uint64, pageSize uint32, rootPgid uint64, highWaterPgid uint64, txid uint64) []byte {
	buf := make([]byte, pageSize)
	// Page header (16 bytes): id(8), flags(2), count(2), overflow(4)
	binary.LittleEndian.PutUint64(buf[0:8], pgid)
	binary.LittleEndian.PutUint16(buf[8:10], testFlagMeta)
	// Meta (64 bytes starting at offset 16):
	// magic(4), version(4), pageSize(4), flags(4), root.root(8), root.seq(8), freelist(8), pgid(8), txid(8), checksum(8)
	m := buf[16 : 16+64]
	binary.LittleEndian.PutUint32(m[0:4], testBboltMagic)
	binary.LittleEndian.PutUint32(m[4:8], testBboltVersion)
	binary.LittleEndian.PutUint32(m[8:12], pageSize)
	binary.LittleEndian.PutUint32(m[12:16], 0)
	binary.LittleEndian.PutUint64(m[16:24], rootPgid)
	binary.LittleEndian.PutUint64(m[24:32], 0)
	binary.LittleEndian.PutUint64(m[32:40], 0xffffffffffffffff) // PgidNoFreelist
	binary.LittleEndian.PutUint64(m[40:48], highWaterPgid)
	binary.LittleEndian.PutUint64(m[48:56], txid)
	h := fnv.New64a()
	_, _ = h.Write(m[0:56])
	binary.LittleEndian.PutUint64(m[56:64], h.Sum64())
	return buf
}

func makeLeafPageBytes(pgid uint64, pageSize uint32, entries []kvPair) []byte {
	// Calculate required size to determine overflow pages.
	headerAndElems := 16 + len(entries)*16
	dataLen := 0
	for _, e := range entries {
		dataLen += len(e.key) + len(e.val)
	}
	totalNeeded := headerAndElems + dataLen
	overflow := uint32(0)
	if totalNeeded > int(pageSize) {
		overflow = uint32((totalNeeded - 1) / int(pageSize))
	}
	buf := make([]byte, int(1+overflow)*int(pageSize))
	binary.LittleEndian.PutUint64(buf[0:8], pgid)
	binary.LittleEndian.PutUint16(buf[8:10], testFlagLeaf)
	binary.LittleEndian.PutUint16(buf[10:12], uint16(len(entries)))
	binary.LittleEndian.PutUint32(buf[12:16], overflow)

	dataOff := headerAndElems
	for i, e := range entries {
		elemOff := 16 + i*16
		pos := uint32(dataOff - elemOff) // element-relative pos per bbolt leafPageElement.Key()
		binary.LittleEndian.PutUint32(buf[elemOff+0:elemOff+4], e.flags)
		binary.LittleEndian.PutUint32(buf[elemOff+4:elemOff+8], pos)
		binary.LittleEndian.PutUint32(buf[elemOff+8:elemOff+12], uint32(len(e.key)))
		binary.LittleEndian.PutUint32(buf[elemOff+12:elemOff+16], uint32(len(e.val)))
		copy(buf[dataOff:], e.key)
		copy(buf[dataOff+len(e.key):], e.val)
		dataOff += len(e.key) + len(e.val)
	}
	return buf
}

type branchEntry struct {
	key  []byte
	pgid uint64
}

func makeBranchPageBytes(pgid uint64, pageSize uint32, entries []branchEntry) []byte {
	buf := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(buf[0:8], pgid)
	binary.LittleEndian.PutUint16(buf[8:10], testFlagBranch)
	binary.LittleEndian.PutUint16(buf[10:12], uint16(len(entries)))
	binary.LittleEndian.PutUint32(buf[12:16], 0)
	dataOff := 16 + len(entries)*16
	for i, e := range entries {
		elemOff := 16 + i*16
		pos := uint32(dataOff - elemOff) // element-relative pos per bbolt branchPageElement.Key()
		binary.LittleEndian.PutUint32(buf[elemOff+0:elemOff+4], pos)
		binary.LittleEndian.PutUint32(buf[elemOff+4:elemOff+8], uint32(len(e.key)))
		binary.LittleEndian.PutUint64(buf[elemOff+8:elemOff+16], e.pgid)
		copy(buf[dataOff:], e.key)
		dataOff += len(e.key)
	}
	return buf
}

func makeInBucketValue(rootPgid uint64, inlinePage []byte) []byte {
	v := make([]byte, 16+len(inlinePage))
	binary.LittleEndian.PutUint64(v[0:8], rootPgid)
	binary.LittleEndian.PutUint64(v[8:16], 0)
	copy(v[16:], inlinePage)
	return v
}

// Protobuf wire helpers (matching mvccpb.KeyValue & K8s generated.proto).
func pbVarint(fieldNum uint32, v uint64) []byte {
	var out []byte
	out = binary.AppendUvarint(out, uint64(fieldNum<<3|0))
	out = binary.AppendUvarint(out, v)
	return out
}

func pbBytes(fieldNum uint32, b []byte) []byte {
	var out []byte
	out = binary.AppendUvarint(out, uint64(fieldNum<<3|2))
	out = binary.AppendUvarint(out, uint64(len(b)))
	out = append(out, b...)
	return out
}

func pbString(fieldNum uint32, s string) []byte {
	return pbBytes(fieldNum, []byte(s))
}

func pbMapEntry(fieldNum uint32, k, v string) []byte {
	var inner []byte
	inner = append(inner, pbString(1, k)...)
	inner = append(inner, pbString(2, v)...)
	return pbBytes(fieldNum, inner)
}

func makeRevKey(mainRev, subRev uint64, tombstone bool) []byte {
	n := 17
	if tombstone {
		n = 18
	}
	b := make([]byte, n)
	binary.BigEndian.PutUint64(b[0:8], mainRev)
	b[8] = '_'
	binary.BigEndian.PutUint64(b[9:17], subRev)
	if tombstone {
		b[17] = 't'
	}
	return b
}

func makeMVCCKV(key string, modRev uint64, val []byte, valFirst bool) []byte {
	var out []byte
	if valFirst {
		// Deliberately place field 5 (value) BEFORE field 1 (key) to test field-order independence.
		out = append(out, pbBytes(5, val)...)
		out = append(out, pbVarint(3, modRev)...)
		out = append(out, pbBytes(1, []byte(key))...)
		return out
	}
	out = append(out, pbBytes(1, []byte(key))...)
	out = append(out, pbVarint(2, 1)...)
	out = append(out, pbVarint(3, modRev)...)
	out = append(out, pbVarint(4, 1)...)
	out = append(out, pbBytes(5, val)...)
	return out
}

func wrapK8sProto(apiVersion, kind string, raw []byte, contentEncoding, contentType string) []byte {
	var tm []byte
	tm = append(tm, pbString(1, apiVersion)...)
	tm = append(tm, pbString(2, kind)...)
	var unk []byte
	unk = append(unk, pbBytes(1, tm)...)
	unk = append(unk, pbBytes(2, raw)...)
	if contentEncoding != "" {
		unk = append(unk, pbString(3, contentEncoding)...)
	}
	if contentType != "" {
		unk = append(unk, pbString(4, contentType)...)
	}
	out := append([]byte{'k', '8', 's', 0}, unk...)
	return out
}

func makeK8sConfigMapProto(ns, name string, data map[string]string, annotations map[string]string) []byte {
	var om []byte
	om = append(om, pbString(1, name)...)
	om = append(om, pbString(3, ns)...)
	for k, v := range annotations {
		om = append(om, pbMapEntry(12, k, v)...)
	}
	var cm []byte
	cm = append(cm, pbBytes(1, om)...)
	for k, v := range data {
		cm = append(cm, pbMapEntry(2, k, v)...)
	}
	return wrapK8sProto("v1", "ConfigMap", cm, "", "")
}

func makeK8sIngressV1Proto(ns, name, className, host, pathStr, pathType, svcName string, svcPort int32, tlsHost string) []byte {
	var om []byte
	om = append(om, pbString(1, name)...)
	om = append(om, pbString(3, ns)...)
	om = append(om, pbMapEntry(12, "kubectl.kubernetes.io/last-applied-configuration", `{"huge":"noisy"}`)...)
	om = append(om, pbMapEntry(12, "custom/note", "https://user:topsecret@backend.internal")...)

	var portPB []byte
	portPB = append(portPB, pbVarint(2, uint64(svcPort))...)
	var svcPB []byte
	svcPB = append(svcPB, pbString(1, svcName)...)
	svcPB = append(svcPB, pbBytes(2, portPB)...)
	var backendPB []byte
	backendPB = append(backendPB, pbBytes(4, svcPB)...)
	var pathPB []byte
	pathPB = append(pathPB, pbString(1, pathStr)...)
	pathPB = append(pathPB, pbBytes(2, backendPB)...)
	pathPB = append(pathPB, pbString(3, pathType)...)
	var httpPB []byte
	httpPB = append(httpPB, pbBytes(1, pathPB)...)
	var ruleValPB []byte
	ruleValPB = append(ruleValPB, pbBytes(1, httpPB)...)
	var rulePB []byte
	rulePB = append(rulePB, pbString(1, host)...)
	rulePB = append(rulePB, pbBytes(2, ruleValPB)...)
	var tlsPB []byte
	tlsPB = append(tlsPB, pbString(1, tlsHost)...)
	tlsPB = append(tlsPB, pbString(2, "my-tls-secret")...)
	var specPB []byte
	specPB = append(specPB, pbBytes(1, backendPB)...) // defaultBackend
	specPB = append(specPB, pbBytes(2, tlsPB)...)
	specPB = append(specPB, pbBytes(3, rulePB)...)
	specPB = append(specPB, pbString(4, className)...)

	var ing []byte
	ing = append(ing, pbBytes(1, om)...)
	ing = append(ing, pbBytes(2, specPB)...)
	return wrapK8sProto("networking.k8s.io/v1", "Ingress", ing, "", "")
}

func makeK8sIngressV1Beta1Proto(ns, name, host, pathStr, svcName string, svcPort int32) []byte {
	var om []byte
	om = append(om, pbString(1, name)...)
	om = append(om, pbString(3, ns)...)

	var ios []byte
	ios = append(ios, pbVarint(1, 0)...) // Int
	ios = append(ios, pbVarint(2, uint64(svcPort))...)
	var backendPB []byte
	backendPB = append(backendPB, pbString(1, svcName)...)
	backendPB = append(backendPB, pbBytes(2, ios)...)
	var pathPB []byte
	pathPB = append(pathPB, pbString(1, pathStr)...)
	pathPB = append(pathPB, pbBytes(2, backendPB)...)
	var httpPB []byte
	httpPB = append(httpPB, pbBytes(1, pathPB)...)
	var ruleValPB []byte
	ruleValPB = append(ruleValPB, pbBytes(1, httpPB)...)
	var rulePB []byte
	rulePB = append(rulePB, pbString(1, host)...)
	rulePB = append(rulePB, pbBytes(2, ruleValPB)...)
	var specPB []byte
	specPB = append(specPB, pbBytes(3, rulePB)...)

	var ing []byte
	ing = append(ing, pbBytes(1, om)...)
	ing = append(ing, pbBytes(2, specPB)...)
	return wrapK8sProto("extensions/v1beta1", "Ingress", ing, "", "")
}

// buildMultiPageBoltDB builds a multi-page BoltDB v2 file with root bucket -> "key" bucket -> branch -> 2 leaves.
func buildMultiPageBoltDB(t *testing.T, pageSize uint32, corruptMeta0 bool, leaf1, leaf2 []kvPair) []byte {
	t.Helper()
	// Pages:
	// 0: meta0 (txid=10)
	// 1: meta1 (txid=12 -> higher txid!)
	// 2: root bucket leaf page containing sub-bucket "key" -> root pgid 3
	// 3: "key" bucket branch page pointing to leaf pgid 4 and leaf pgid 5
	// 4: leaf1 (may span overflow pages)
	// 4+span1: leaf2 (may span overflow pages)
	l1Bytes := makeLeafPageBytes(4, pageSize, leaf1)
	l1Pages := uint64(len(l1Bytes) / int(pageSize))
	l2Pgid := 4 + l1Pages
	l2Bytes := makeLeafPageBytes(l2Pgid, pageSize, leaf2)
	l2Pages := uint64(len(l2Bytes) / int(pageSize))
	highWater := l2Pgid + l2Pages

	meta0 := makeMetaPage(0, pageSize, 2, highWater, 10)
	if corruptMeta0 {
		meta0[20] ^= 0xFF // corrupt magic/checksum on page 0
	}
	meta1 := makeMetaPage(1, pageSize, 2, highWater, 12)
	rootPage := makeLeafPageBytes(2, pageSize, []kvPair{
		{key: []byte("key"), val: makeInBucketValue(3, nil), flags: testLeafBucket},
		{key: []byte("meta"), val: makeInBucketValue(0, makeLeafPageBytes(0, 64, nil)[:32]), flags: testLeafBucket},
	})
	branchEntries := []branchEntry{
		{key: leaf1[0].key, pgid: 4},
	}
	if len(leaf2) > 0 {
		branchEntries = append(branchEntries, branchEntry{key: leaf2[0].key, pgid: l2Pgid})
	}
	branchPage := makeBranchPageBytes(3, pageSize, branchEntries)

	var db []byte
	db = append(db, meta0...)
	db = append(db, meta1...)
	db = append(db, rootPage...)
	db = append(db, branchPage...)
	db = append(db, l1Bytes...)
	db = append(db, l2Bytes...)
	return db
}

func TestEvaluateEtcdRoutes_EndToEndAndSecurityBoundaries(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, "var", "lib", "etcd", "member", "snap")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ir1 := `{"apiVersion":"traefik.containo.us/v1alpha1","kind":"IngressRoute","metadata":{"name":"mind-prod","namespace":"ssai","managedFields":[{"manager":"kubectl"}],"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"huge\":true}","note":"keep"}},"spec":{"entryPoints":["http"],"routes":[{"match":"Host(\"mind.chehejia.com\")","kind":"Rule","services":[{"name":"mind-api","port":8080}]}]}}`
	ir2Old := `{"apiVersion":"traefik.containo.us/v1alpha1","kind":"IngressRoute","metadata":{"name":"deleted-route","namespace":"ssai"},"spec":{"routes":[{"match":"Host(\"gone.chehejia.com\")"}]}}`
	ir1Updated := `{"apiVersion":"traefik.containo.us/v1alpha1","kind":"IngressRoute","metadata":{"name":"mind-prod","namespace":"ssai","managedFields":[{"manager":"helm"}],"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"old\":true}","proxy":"https://u:supersecret@svc.local"}},"spec":{"entryPoints":["http"],"routes":[{"match":"Host(\"mind.chehejia.com\") && PathPrefix(\"/v2\")","kind":"Rule","services":[{"name":"mind-api-v2","port":8080}]}],"tls":{"secretName":"mind-tls"}}}`
	mw := `{"apiVersion":"traefik.containo.us/v1alpha1","kind":"Middleware","metadata":{"name":"strip-api","namespace":"ssai"},"spec":{"stripPrefix":{"prefixes":["/api"]},"headers":{"customRequestHeaders":{"Authorization":"Bearer static_mw_jwt_token","X-Api-Key":"mw_secret_api_key","X-Trace":"keep-me"}}}}`
	hp := `{"apiVersion":"projectcontour.io/v1","kind":"HTTPProxy","metadata":{"name":"contour-demo","namespace":"ssai"},"spec":{"virtualhost":{"fqdn":"demo.inner.chj.cloud"}}}`
	cmTraefik := makeK8sConfigMapProto("traefik", "dynamic", map[string]string{
		"dynamic.toml": "[http.routers.r1]\nrule = \"Host(`ssai.chehejia.com`)\"\ntoken = \"secret_token_999\"\n-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END PRIVATE KEY-----\n",
	}, map[string]string{
		"kubectl.kubernetes.io/last-applied-configuration": `{"strip":"me"}`,
	})
	ingV1 := makeK8sIngressV1Proto("ssai", "web-v1", "traefik", "web.chehejia.com", "/app", "Prefix", "web-svc", 80, "web.chehejia.com")
	ingBeta := makeK8sIngressV1Beta1Proto("ssai", "legacy-beta", "old.chehejia.com", "/legacy", "legacy-svc", 8081)

	// Strictly forbidden keys that must NEVER appear in output:
	secretVal := []byte("SUPER_SENSITIVE_K8S_SECRET_DO_NOT_LEAK")
	otherCM := makeK8sConfigMapProto("kube-system", "cluster-info", map[string]string{"kubeconfig": "secret-kubeconfig"}, nil)

	leaf1 := []kvPair{
		{key: makeRevKey(1, 0, false), val: makeMVCCKV("/registry/secrets/default/db-creds", 1, secretVal, true)},
		{key: makeRevKey(2, 0, false), val: makeMVCCKV("/registry/configmaps/kube-system/cluster-info", 2, otherCM, false)},
		{key: makeRevKey(3, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/ssai/mind-prod", 3, []byte(ir1), true)},
		{key: makeRevKey(4, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/ssai/deleted-route", 4, []byte(ir2Old), false)},
		{key: makeRevKey(5, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/middlewares/ssai/strip-api", 5, []byte(mw), false)},
	}
	leaf2 := []kvPair{
		// Overwrite mind-prod and tombstone deleted-route
		{key: makeRevKey(6, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/ssai/mind-prod", 6, []byte(ir1Updated), false)},
		{key: makeRevKey(7, 0, true), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/ssai/deleted-route", 7, nil, false)},
		{key: makeRevKey(8, 0, false), val: makeMVCCKV("/registry/projectcontour.io/httpproxies/ssai/contour-demo", 8, []byte(hp), false)},
		{key: makeRevKey(9, 0, false), val: makeMVCCKV("/registry/configmaps/traefik/dynamic", 9, cmTraefik, false)},
		{key: makeRevKey(10, 0, false), val: makeMVCCKV("/registry/networking.k8s.io/ingresses/ssai/web-v1", 10, ingV1, false)},
		{key: makeRevKey(11, 0, false), val: makeMVCCKV("/registry/ingress/ssai/legacy-beta", 11, ingBeta, false)},
	}

	// Test corrupt meta page 0 fallback + non-4096 pageSize (8192) + highest txid (12)!
	dbBytes := buildMultiPageBoltDB(t, 8192, true, leaf1, leaf2)
	if err := os.WriteFile(filepath.Join(dbDir, "db"), dbBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "master-ontest", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	hmacKey := []byte("etcd-eval-hmac")
	l := ledger.New(hmacKey)

	atom, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if atom.Strength != ir.StrengthConfiguredIntent {
		t.Fatalf("expected StrengthConfiguredIntent, got %q", atom.Strength)
	}
	if err := l.VerifyIntegrity(atom); err != nil {
		t.Fatalf("ledger VerifyIntegrity failed: %v", err)
	}
	jsonlPath := filepath.Join(t.TempDir(), "etcd-ledger.jsonl")
	if err := l.SaveJSONL(jsonlPath); err != nil {
		t.Fatalf("SaveJSONL: %v", err)
	}
	if _, err := ledger.LoadJSONL(jsonlPath, hmacKey); err != nil {
		t.Fatalf("LoadJSONL round-trip failed: %v", err)
	}
	if len(atom.CoverageGaps) != 0 {
		t.Fatalf("expected 0 coverage gaps on complete read, got %+v", atom.CoverageGaps)
	}

	dbValid, ok := atom.FindFact("k8s.etcd.db_valid")
	if !ok || dbValid.Value != true {
		t.Fatalf("expected db_valid=true, got %+v", dbValid)
	}
	txid, _ := atom.FindFact("k8s.etcd.txid")
	if txid.Value != int64(12) {
		t.Fatalf("expected winning meta txid=12, got %+v", txid)
	}
	total, _ := atom.FindFact("k8s.etcd.allowlisted_total")
	if total.Value != int64(6) {
		t.Fatalf("expected 6 active allowlisted objects (deleted-route removed, secrets/otherCM skipped), got %+v", total)
	}

	// Serialize full atom and verify ZERO secret leakage + proper stripping/redaction.
	rawAtom, err := json.Marshal(atom)
	if err != nil {
		t.Fatal(err)
	}
	atomStr := string(rawAtom)
	for _, forbidden := range []string{
		"SUPER_SENSITIVE_K8S_SECRET_DO_NOT_LEAK",
		"/registry/secrets/",
		"cluster-info",
		"secret-kubeconfig",
		"deleted-route",
		"gone.chehejia.com",
		"TOPSECRETKEYDATA",
		"secret_token_999",
		"supersecret",
		"topsecret",
		"last-applied-configuration",
		"managedFields",
		"static_mw_jwt_token",
		"mw_secret_api_key",
	} {
		if strings.Contains(atomStr, forbidden) {
			t.Fatalf("atom leaked or failed to strip %q:\n%s", forbidden, atomStr)
		}
	}
	// Harmless JSON key "secretName" and benign custom header must NOT be mangled!
	if !strings.Contains(atomStr, "mind-tls") || !strings.Contains(atomStr, "mind-api-v2") || !strings.Contains(atomStr, "keep-me") {
		t.Fatalf("expected updated mind-api-v2, mind-tls, and benign header preserved:\n%s", atomStr)
	}
	if !strings.Contains(atomStr, "web-svc") || !strings.Contains(atomStr, "legacy-svc") {
		t.Fatalf("expected both v1 and v1beta1 Ingress backends decoded:\n%s", atomStr)
	}

	// Fail-closed PrefixFilter rejection for forbidden prefixes.
	for _, badPrefix := range []string{"/registry/secrets/", "/registry/", "/registry/configmaps/", "/registry/configmaps/kube-system/"} {
		if _, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{PrefixFilter: badPrefix}); err == nil {
			t.Fatalf("expected fail-closed error for PrefixFilter=%q", badPrefix)
		}
	}

	// Valid PrefixFilter sub-prefix works AND records k8s.etcd.prefix_filter + ETCD_ROUTES_FILTERED gap.
	subAtom, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{PrefixFilter: "/registry/traefik.containo.us/ingressroutes/"})
	if err != nil {
		t.Fatalf("sub-prefix Evaluate failed: %v", err)
	}
	subTotal, _ := subAtom.FindFact("k8s.etcd.allowlisted_total")
	subPref, _ := subAtom.FindFact("k8s.etcd.prefix_filter")
	if subTotal.Value != int64(1) || subPref.Value != "/registry/traefik.containo.us/ingressroutes/" {
		t.Fatalf("unexpected sub-prefix facts: total=%+v pref=%+v", subTotal, subPref)
	}
	if len(subAtom.CoverageGaps) == 0 || subAtom.CoverageGaps[0].Code != "ETCD_ROUTES_FILTERED" || !subAtom.CoverageGaps[0].Blocking {
		t.Fatalf("expected blocking ETCD_ROUTES_FILTERED gap, got %+v", subAtom.CoverageGaps)
	}

	// Pagination emits ETCD_ROUTES_PAGINATED blocking gap and advances next_offset cleanly.
	p1, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{Offset: 0, Limit: 2})
	if err != nil {
		t.Fatalf("page1 Evaluate failed: %v", err)
	}
	hm1, _ := p1.FindFact("k8s.etcd.has_more")
	no1, _ := p1.FindFact("k8s.etcd.next_offset")
	if hm1.Value != true || no1.Value != int64(2) {
		t.Fatalf("unexpected page1 pagination: has_more=%+v next_offset=%+v", hm1, no1)
	}
	if len(p1.CoverageGaps) == 0 || p1.CoverageGaps[0].Code != "ETCD_ROUTES_PAGINATED" {
		t.Fatalf("expected ETCD_ROUTES_PAGINATED gap, got %+v", p1.CoverageGaps)
	}
}

func TestEvaluateEtcdRoutes_InlineBucketAndCorruptSafety(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, "var", "lib", "etcd", "member", "snap")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Inline "key" bucket inside root page (inBucket.root == 0).
	irJSON := `{"apiVersion":"traefik.containo.us/v1alpha1","kind":"IngressRoute","metadata":{"name":"inline-r","namespace":"default"},"spec":{"routes":[]}}`
	inlineEntries := []kvPair{
		{key: makeRevKey(1, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/default/inline-r", 1, []byte(irJSON), false)},
	}
	// Inline bucket page has pgid=0 and fits directly inside root leaf value[16:].
	inlinePage := makeLeafPageBytes(0, 512, inlineEntries)
	// Trim unused tail bytes to realistic inline size.
	inlineVal := makeInBucketValue(0, inlinePage)
	rootPage := makeLeafPageBytes(2, 4096, []kvPair{
		{key: []byte("key"), val: inlineVal, flags: testLeafBucket},
	})
	meta0 := makeMetaPage(0, 4096, 2, 3, 5)
	meta1 := makeMetaPage(1, 4096, 2, 3, 4)
	var inlineDB []byte
	inlineDB = append(inlineDB, meta0...)
	inlineDB = append(inlineDB, meta1...)
	inlineDB = append(inlineDB, rootPage...)
	if err := os.WriteFile(filepath.Join(dbDir, "inline.db"), inlineDB, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Corrupt file (garbage bytes) -> appends db_valid=false atom with ETCD_DB_UNREADABLE gap, no panic.
	if err := os.WriteFile(filepath.Join(dbDir, "corrupt.db"), []byte("not-a-boltdb"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Cyclic branch page (branch page 3 points back to itself pgid=3) -> fails cleanly without hang/panic.
	cycRoot := makeLeafPageBytes(2, 4096, []kvPair{
		{key: []byte("key"), val: makeInBucketValue(3, nil), flags: testLeafBucket},
	})
	cycBranch := makeBranchPageBytes(3, 4096, []branchEntry{{key: []byte("a"), pgid: 3}})
	var cycDB []byte
	cycDB = append(cycDB, makeMetaPage(0, 4096, 2, 4, 2)...)
	cycDB = append(cycDB, makeMetaPage(1, 4096, 2, 4, 1)...)
	cycDB = append(cycDB, cycRoot...)
	cycDB = append(cycDB, cycBranch...)
	if err := os.WriteFile(filepath.Join(dbDir, "cyclic.db"), cycDB, 0o644); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "edge-node", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("edge-hmac"))

	atomInline, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/var/lib/etcd/member/snap/inline.db"})
	if err != nil {
		t.Fatalf("inline bucket Evaluate failed: %v", err)
	}
	tot, _ := atomInline.FindFact("k8s.etcd.allowlisted_total")
	if tot.Value != int64(1) {
		t.Fatalf("expected 1 entry from inline bucket, got %+v", tot)
	}

	atomCorrupt, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/var/lib/etcd/member/snap/corrupt.db"})
	if err != nil {
		t.Fatalf("corrupt db should return db_valid=false atom, got error: %v", err)
	}
	cv, _ := atomCorrupt.FindFact("k8s.etcd.db_valid")
	if cv.Value != false || len(atomCorrupt.CoverageGaps) == 0 || atomCorrupt.CoverageGaps[0].Code != "ETCD_DB_UNREADABLE" {
		t.Fatalf("expected db_valid=false + ETCD_DB_UNREADABLE, got fact=%+v gaps=%+v", cv, atomCorrupt.CoverageGaps)
	}

	atomCyclic, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/var/lib/etcd/member/snap/cyclic.db"})
	if err != nil {
		t.Fatalf("cyclic db should return db_valid=false atom, got error: %v", err)
	}
	cyv, _ := atomCyclic.FindFact("k8s.etcd.db_valid")
	if cyv.Value != false {
		t.Fatalf("expected db_valid=false on cyclic tree, got %+v", cyv)
	}

	for _, a := range l.List() {
		if err := l.VerifyIntegrity(a); err != nil {
			t.Fatalf("ledger VerifyIntegrity(%s) failed: %v", a.ID, err)
		}
	}
}

func TestEvaluateEtcdRoutes_OversizeAndMidPageByteCapCutoff(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, "var", "lib", "etcd", "member", "snap")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build 4 ConfigMaps each ~520 KiB (truncated to 512 KiB single-object cap) so total ~2 MiB > 1.5 MiB response cap!
	// This exercises BOTH ETCD_OBJECT_TRUNCATED AND the 1.5 MiB mid-page byte-cap pagination cutoff.
	bigText := strings.Repeat("route_line = \"ok\"\n", 32000) // ~576 KiB
	cm1 := makeK8sConfigMapProto("traefik", "cm-1", map[string]string{"a.toml": bigText}, nil)
	cm2 := makeK8sConfigMapProto("traefik", "cm-2", map[string]string{"a.toml": bigText}, nil)
	cm3 := makeK8sConfigMapProto("traefik", "cm-3", map[string]string{"a.toml": bigText}, nil)
	cm4 := makeK8sConfigMapProto("traefik", "cm-4", map[string]string{"a.toml": bigText}, nil)

	dbBytes := buildMultiPageBoltDB(t, 4096, false,
		[]kvPair{
			{key: makeRevKey(1, 0, false), val: makeMVCCKV("/registry/configmaps/traefik/cm-1", 1, cm1, false)},
			{key: makeRevKey(2, 0, false), val: makeMVCCKV("/registry/configmaps/traefik/cm-2", 2, cm2, false)},
		},
		[]kvPair{
			{key: makeRevKey(3, 0, false), val: makeMVCCKV("/registry/configmaps/traefik/cm-3", 3, cm3, false)},
			{key: makeRevKey(4, 0, false), val: makeMVCCKV("/registry/configmaps/traefik/cm-4", 4, cm4, false)},
		},
	)
	if err := os.WriteFile(filepath.Join(dbDir, "db"), dbBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "big-node", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("big-hmac"))

	// Page 1 with Limit=10 must stop mid-page due to 1.5 MiB cap (returns 2 objects of 512 KiB + overhead, has_more=true).
	p1, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{Offset: 0, Limit: 10})
	if err != nil {
		t.Fatalf("page1 Evaluate failed: %v", err)
	}
	ret1, _ := p1.FindFact("k8s.etcd.returned_count")
	hm1, _ := p1.FindFact("k8s.etcd.has_more")
	next1, _ := p1.FindFact("k8s.etcd.next_offset")
	n1, _ := ret1.Value.(int64)
	if n1 < 1 || n1 >= 4 || hm1.Value != true || next1.Value != n1 {
		t.Fatalf("expected mid-page byte-cap cutoff (1<=n<4, has_more=true), got ret=%+v hm=%+v next=%+v", ret1, hm1, next1)
	}
	var hasTruncGap, hasPageGap bool
	for _, g := range p1.CoverageGaps {
		if g.Code == "ETCD_OBJECT_TRUNCATED" {
			hasTruncGap = true
		}
		if g.Code == "ETCD_ROUTES_PAGINATED" {
			hasPageGap = true
		}
	}
	if !hasTruncGap || !hasPageGap {
		t.Fatalf("expected both ETCD_OBJECT_TRUNCATED and ETCD_ROUTES_PAGINATED gaps, got %+v", p1.CoverageGaps)
	}

	// Drain remaining pages and verify total collected == 4 with guaranteed forward progress.
	collected := n1
	off := int(n1)
	for off < 4 {
		px, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{Offset: off, Limit: 10})
		if err != nil {
			t.Fatalf("page offset=%d failed: %v", off, err)
		}
		rx, _ := px.FindFact("k8s.etcd.returned_count")
		hmx, _ := px.FindFact("k8s.etcd.has_more")
		nx, _ := px.FindFact("k8s.etcd.next_offset")
		cnt := rx.Value.(int64)
		if cnt <= 0 {
			t.Fatalf("pagination stalled at offset=%d", off)
		}
		collected += cnt
		if hmx.Value == false {
			break
		}
		off = int(nx.Value.(int64))
	}
	if collected != 4 {
		t.Fatalf("expected 4 total objects drained across pages, got %d", collected)
	}
	for _, a := range l.List() {
		if err := l.VerifyIntegrity(a); err != nil {
			t.Fatalf("VerifyIntegrity failed: %v", err)
		}
	}
}

func TestEvaluateEtcdRoutes_FailureGaps(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, "var", "lib", "etcd", "member", "snap")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Missing "key" bucket -> ETCD_KEY_BUCKET_MISSING + db_valid=false.
	noKeyRoot := makeLeafPageBytes(2, 4096, []kvPair{
		{key: []byte("meta"), val: makeInBucketValue(0, makeLeafPageBytes(0, 64, nil)[:32]), flags: testLeafBucket},
	})
	var noKeyDB []byte
	noKeyDB = append(noKeyDB, makeMetaPage(0, 4096, 2, 3, 2)...)
	noKeyDB = append(noKeyDB, makeMetaPage(1, 4096, 2, 3, 1)...)
	noKeyDB = append(noKeyDB, noKeyRoot...)
	if err := os.WriteFile(filepath.Join(dbDir, "nokey.db"), noKeyDB, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Malformed MVCC protobuf record + encrypted (unsupported) allowlisted value -> BOTH gaps emitted.
	badEntriesDB := buildMultiPageBoltDB(t, 4096, false,
		[]kvPair{
			// Invalid protobuf varint (wire type 7 / truncated)
			{key: makeRevKey(1, 0, false), val: []byte{0xff, 0xff, 0xff}},
		},
		[]kvPair{
			// Encrypted K8s value ("k8s:enc:aescbc:v1:...") under allowlisted key
			{key: makeRevKey(2, 0, false), val: makeMVCCKV("/registry/traefik.containo.us/ingressroutes/ssai/enc-r", 2, []byte("k8s:enc:aescbc:v1:key1:ciphertext"), false)},
		},
	)
	if err := os.WriteFile(filepath.Join(dbDir, "badentries.db"), badEntriesDB, 0o644); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "fail-node", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("fail-hmac"))

	a1, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/var/lib/etcd/member/snap/nokey.db"})
	if err != nil {
		t.Fatalf("nokey Evaluate error: %v", err)
	}
	if len(a1.CoverageGaps) == 0 || a1.CoverageGaps[0].Code != "ETCD_KEY_BUCKET_MISSING" {
		t.Fatalf("expected ETCD_KEY_BUCKET_MISSING, got %+v", a1.CoverageGaps)
	}

	a2, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/var/lib/etcd/member/snap/badentries.db"})
	if err != nil {
		t.Fatalf("badentries Evaluate error: %v", err)
	}
	var hasMVCCFail, hasEntryFail bool
	for _, g := range a2.CoverageGaps {
		if g.Code == "ETCD_MVCC_DECODE_FAILED" {
			hasMVCCFail = true
		}
		if g.Code == "ETCD_ENTRY_DECODE_FAILED" {
			hasEntryFail = true
		}
	}
	if !hasMVCCFail || !hasEntryFail {
		t.Fatalf("expected ETCD_MVCC_DECODE_FAILED + ETCD_ENTRY_DECODE_FAILED, got %+v", a2.CoverageGaps)
	}
}

func TestEvaluateEtcdRoutes_APISIXAllowlistSanitizationAndDenylist(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, "etcd", "default.etcd", "member", "snap")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	routeJSON := `{"id":"r1","name":"openplatform-route","uris":["/openplatform/v1/*","/openplatform/v2/*"],"hosts":["api-phx-elearning.lixiang.com"],"upstream_id":"u1","plugins":{"proxy-rewrite":{"regex_uri":["^/openplatform/(.*)","/$1"]},"key-auth":{"key":"super-secret-api-key"},"openid-connect":{"client_secret":"oidc-secret-val","client_id":"cid"}}}`
	upstreamJSON := `{"id":"u1","name":"openplatform-up","scheme":"http","nodes":{"172.21.34.208:8080":1},"pass_host":"pass","tls":{"client_key":"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"}}`
	serviceJSON := `{"id":"s1","name":"openplatform-svc","upstream_id":"u1"}`
	consumerJSON := `{"username":"admin","plugins":{"key-auth":{"key":"consumer-secret-key"}}}`
	sslJSON := `{"id":"ssl1","cert":"CERT","key":"PRIVATE_SSL_KEY"}`
	globalRuleJSON := `{"id":"g1","plugins":{"key-auth":{"key":"global-secret"}}}`

	dbBytes := buildMultiPageBoltDB(t, 4096, false,
		[]kvPair{
			{key: makeRevKey(1, 0, false), val: makeMVCCKV("/apisix/routes/init_dir", 1, []byte("init_dir"), false)},
			{key: makeRevKey(2, 0, false), val: makeMVCCKV("/apisix/routes/r1", 2, []byte(routeJSON), false)},
			{key: makeRevKey(3, 0, false), val: makeMVCCKV("/apisix/upstreams/u1", 3, []byte(upstreamJSON), false)},
			{key: makeRevKey(4, 0, false), val: makeMVCCKV("/apisix/services/s1", 4, []byte(serviceJSON), false)},
		},
		[]kvPair{
			{key: makeRevKey(5, 0, false), val: makeMVCCKV("/apisix/consumers/admin", 5, []byte(consumerJSON), false)},
			{key: makeRevKey(6, 0, false), val: makeMVCCKV("/apisix/ssls/ssl1", 6, []byte(sslJSON), false)},
			{key: makeRevKey(7, 0, false), val: makeMVCCKV("/apisix/global_rules/g1", 7, []byte(globalRuleJSON), false)},
		},
	)
	if err := os.WriteFile(filepath.Join(dbDir, "db"), dbBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "apisix-etcd-node", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("apisix-hmac"))

	// Reject broad /apisix/ or secret prefixes via PrefixFilter.
	for _, bad := range []string{"/apisix/", "/apisix/consumers/", "/apisix/ssls/", "/apisix/global_rules/"} {
		if _, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/etcd/default.etcd/member/snap/db", PrefixFilter: bad}); err == nil {
			t.Fatalf("expected error for disallowed PrefixFilter %q", bad)
		}
	}

	atom, err := k8setcd.Evaluate(l, sfs, k8setcd.Options{DBPath: "/etcd/default.etcd/member/snap/db"})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if len(atom.CoverageGaps) != 0 {
		t.Fatalf("expected 0 gaps (init_dir sentinel must be skipped cleanly), got %+v", atom.CoverageGaps)
	}

	fmap := make(map[string]any)
	for _, f := range atom.Facts {
		fmap[f.Key] = f.Value
	}
	rawObjs, _ := json.Marshal(fmap["k8s.etcd.objects"])
	rawStr := string(rawObjs)

	// Must extract exactly 3 objects: route r1, upstream u1, service s1 (never consumers/ssls/global_rules/init_dir).
	var objsSlice []map[string]any
	if err := json.Unmarshal(rawObjs, &objsSlice); err != nil {
		t.Fatalf("unmarshal k8s.etcd.objects failed: %v", err)
	}
	if len(objsSlice) != 3 {
		t.Fatalf("expected 3 allowlisted APISIX objects, got %d: %s", len(objsSlice), rawStr)
	}
	for _, leaked := range []string{"super-secret-api-key", "oidc-secret-val", "consumer-secret-key", "PRIVATE_SSL_KEY", "global-secret", "BEGIN PRIVATE KEY"} {
		if strings.Contains(rawStr, leaked) {
			t.Fatalf("SECRET LEAKED (%q) in sanitized APISIX output: %s", leaked, rawStr)
		}
	}
	for _, want := range []string{"openplatform-route", "172.21.34.208:8080", "proxy-rewrite", "APISIXRoute", "APISIXUpstream", "APISIXService"} {
		if !strings.Contains(rawStr, want) {
			t.Fatalf("expected %q in APISIX output: %s", want, rawStr)
		}
	}
}
