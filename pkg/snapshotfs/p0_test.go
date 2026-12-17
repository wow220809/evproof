package snapshotfs_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

func setupSymlinkTestTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustSymlink := func(target, rel string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("usr/lib/os-release", "PRETTY_NAME=\"Ubuntu 22.04.1 LTS\"\nVERSION_ID=\"22.04\"\n")
	mustWrite("home/ops/lianshan/lianshan-op/config/nginx.conf", "server {\n  listen 80;\n}\n")
	mustWrite("etc/nginx/sites-available/site.conf", "server { listen 8080; }\n")
	mustWrite("opt/app/.env.prod", "SECRET_KEY=topsecret\n")

	// 1. Relative in-root symlink
	mustSymlink("../usr/lib/os-release", "etc/os-release")
	// 2. Guest-absolute in-root symlink
	mustSymlink("/home/ops/lianshan/lianshan-op/config/nginx.conf", "etc/nginx/conf.d/frappe-bench.conf")
	// 3. In-root symlinked directory
	mustSymlink("sites-available", "etc/nginx/sites-link")
	// 4. Symlink resolving to "/"
	mustSymlink("/", "etc/rootlink")
	// 5. Masked / dangling symlink (/dev/null does not exist inside snapshot root)
	mustSymlink("/dev/null", "etc/systemd/system/kubelet.service")
	// 6. Relative escaping symlink
	mustSymlink("../../../etc/passwd", "etc/escape-rel")
	// 7. Symlink loop (>8 hops)
	mustSymlink("loop-b", "etc/loop-a")
	mustSymlink("loop-a", "etc/loop-b")
	// 8. Symlink pointing to sensitive file inside root
	mustSymlink("/opt/app/.env.prod", "etc/nginx/conf.d/leak.conf")
	// 9. Usrmerge-style valid intermediate symlink (/lib -> usr/lib)
	mustSymlink("usr/lib", "lib")

	return root
}

func TestDirFS_ChrootSafeSymlinksAndConfinement(t *testing.T) {
	root := setupSymlinkTestTree(t)
	sfs, err := snapshotfs.NewDirFS(root, "snap-sym", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatalf("NewDirFS: %v", err)
	}

	// Relative symlink works
	data, _, err := sfs.ReadFile("/etc/os-release")
	if err != nil || !strings.Contains(string(data), "Ubuntu 22.04.1 LTS") {
		t.Fatalf("ReadFile relative symlink failed: err=%v data=%q", err, string(data))
	}

	// Guest-absolute symlink works
	data, _, err = sfs.ReadFile("/etc/nginx/conf.d/frappe-bench.conf")
	if err != nil || !strings.Contains(string(data), "listen 80;") {
		t.Fatalf("ReadFile guest-absolute symlink failed: err=%v data=%q", err, string(data))
	}

	// Glob includes valid in-root symlink leaf and traverses valid in-root symlinked dir
	matches, err := sfs.Glob("/etc/nginx/conf.d/*.conf")
	if err != nil {
		t.Fatalf("Glob conf.d: %v", err)
	}
	foundBench := false
	for _, m := range matches {
		if m == "/etc/nginx/conf.d/frappe-bench.conf" {
			foundBench = true
		}
	}
	if !foundBench {
		t.Fatalf("expected Glob to include valid in-root symlink frappe-bench.conf, got %v", matches)
	}

	dirMatches, err := sfs.Glob("/etc/nginx/sites-link/*.conf")
	if err != nil {
		t.Fatalf("Glob sites-link: %v", err)
	}
	if len(dirMatches) != 1 || dirMatches[0] != "/etc/nginx/sites-link/site.conf" {
		t.Fatalf("expected in-root symlinked dir glob match, got %v", dirMatches)
	}

	// Symlink resolving to "/" works cleanly
	rootEntries, err := sfs.ListDir("/etc/rootlink")
	if err != nil || len(rootEntries) == 0 {
		t.Fatalf("ListDir('/etc/rootlink') failed: err=%v entries=%v", err, rootEntries)
	}

	// Dangling/masked symlink MUST fail closed and MUST NOT match os.ErrNotExist!
	_, _, err = sfs.ReadFile("/etc/systemd/system/kubelet.service")
	if err == nil {
		t.Fatal("expected masked symlink /dev/null to fail closed")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("masked/dangling symlink must NOT return os.ErrNotExist, got %v", err)
	}

	// Missing leaf beneath a VALID intermediate symlink (usrmerge /lib -> usr/lib) MUST preserve os.ErrNotExist!
	_, _, err = sfs.ReadFile("/lib/systemd/system/missing.service")
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing leaf under valid usrmerge symlink must preserve os.ErrNotExist, got %v", err)
	}
	stMissing, err := sfs.Stat("/lib/systemd/system/missing.service")
	if err != nil || stMissing.Exists {
		t.Fatalf("Stat missing leaf under valid usrmerge symlink must return Exists=false without error, got st=%+v err=%v", stMissing, err)
	}

	// Escaping relative symlink and symlink loop MUST fail closed
	for _, bad := range []string{"/etc/escape-rel", "/etc/loop-a"} {
		if _, _, err := sfs.ReadFile(bad); err == nil {
			t.Fatalf("expected %q to fail closed", bad)
		}
	}

	// Symlink pointing to sensitive file (.env.prod) MUST be refused by ObserveRawExcerpt!
	l := ledger.New([]byte("k"))
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/etc/nginx/conf.d/leak.conf", 1, 10); err == nil {
		t.Fatal("expected ObserveRawExcerpt to refuse symlink pointing to .env.prod")
	}

	// ListDir surfaces symlinks with IsSymlink=true, IsDir=false, and LinkTarget
	confEntries, err := sfs.ListDir("/etc/nginx/conf.d")
	if err != nil {
		t.Fatalf("ListDir conf.d: %v", err)
	}
	var benchEntry *snapshotfs.DirEntry
	for i := range confEntries {
		if confEntries[i].Name == "frappe-bench.conf" {
			benchEntry = &confEntries[i]
		}
	}
	if benchEntry == nil || !benchEntry.IsSymlink || benchEntry.IsDir || benchEntry.LinkTarget != "/home/ops/lianshan/lianshan-op/config/nginx.conf" {
		t.Fatalf("unexpected symlink DirEntry: %+v", benchEntry)
	}
}

func TestObserveStat_FileDirSymlinkRootAndMissing(t *testing.T) {
	root := setupSymlinkTestTree(t)
	sfs, err := snapshotfs.NewDirFS(root, "snap-stat", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatalf("NewDirFS: %v", err)
	}
	l := ledger.New([]byte("stat-key"))

	// 1. Root "/"
	rootAtom, err := snapshotfs.ObserveStat(l, sfs, "/")
	if err != nil {
		t.Fatalf("ObserveStat('/'): %v", err)
	}
	if rootAtom.Provenance.ContentSHA256 == "" {
		t.Fatal("expected non-empty ContentSHA256 for root dir stat")
	}
	typ, _ := rootAtom.FindFact("fs.stat.type")
	if typ.Value != "dir" {
		t.Fatalf("expected type=dir for '/', got %+v", typ)
	}

	// 2. Regular file with exact SHA-256
	wantContent := "PRETTY_NAME=\"Ubuntu 22.04.1 LTS\"\nVERSION_ID=\"22.04\"\n"
	sum := sha256.Sum256([]byte(wantContent))
	wantSHA := hex.EncodeToString(sum[:])

	fileAtom, err := snapshotfs.ObserveStat(l, sfs, "/usr/lib/os-release")
	if err != nil {
		t.Fatalf("ObserveStat regular file: %v", err)
	}
	if fileAtom.Provenance.ContentSHA256 != wantSHA {
		t.Fatalf("expected file sha256=%s, got %s", wantSHA, fileAtom.Provenance.ContentSHA256)
	}

	// 3. Valid symlink reports link_target, resolved_path, resolved_type, and target sha256
	symAtom, err := snapshotfs.ObserveStat(l, sfs, "/etc/os-release")
	if err != nil {
		t.Fatalf("ObserveStat symlink: %v", err)
	}
	symType, _ := symAtom.FindFact("fs.stat.type")
	symResolved, _ := symAtom.FindFact("fs.stat.resolved_path")
	symSHA, _ := symAtom.FindFact("fs.stat.sha256")
	if symType.Value != "symlink" || symResolved.Value != "/usr/lib/os-release" || symSHA.Value != wantSHA {
		t.Fatalf("unexpected symlink stat facts: type=%+v resolved=%+v sha=%+v", symType, symResolved, symSHA)
	}

	// 4. Dangling symlink is non-fatal and populates resolve_error + canonical ContentSHA256
	dangAtom, err := snapshotfs.ObserveStat(l, sfs, "/etc/systemd/system/kubelet.service")
	if err != nil {
		t.Fatalf("ObserveStat dangling symlink: %v", err)
	}
	resErr, ok := dangAtom.FindFact("fs.stat.resolve_error")
	if !ok || resErr.Value == "" || dangAtom.Provenance.ContentSHA256 == "" {
		t.Fatalf("expected resolve_error and non-empty sha256, got fact=%+v sha=%q", resErr, dangAtom.Provenance.ContentSHA256)
	}

	// 5. Missing path returns fs.stat.exists=false/FALSE + canonical ContentSHA256
	missAtom, err := snapshotfs.ObserveStat(l, sfs, "/does/not/exist")
	if err != nil {
		t.Fatalf("ObserveStat missing: %v", err)
	}
	ex, _ := missAtom.FindFact("fs.stat.exists")
	if ex.Value != false || ex.Polarity != ir.TruthFalse || missAtom.Provenance.ContentSHA256 == "" {
		t.Fatalf("expected exists=false/FALSE and non-empty sha256, got fact=%+v sha=%q", ex, missAtom.Provenance.ContentSHA256)
	}
}

func TestObserveGrep_LargeFileDirWalkMultiLinePEMErrTooLongAndBudget(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. >1 MiB text file (exceeds DefaultMaxFileBytes)
	var big strings.Builder
	for i := 0; i < 20000; i++ {
		big.WriteString("padding line number for streaming grep test 0123456789abcdef\n")
	}
	big.WriteString("map $http_upgrade $connection_upgrade {\n  ~^foo(.*)$ $1;\n}\n")
	bigBytes := []byte(big.String())
	if len(bigBytes) <= int(snapshotfs.DefaultMaxFileBytes) {
		t.Fatalf("expected big file > 1 MiB, got %d", len(bigBytes))
	}
	mustWrite("etc/nginx/big.conf", bigBytes)

	// 2. Normal file + binary file + multi-line PEM file + >256 KiB line file + sensitive .env
	mustWrite("etc/nginx/site.conf", []byte("server {\n  proxy_pass http://127.0.0.1:8080;\n  proxy_set_header Authorization Bearer SECRET_HDR_TOKEN;\n}\n"))
	mustWrite("etc/nginx/bin.dat", []byte("map $a $b\x00binary"))
	mustWrite("etc/nginx/cert-with-key.txt", []byte("marker-before-pem\n-----BEGIN RSA PRIVATE KEY-----\nMIIE_SUPER_SECRET_PEM_BODY_LINE\n-----END RSA PRIVATE KEY-----\n"))
	mustWrite("etc/nginx/huge-line.txt", append([]byte(strings.Repeat("A", 300*1024)), '\n'))
	mustWrite("opt/app/.env.prod", []byte("DB_PASS=secret\n"))
	if err := os.Symlink("/opt/app/.env.prod", filepath.Join(root, "etc/nginx/leak-link.conf")); err != nil {
		t.Fatal(err)
	}
	// Symlink cycle inside dir
	if err := os.Symlink("/etc/nginx", filepath.Join(root, "etc/nginx/self-loop")); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "snap-grep", ir.PlaneHostPersisted, snapshotfs.Limits{MaxFiles: 128})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("grep-key"))

	// Single large file (>1 MiB) grep succeeds with exact streaming SHA-256
	wantSum := sha256.Sum256(bigBytes)
	wantSHA := hex.EncodeToString(wantSum[:])
	bigAtom, err := snapshotfs.ObserveGrep(l, sfs, snapshotfs.GrepOptions{
		Path:         "/etc/nginx/big.conf",
		Pattern:      `^map\s+`,
		ContextLines: 1,
		MaxMatches:   10,
	})
	if err != nil {
		t.Fatalf("ObserveGrep big file: %v", err)
	}
	if bigAtom.Provenance.ContentSHA256 != wantSHA {
		t.Fatalf("expected big file sha256=%s, got %s", wantSHA, bigAtom.Provenance.ContentSHA256)
	}
	matched, _ := bigAtom.FindFact("fs.grep.matched")
	if matched.Value != true || matched.Polarity != ir.TruthTrue {
		t.Fatalf("expected fs.grep.matched=true/TRUE, got %+v", matched)
	}

	// Single-file grep on PEM file or sensitive symlink MUST fail closed
	if _, err := snapshotfs.ObserveGrep(l, sfs, snapshotfs.GrepOptions{Path: "/etc/nginx/cert-with-key.txt", Pattern: "MIIE|marker"}); err == nil {
		t.Fatal("expected single-file grep on PEM file to be refused")
	}
	if _, err := snapshotfs.ObserveGrep(l, sfs, snapshotfs.GrepOptions{Path: "/etc/nginx/leak-link.conf", Pattern: "DB_PASS"}); err == nil {
		t.Fatal("expected single-file grep on sensitive symlink to be refused")
	}

	// Directory walk MUST NOT leak PEM body or Authorization secret, handles ErrTooLong & symlink cycle cleanly
	dirAtom, err := snapshotfs.ObserveGrep(l, sfs, snapshotfs.GrepOptions{
		Path:            "/etc/nginx",
		Pattern:         `MIIE_SUPER_SECRET|marker-before-pem|authorization|proxy_pass`,
		CaseInsensitive: true,
		MaxMatches:      50,
		MaxDepth:        3,
	})
	if err != nil {
		t.Fatalf("ObserveGrep dir walk: %v", err)
	}
	if dirAtom.Provenance.ContentSHA256 == "" {
		t.Fatal("expected non-empty canonical ContentSHA256 on dir grep")
	}
	// Check raw facts for zero secret leakage
	matchesFact, _ := dirAtom.FindFact("fs.grep.matches")
	if matchesList, ok := matchesFact.Value.([]any); ok {
		for _, item := range matchesList {
			m := item.(map[string]any)
			txt := m["text"].(string)
			if strings.Contains(txt, "MIIE_SUPER_SECRET") || strings.Contains(txt, "marker-before-pem") || strings.Contains(txt, "SECRET_HDR_TOKEN") {
				t.Fatalf("secret or PEM file provisional match leaked in dir grep: %+v", m)
			}
		}
	}

	// Regex oracle guard: grepping directly for inline redacted secret value must return 0 matches!
	oracleAtom, err := snapshotfs.ObserveGrep(l, sfs, snapshotfs.GrepOptions{
		Path:       "/etc/nginx/site.conf",
		Pattern:    "SECRET_HDR_TOKEN",
		MaxMatches: 10,
	})
	if err != nil {
		t.Fatalf("ObserveGrep oracle check: %v", err)
	}
	oracleMatched, _ := oracleAtom.FindFact("fs.grep.matched")
	if oracleMatched.Value != false {
		t.Fatalf("expected redacted inline secret not to match regex oracle, got %+v", oracleMatched)
	}

	// Single-file grep succeeds with MaxFiles=1 (proving Stat probe does not open/hash the file)
	oneFileFS, err := snapshotfs.NewDirFS(root, "snap-one-file", ir.PlaneHostPersisted, snapshotfs.Limits{MaxFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	oneAtom, err := snapshotfs.ObserveGrep(l, oneFileFS, snapshotfs.GrepOptions{
		Path:       "/etc/nginx/site.conf",
		Pattern:    "proxy_pass",
		MaxMatches: 10,
	})
	if err != nil {
		t.Fatalf("single-file ObserveGrep with MaxFiles=1 failed: %v", err)
	}
	if m, _ := oneAtom.FindFact("fs.grep.matched"); m.Value != true {
		t.Fatalf("expected single-file grep match under MaxFiles=1, got %+v", m)
	}
	// ErrTooLong on huge-line.txt should emit GREP_TRUNCATED without aborting
	hasTruncGap := false
	for _, g := range dirAtom.CoverageGaps {
		if g.Code == "GREP_TRUNCATED" {
			hasTruncGap = true
		}
	}
	if !hasTruncGap {
		t.Fatalf("expected GREP_TRUNCATED gap from >256 KiB line, got %+v", dirAtom.CoverageGaps)
	}

	// Tiny MaxFiles budget gracefully emits GREP_TRUNCATED instead of crashing
	tinyFS, err := snapshotfs.NewDirFS(root, "snap-tiny-grep", ir.PlaneHostPersisted, snapshotfs.Limits{MaxFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	budgetAtom, err := snapshotfs.ObserveGrep(l, tinyFS, snapshotfs.GrepOptions{
		Path:       "/etc/nginx",
		Pattern:    "server",
		MaxMatches: 10,
	})
	if err != nil {
		t.Fatalf("ObserveGrep under tight MaxFiles should truncate gracefully, got error: %v", err)
	}
	foundBudgetGap := false
	for _, g := range budgetAtom.CoverageGaps {
		if g.Code == "GREP_TRUNCATED" {
			foundBudgetGap = true
		}
	}
	if !foundBudgetGap {
		t.Fatalf("expected GREP_TRUNCATED gap when MaxFiles exhausted, got %+v", budgetAtom.CoverageGaps)
	}
}

func TestObservePkgInfo_LargeDpkgStatusAndGlobMatch(t *testing.T) {
	root := t.TempDir()
	statusFile := filepath.Join(root, "var/lib/dpkg/status")
	if err := os.MkdirAll(filepath.Dir(statusFile), 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	// Pad > 1 MiB to prove streaming bypasses DefaultMaxFileBytes
	for i := 0; i < 7000; i++ {
		sb.WriteString("Package: dummy-pkg-\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0\nDescription: padding text for large dpkg status streaming test 0123456789abcdef0123456789abcdef\n\n")
	}
	sb.WriteString("Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nSource: nginx\nVersion: 1.18.0-6ubuntu14.7\n\n")
	sb.WriteString("Package: nginx-core\nStatus: install ok installed\nArchitecture: amd64\nSource: nginx\nVersion: 1.18.0-6ubuntu14.7\n\n")
	sb.WriteString("Package: nginx-extras\nStatus: deinstall ok config-files\nArchitecture: amd64\nSource: nginx\nVersion: 1.18.0-6ubuntu14.6\n\n")

	statusBytes := []byte(sb.String())
	if len(statusBytes) <= int(snapshotfs.DefaultMaxFileBytes) {
		t.Fatalf("expected dpkg status > 1 MiB, got %d", len(statusBytes))
	}
	if err := os.WriteFile(statusFile, statusBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(statusBytes)
	wantSHA := hex.EncodeToString(wantSum[:])

	sfs, err := snapshotfs.NewDirFS(root, "snap-pkg", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("pkg-key"))

	atom, err := snapshotfs.ObservePkgInfo(l, sfs, snapshotfs.PkgInfoOptions{
		Packages: []string{"nginx*"},
	})
	if err != nil {
		t.Fatalf("ObservePkgInfo: %v", err)
	}
	if atom.Strength != ir.StrengthProvenPresent || atom.Provenance.ContentSHA256 != wantSHA {
		t.Fatalf("unexpected atom strength=%s sha=%s (want %s)", atom.Strength, atom.Provenance.ContentSHA256, wantSHA)
	}
	fc, _ := atom.FindFact("pkg.dpkg.found_count")
	if fc.Value != int64(3) {
		t.Fatalf("expected 3 matched packages, got %+v", fc)
	}
	obs, _ := atom.FindFact("pkg.dpkg.observed")
	if obs.Value != true || obs.Polarity != ir.TruthTrue {
		t.Fatalf("expected observed=true/TRUE, got %+v", obs)
	}

	// Zero-match query returns observed=false/FALSE
	zeroAtom, err := snapshotfs.ObservePkgInfo(l, sfs, snapshotfs.PkgInfoOptions{
		Packages: []string{"nonexistent-pkg"},
	})
	if err != nil {
		t.Fatalf("ObservePkgInfo zero: %v", err)
	}
	zObs, _ := zeroAtom.FindFact("pkg.dpkg.observed")
	if zObs.Value != false || zObs.Polarity != ir.TruthFalse {
		t.Fatalf("expected observed=false/FALSE on 0 matches, got %+v", zObs)
	}
}

// buildSyntheticPE64 builds a minimal valid PE32+ (AMD64) binary, optionally with a .rsrc
// section containing an RT_VERSION (16) VS_VERSIONINFO resource (VS_FIXEDFILEINFO + StringFileInfo).
func buildSyntheticPE64(withVersion bool) []byte {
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
	utf16z := func(s string) []byte {
		out := make([]byte, 0, (len(s)+1)*2)
		for _, r := range s {
			out = append(out, byte(r), byte(r>>8))
		}
		out = append(out, 0, 0)
		return out
	}
	pad4 := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	makeNode := func(key string, wType uint16, val []byte, valLenUnits uint16, children ...[]byte) []byte {
		var buf []byte
		buf = append(buf, 0, 0, byte(valLenUnits), byte(valLenUnits>>8), byte(wType), byte(wType>>8))
		buf = append(buf, utf16z(key)...)
		buf = pad4(buf)
		buf = append(buf, val...)
		if len(children) > 0 {
			buf = pad4(buf)
			for i, ch := range children {
				buf = append(buf, ch...)
				if i < len(children)-1 {
					buf = pad4(buf)
				}
			}
		}
		putU16(buf, 0, uint16(len(buf)))
		return buf
	}

	var rsrc []byte
	if withVersion {
		// Build VS_FIXEDFILEINFO (52 bytes): FileVersion 4.7.4108.0, ProductVersion 4.7.4108.0
		fixed := make([]byte, 52)
		putU32(fixed, 0, 0xFEEF04BD)
		putU32(fixed, 8, (4<<16)|7)
		putU32(fixed, 12, (4108<<16)|0)
		putU32(fixed, 16, (4<<16)|7)
		putU32(fixed, 20, (4108<<16)|0)

		makeStr := func(k, v string) []byte {
			val := utf16z(v)
			// String.wValueLength is in UTF-16 code units (including NUL terminator)
			return makeNode(k, 1, val, uint16(len(val)/2))
		}
		strTable := makeNode("040904b0", 1, nil, 0,
			makeStr("CompanyName", "Microsoft Corporation"),
			makeStr("FileVersion", "4.7.4108.0"),
			makeStr("OriginalFilename", "System.Web.dll"),
		)
		sfi := makeNode("StringFileInfo", 1, nil, 0, strTable)
		vsVer := makeNode("VS_VERSION_INFO", 0, fixed, uint16(len(fixed)), sfi)

		// Resource directory layout inside .rsrc (RVA base = 0x1000):
		// 0x00: Root Dir (16 bytes header + 8 bytes entry -> ID=16 -> subdir at 0x18)
		// 0x18: Name Dir (16 + 8 -> ID=1 -> subdir at 0x30)
		// 0x30: Lang Dir (16 + 8 -> ID=1033 -> data entry at 0x48)
		// 0x48: Data Entry (16 bytes: OffsetToData RVA = 0x1000 + 0x58, Size = len(vsVer))
		// 0x58: vsVer payload
		rsrc = make([]byte, 0x58+len(vsVer))
		// Root dir
		putU16(rsrc, 0x00+14, 1)           // NumberOfIdEntries = 1
		putU32(rsrc, 0x00+16, 16)          // RT_VERSION = 16
		putU32(rsrc, 0x00+20, 0x80000018)  // subdir at 0x18
		// Name dir
		putU16(rsrc, 0x18+14, 1)
		putU32(rsrc, 0x18+16, 1)
		putU32(rsrc, 0x18+20, 0x80000030)
		// Lang dir
		putU16(rsrc, 0x30+14, 1)
		putU32(rsrc, 0x30+16, 1033)
		putU32(rsrc, 0x30+20, 0x00000048) // data entry at 0x48
		// Data entry
		putU32(rsrc, 0x48+0, 0x1000+0x58) // RVA
		putU32(rsrc, 0x48+4, uint32(len(vsVer)))
		copy(rsrc[0x58:], vsVer)
	}

	numSections := uint16(0)
	if withVersion {
		numSections = 1
	}
	peOff := 0x80
	optSize := 240 // PE32+ OptionalHeader64
	secOff := peOff + 4 + 20 + optSize
	rawDataOff := 0x200
	totalSize := rawDataOff
	if withVersion {
		totalSize = rawDataOff + ((len(rsrc) + 0x1ff) &^ 0x1ff)
	}
	img := make([]byte, totalSize)
	img[0], img[1] = 'M', 'Z'
	putU32(img, 0x3c, uint32(peOff))
	copy(img[peOff:], []byte{'P', 'E', 0, 0})
	// COFF header
	putU16(img, peOff+4+0, 0x8664)          // IMAGE_FILE_MACHINE_AMD64
	putU16(img, peOff+4+2, numSections)     // NumberOfSections
	putU32(img, peOff+4+4, 1700000000)      // TimeDateStamp
	putU16(img, peOff+4+16, uint16(optSize))
	putU16(img, peOff+4+18, 0x2022)         // DLL + Executable
	// OptionalHeader64 magic = 0x20b (PE32+)
	putU16(img, peOff+24, 0x20b)
	putU32(img, peOff+24+108, 16) // NumberOfRvaAndSizes
	if withVersion {
		// Resource DataDirectory (index 2 -> offset 112 + 2*8 = 128)
		putU32(img, peOff+24+128, 0x1000)
		putU32(img, peOff+24+132, uint32(len(rsrc)))
		// Section header ".rsrc"
		copy(img[secOff:], []byte(".rsrc\x00\x00\x00"))
		putU32(img, secOff+8, uint32(len(rsrc)))      // VirtualSize
		putU32(img, secOff+12, 0x1000)                // VirtualAddress
		putU32(img, secOff+16, uint32(len(rsrc)))     // SizeOfRawData
		putU32(img, secOff+20, uint32(rawDataOff))    // PointerToRawData
		copy(img[rawDataOff:], rsrc)
	}
	return img
}

func TestObservePEMeta_ValidVersionNoRsrcAndMalformed(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	peWithVer := buildSyntheticPE64(true)
	peNoRsrc := buildSyntheticPE64(false)
	mustWrite("Windows/System32/System.Web.dll", peWithVer)
	mustWrite("Windows/System32/no-rsrc.dll", peNoRsrc)
	mustWrite("Windows/System32/corrupt.dll", []byte("MZ\x00\x00not-a-valid-pe"))

	sfs, err := snapshotfs.NewDirFS(root, "snap-pe", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New([]byte("pe-key"))

	// 1. Valid PE64 with RT_VERSION
	atom, err := snapshotfs.ObservePEMeta(l, sfs, "/Windows/System32/System.Web.dll")
	if err != nil {
		t.Fatalf("ObservePEMeta valid: %v", err)
	}
	wantSum := sha256.Sum256(peWithVer)
	if atom.Strength != ir.StrengthProvenPresent || atom.Provenance.ContentSHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("unexpected PE atom strength=%s sha=%s", atom.Strength, atom.Provenance.ContentSHA256)
	}
	fv, _ := atom.FindFact("pe.file_version")
	mach, _ := atom.FindFact("pe.machine")
	sinfo, _ := atom.FindFact("pe.string_info")
	if fv.Value != "4.7.4108.0" || mach.Value != "amd64" {
		t.Fatalf("unexpected PE facts: file_version=%+v machine=%+v", fv, mach)
	}
	if sm, ok := sinfo.Value.(map[string]any); !ok || sm["OriginalFilename"] != "System.Web.dll" || sm["CompanyName"] != "Microsoft Corporation" {
		t.Fatalf("unexpected pe.string_info: %+v", sinfo)
	}

	// 2. Valid PE without .rsrc emits PE_VERSION_RESOURCE_MISSING gap without failing
	noVerAtom, err := snapshotfs.ObservePEMeta(l, sfs, "/Windows/System32/no-rsrc.dll")
	if err != nil {
		t.Fatalf("ObservePEMeta no-rsrc: %v", err)
	}
	if len(noVerAtom.CoverageGaps) == 0 || noVerAtom.CoverageGaps[0].Code != "PE_VERSION_RESOURCE_MISSING" {
		t.Fatalf("expected PE_VERSION_RESOURCE_MISSING gap, got %+v", noVerAtom.CoverageGaps)
	}

	// 3. Malformed PE returns clean error, no panic
	if _, err := snapshotfs.ObservePEMeta(l, sfs, "/Windows/System32/corrupt.dll"); err == nil {
		t.Fatal("expected malformed PE to return error")
	}
}
