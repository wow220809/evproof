package snapshotfs_test

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/snapshotfs"
	"github.com/wow220809/evproof/pkg/verifier"
)

func setupTestTree(t *testing.T) string {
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
	mustWrite("etc/nginx/nginx.conf", "http {\n  include conf.d/*.conf;\n}\n")
	mustWrite("etc/nginx/conf.d/b.conf", "server { listen 80; }\n")
	mustWrite("etc/nginx/conf.d/a.conf", "server { listen 443; }\n")
	mustWrite("opt/app/start.sh", "#!/bin/sh\nexport API_TOKEN=supersecret123\nexec /usr/bin/custom-gw --port 8080\nline4\nline5\n")
	mustWrite("opt/app/.env.prod", "DB_PASS=secret\n")
	mustWrite("opt/app/bin.dat", "hello\x00world")
	mustWrite("opt/app/empty.txt", "")

	// Symlinks (leaf and intermediate directory) pointing outside root
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE_HOST_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "opt/app/escape.conf")); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "host.conf"), []byte("HOST"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "etc/nginx/linked_dir")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestDirFS_ConfinementSymlinksGlobAndQuotas(t *testing.T) {
	root := setupTestTree(t)

	// Reject non-artifact plane
	if _, err := snapshotfs.NewDirFS(root, "snap-1", ir.PlaneHostRuntime, snapshotfs.Limits{}); err == nil {
		t.Fatal("expected NewDirFS to reject host_runtime plane")
	}

	sfs, err := snapshotfs.NewDirFS(root, "snap-1", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:   1024,
		MaxTotalBytes:  4096,
		MaxFiles:       10,
		MaxGlobMatches: 10,
	})
	if err != nil {
		t.Fatalf("NewDirFS failed: %v", err)
	}

	// Normal read works
	data, sha, err := sfs.ReadFile("/etc/nginx/nginx.conf")
	if err != nil || len(data) == 0 || sha == "" {
		t.Fatalf("ReadFile valid file failed: err=%v len=%d sha=%q", err, len(data), sha)
	}

	// Traversal, backslash, NUL, leaf symlink, intermediate symlink MUST all fail closed
	for _, bad := range []string{
		"",
		"/etc/nginx/../../etc/passwd",
		`/etc\nginx\nginx.conf`,
		"/etc/nginx/nginx.conf\x00.txt",
		"/opt/app/escape.conf",
		"/etc/nginx/linked_dir/host.conf",
	} {
		if _, _, err := sfs.ReadFile(bad); err == nil {
			t.Fatalf("expected ReadFile(%q) to fail closed", bad)
		}
	}

	// Glob returns deterministic lexicographical order and ignores symlinks
	matches, err := sfs.Glob("/etc/nginx/conf.d/*.conf")
	if err != nil {
		t.Fatalf("Glob failed: %v", err)
	}
	if len(matches) != 2 || matches[0] != "/etc/nginx/conf.d/a.conf" || matches[1] != "/etc/nginx/conf.d/b.conf" {
		t.Fatalf("expected sorted [a.conf b.conf], got %v", matches)
	}

	// Glob through symlinked directory must NOT traverse outside root
	symMatches, err := sfs.Glob("/etc/nginx/linked_dir/*.conf")
	if err != nil {
		t.Fatalf("Glob through symlinked dir unexpected error: %v", err)
	}
	if len(symMatches) != 0 {
		t.Fatalf("expected 0 matches through symlinked dir, got %v", symMatches)
	}

	// Quota exhaustion test
	tinyFS, err := snapshotfs.NewDirFS(root, "snap-tiny", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:  10,
		MaxTotalBytes: 20,
		MaxFiles:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tinyFS.ReadFile("/etc/nginx/nginx.conf"); err == nil {
		t.Fatal("expected MaxFileBytes cap to reject file")
	}

	// Concurrent -race safety on ReadFile / Glob
	raceFS, err := snapshotfs.NewDirFS(root, "snap-race", ir.PlaneHostPersisted, snapshotfs.Limits{
		MaxFileBytes:   1 << 20,
		MaxTotalBytes:  16 << 20,
		MaxFiles:       256,
		MaxGlobMatches: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = raceFS.ReadFile("/etc/nginx/conf.d/a.conf")
			_, _ = raceFS.Glob("/etc/nginx/conf.d/*.conf")
		}()
	}
	wg.Wait()
}

func TestObserveRawExcerpt_RedactionTruncationSensitiveRefusalAndVerify(t *testing.T) {
	root := setupTestTree(t)
	sfs, err := snapshotfs.NewDirFS(root, "snap-obs", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(nil)

	// 1. Sensitive path refused (.env.prod)
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/.env.prod", 1, 10); err == nil {
		t.Fatal("expected sensitive path .env.prod to be refused")
	}
	// 2. Binary file with NUL bytes refused
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/bin.dat", 1, 10); err == nil {
		t.Fatal("expected binary file to be refused")
	}
	// 3. Invalid line bounds rejected
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 0, 10); err == nil {
		t.Fatal("expected startLine=0 to fail")
	}

	// 4. Truncated observation (first 3 of 5 lines): inline secret redacted, gap-excerpt-truncated emitted!
	atom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 1, 3)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt failed: %v", err)
	}
	if atom.Strength != ir.StrengthObservedRawExcerpt {
		t.Fatalf("expected observed_raw_excerpt, got %s", atom.Strength)
	}
	rawAtomJSON, _ := json.Marshal(atom)
	if strings.Contains(string(rawAtomJSON), "supersecret123") {
		t.Fatal("inline secret leaked unredacted into EvidenceAtom")
	}
	if len(atom.CoverageGaps) == 0 || atom.CoverageGaps[0].Code != "EXCERPT_TRUNCATED" {
		t.Fatalf("expected EXCERPT_TRUNCATED gap, got %+v", atom.CoverageGaps)
	}

	// 5. Accepted by core.ai_assisted_finding when gap acknowledged!
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	rep := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "obs-1",
		ClaimType:        verifier.ClaimAIAssistedFinding,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{atom.ID},
		AcknowledgedGaps: []string{atom.CoverageGaps[0].ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{atom.ID}, FactKey: "fs.excerpt.observed"},
	}, reg)
	if !rep.Accepted {
		t.Fatalf("expected core.ai_assisted_finding to accept anchored excerpt, got %+v", rep.Violations)
	}

	// 6. Empty file handled cleanly without panic -> fs.excerpt.observed MUST be FALSE!
	emptyAtom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/empty.txt", 1, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt on empty file failed: %v", err)
	}
	emptyObs, _ := emptyAtom.FindFact("fs.excerpt.observed")
	if emptyObs.Value != false || emptyObs.Polarity != ir.TruthFalse {
		t.Fatalf("expected fs.excerpt.observed=false/FALSE on empty file, got %+v", emptyObs)
	}

	// 7. startLine > totalLines must NOT emit fs.excerpt.observed=TRUE!
	oobAtom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/start.sh", 999, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt out-of-range failed: %v", err)
	}
	oobObs, _ := oobAtom.FindFact("fs.excerpt.observed")
	if oobObs.Value != false || oobObs.Polarity != ir.TruthUnknown {
		t.Fatalf("expected fs.excerpt.observed=false/UNKNOWN when startLine>totalLines, got %+v", oobObs)
	}
}

func TestObserveRawExcerpt_BearerCookieURIRedactionAndBcryptRefusal(t *testing.T) {
	root := t.TempDir()
	mustW := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustW("opt/app/headers.conf", strings.Join([]string{
		"proxy_set_header Authorization Bearer eyJhbGciOiJIUzI1NiJ9.REAL_JWT_SECRET;",
		"Cookie: session=abc; auth=SUPER_COOKIE_SECRET",
		"REDIS_URL=rediss://admin:REDIS_PASS_99@198.51.100.5:6379/0",
		"PG_URL=postgres://user:PG_PASS_88@198.51.100.6:5432/db",
	}, "\n"))
	mustW("opt/app/bcrypt.txt", "alice:$2b$12$abcdefghijklmnopqrstuv1234567890")
	mustW("opt/app/pem.txt", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...")

	sfs, err := snapshotfs.NewDirFS(root, "snap-red", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(nil)

	atom, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/headers.conf", 1, 10)
	if err != nil {
		t.Fatalf("ObserveRawExcerpt failed: %v", err)
	}
	blob, _ := json.Marshal(atom)
	s := string(blob)
	for _, leak := range []string{"REAL_JWT_SECRET", "SUPER_COOKIE_SECRET", "REDIS_PASS_99", "PG_PASS_88"} {
		if strings.Contains(s, leak) {
			t.Fatalf("secret %q leaked unredacted in %s", leak, s)
		}
	}

	// Bcrypt shadow-style hash and PEM private key content must be refused!
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/bcrypt.txt", 1, 10); err == nil {
		t.Fatal("expected bcrypt hash file to be refused")
	}
	if _, err := snapshotfs.ObserveRawExcerpt(l, sfs, "/opt/app/pem.txt", 1, 10); err == nil {
		t.Fatal("expected PRIVATE KEY content file to be refused")
	}
}

func TestValidateVirtualPathAndHostPathSanitization(t *testing.T) {
	// ValidateVirtualPath accepts valid paths and normalizes them.
	clean, err := snapshotfs.ValidateVirtualPath("/etc/nginx/./nginx.conf")
	if err != nil || clean != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected /etc/nginx/nginx.conf, got %q err=%v", clean, err)
	}
	for _, bad := range []string{
		"",
		"   ",
		"/etc/../etc/passwd",
		`C:\Windows\win.ini`,
		"/etc/nginx/nginx.conf\x00",
		"/" + strings.Repeat("a", 4097),
	} {
		if _, err := snapshotfs.ValidateVirtualPath(bad); err == nil {
			t.Errorf("expected ValidateVirtualPath(%q) to fail", bad)
		}
	}

	// DirFS errors MUST preserve os.ErrNotExist AND NEVER leak host temp dir path.
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	sfs, err := snapshotfs.NewDirFS(root, "snap-san", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = sfs.ReadFile("/etc/does-not-exist.conf")
	if err == nil {
		t.Fatal("expected error reading missing file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected errors.Is(err, os.ErrNotExist), got %v", err)
	}
	if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Errorf("ReadFile error leaked host path: %v", err)
	}

	_, err = sfs.ListDir("/etc/no-such-dir")
	if err == nil {
		t.Fatal("expected error listing missing dir")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected errors.Is(err, os.ErrNotExist), got %v", err)
	}
	if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Errorf("ListDir error leaked host path: %v", err)
	}
}

func TestObserveDirListingAndGlob_PaginationTruncationSecurityAndRoundTrip(t *testing.T) {
	root := setupTestTree(t)
	// Add an empty dir and Windows-like servicing Packages tree + symbol-only dir for gap ID tests.
	mustMkdir := func(rel string) {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustMkdir("empty_dir")
	mustMkdir("root")
	mustWrite("root/f1.txt", "1")
	mustWrite("root/f2.txt", "2")
	mustMkdir("___")
	mustWrite("___/a.txt", "a")
	mustWrite("___/b.txt", "b")
	mustWrite("Windows/servicing/Packages/Package_for_KB5137289~31bf3856ad364e35~amd64~~10.0.1.0.mum", "<assembly/>")
	mustWrite("Windows/servicing/Packages/Package_for_KB5137289~31bf3856ad364e35~amd64~~10.0.1.0.cat", "cat")
	mustWrite("Windows/servicing/Packages/Package_for_KB5000001~amd64~~10.0.1.0.mum", "<assembly/>")

	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	sfs, err := snapshotfs.NewDirFS(root, "snap-explore", ir.PlaneHostPersisted, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	hmacKey := []byte("explore-roundtrip-hmac")
	l := ledger.New(hmacKey)

	// 1. Root listing "/" works cleanly and is observed_raw_excerpt.
	rootAtom, err := snapshotfs.ObserveDirListing(l, sfs, "/", 0, 100)
	if err != nil {
		t.Fatalf("ObserveDirListing('/'): %v", err)
	}
	if rootAtom.Strength != ir.StrengthObservedRawExcerpt || len(rootAtom.CoverageGaps) != 0 {
		t.Fatalf("unexpected rootAtom: strength=%s gaps=%+v", rootAtom.Strength, rootAtom.CoverageGaps)
	}
	obsRoot, _ := rootAtom.FindFact("fs.dir.observed")
	if obsRoot.Value != true || obsRoot.Polarity != ir.TruthTrue {
		t.Fatalf("expected fs.dir.observed=true/TRUE, got %+v", obsRoot)
	}

	// 2. Pagination & truncation (including math.MaxInt overflow safety).
	page1, err := snapshotfs.ObserveDirListing(l, sfs, "/etc/nginx/conf.d", 0, 1)
	if err != nil {
		t.Fatalf("ObserveDirListing page1: %v", err)
	}
	if len(page1.CoverageGaps) != 1 || page1.CoverageGaps[0].Code != "DIR_LISTING_TRUNCATED" {
		t.Fatalf("expected DIR_LISTING_TRUNCATED gap, got %+v", page1.CoverageGaps)
	}
	pageMax, err := snapshotfs.ObserveDirListing(l, sfs, "/etc/nginx/conf.d", 1, math.MaxInt)
	if err != nil {
		t.Fatalf("ObserveDirListing math.MaxInt: %v", err)
	}
	retMax, _ := pageMax.FindFact("fs.dir.returned_entries")
	if retMax.Value != int64(1) {
		t.Fatalf("expected returned_entries=1 on offset=1/maxInt, got %+v", retMax)
	}

	// 3. Out-of-range offset on non-empty dir -> fs.dir.observed=false/UNKNOWN + DIR_LISTING_TRUNCATED.
	oobDir, err := snapshotfs.ObserveDirListing(l, sfs, "/etc/nginx/conf.d", 99, 10)
	if err != nil {
		t.Fatalf("ObserveDirListing OOB: %v", err)
	}
	oobFact, _ := oobDir.FindFact("fs.dir.observed")
	if oobFact.Value != false || oobFact.Polarity != ir.TruthUnknown {
		t.Fatalf("expected OOB dir observed=false/UNKNOWN, got %+v", oobFact)
	}
	if len(oobDir.CoverageGaps) != 1 || oobDir.CoverageGaps[0].Code != "DIR_LISTING_TRUNCATED" {
		t.Fatalf("expected DIR_LISTING_TRUNCATED on OOB offset, got %+v", oobDir.CoverageGaps)
	}

	// 4. Truly empty directory with offset==0 AND offset>0 -> fs.dir.observed=false/FALSE, 0 gaps.
	for _, off := range []int{0, 5} {
		emptyDir, err := snapshotfs.ObserveDirListing(l, sfs, "/empty_dir", off, 10)
		if err != nil {
			t.Fatalf("ObserveDirListing empty_dir offset=%d: %v", off, err)
		}
		f, _ := emptyDir.FindFact("fs.dir.observed")
		if f.Value != false || f.Polarity != ir.TruthFalse || len(emptyDir.CoverageGaps) != 0 {
			t.Fatalf("empty_dir offset=%d: expected false/FALSE & 0 gaps, got fact=%+v gaps=%+v", off, f, emptyDir.CoverageGaps)
		}
	}

	// 5. Missing dir error is sanitized (no host path leakage).
	if _, err := snapshotfs.ObserveDirListing(l, sfs, "/no/such/dir", 0, 10); err == nil {
		t.Fatal("expected missing dir error")
	} else if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Fatalf("ObserveDirListing leaked host path: %v", err)
	}

	// 6. ObserveGlob Windows-style KB match + zero-match + symlink exclusion.
	kbGlob, err := snapshotfs.ObserveGlob(l, sfs, "/Windows/servicing/Packages/*KB5137289*.mum", 10)
	if err != nil {
		t.Fatalf("ObserveGlob KB: %v", err)
	}
	kbMatched, _ := kbGlob.FindFact("fs.glob.matched")
	if kbMatched.Value != true || kbMatched.Polarity != ir.TruthTrue || len(kbGlob.CoverageGaps) != 0 {
		t.Fatalf("expected KB match true/TRUE with 0 gaps, got fact=%+v gaps=%+v", kbMatched, kbGlob.CoverageGaps)
	}
	zeroGlob, err := snapshotfs.ObserveGlob(l, sfs, "/Windows/servicing/Packages/*KB9999999*.mum", 10)
	if err != nil {
		t.Fatalf("ObserveGlob zero: %v", err)
	}
	zeroMatched, _ := zeroGlob.FindFact("fs.glob.matched")
	if zeroMatched.Value != false || zeroMatched.Polarity != ir.TruthFalse {
		t.Fatalf("expected zero match false/FALSE, got %+v", zeroMatched)
	}
	symGlob, err := snapshotfs.ObserveGlob(l, sfs, "/etc/nginx/linked_dir/*.conf", 10)
	if err != nil {
		t.Fatalf("ObserveGlob symlinked dir: %v", err)
	}
	symMatched, _ := symGlob.FindFact("fs.glob.matched")
	if symMatched.Value != false || symMatched.Polarity != ir.TruthFalse {
		t.Fatalf("expected symlinked dir glob to match 0 files, got %+v", symMatched)
	}

	// 7. Malformed trailing glob after nonexistent prefix MUST fail closed in BOTH DirFS.Glob and ObserveGlob.
	if _, err := sfs.Glob("/nonexistent/[bad"); err == nil {
		t.Fatal("expected DirFS.Glob('/nonexistent/[bad') to fail closed")
	}
	if _, err := snapshotfs.ObserveGlob(l, sfs, "/nonexistent/[bad", 10); err == nil {
		t.Fatal("expected ObserveGlob('/nonexistent/[bad') to fail closed")
	}

	// 8. Truncated scopes ("/", "/root", "/*", "/*/*", "/etc/*", "/etc/*/*", "/___") MUST produce
	// valid, non-double-dash, pairwise-distinct gap IDs so Gate 6 acknowledgments never collide.
	dRootTrunc, err := snapshotfs.ObserveDirListing(l, sfs, "/", 0, 1)
	if err != nil {
		t.Fatalf("ObserveDirListing('/', max=1): %v", err)
	}
	dSlashRootTrunc, err := snapshotfs.ObserveDirListing(l, sfs, "/root", 0, 1)
	if err != nil {
		t.Fatalf("ObserveDirListing('/root', max=1): %v", err)
	}
	gStar, err := snapshotfs.ObserveGlob(l, sfs, "/*", 1)
	if err != nil {
		t.Fatalf("ObserveGlob('/*'): %v", err)
	}
	gStar2, err := snapshotfs.ObserveGlob(l, sfs, "/*/*", 1)
	if err != nil {
		t.Fatalf("ObserveGlob('/*/*'): %v", err)
	}
	mustWrite("etc/alpha.conf", "a")
	mustWrite("etc/beta.conf", "b")
	gEtc1, err := snapshotfs.ObserveGlob(l, sfs, "/etc/*", 1)
	if err != nil {
		t.Fatalf("ObserveGlob('/etc/*'): %v", err)
	}
	gEtc2, err := snapshotfs.ObserveGlob(l, sfs, "/etc/*/*", 1)
	if err != nil {
		t.Fatalf("ObserveGlob('/etc/*/*'): %v", err)
	}
	dUnder, err := snapshotfs.ObserveDirListing(l, sfs, "/___", 0, 1)
	if err != nil {
		t.Fatalf("ObserveDirListing('/___'): %v", err)
	}
	gapIDs := []string{
		dRootTrunc.CoverageGaps[0].ID,
		dSlashRootTrunc.CoverageGaps[0].ID,
		gStar.CoverageGaps[0].ID,
		gStar2.CoverageGaps[0].ID,
		gEtc1.CoverageGaps[0].ID,
		gEtc2.CoverageGaps[0].ID,
		dUnder.CoverageGaps[0].ID,
	}
	seenGapIDs := make(map[string]bool, len(gapIDs))
	for _, gid := range gapIDs {
		if strings.Contains(gid, "--") {
			t.Errorf("gap ID %q must not contain empty token '--'", gid)
		}
		if seenGapIDs[gid] {
			t.Errorf("duplicate/colliding gap ID detected: %q (all=%v)", gid, gapIDs)
		}
		seenGapIDs[gid] = true
	}

	// 9. Verifier two-tier isolation: core.ai_assisted_finding ACCEPTED; REFUTED and static_config_intent REJECTED.
	reg, err := verifier.NewDefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	repAI := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "exp-ai-ok",
		ClaimType:        verifier.ClaimAIAssistedFinding,
		Verdict:          verifier.VerdictConfirmed,
		CitedEvidenceIDs: []string{kbGlob.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{kbGlob.ID}, FactKey: "fs.glob.matched"},
	}, reg)
	if !repAI.Accepted {
		t.Fatalf("expected ObserveGlob accepted for core.ai_assisted_finding, got %+v", repAI.Violations)
	}
	repRefuted := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "exp-refuted-reject",
		ClaimType:        verifier.ClaimBinaryArtifact,
		Verdict:          verifier.VerdictRefuted,
		CitedEvidenceIDs: []string{zeroGlob.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{zeroGlob.ID}, FactKey: "fs.glob.matched"},
	}, reg)
	if repRefuted.Accepted {
		t.Fatal("observed_raw_excerpt glob must NEVER pass closed-world REFUTED")
	}
	repStatic := verifier.Verify(l, verifier.ClaimBundle{
		ClaimID:          "exp-static-reject",
		ClaimType:        verifier.ClaimStaticConfigIntent,
		Verdict:          verifier.VerdictIntentOnly,
		CitedEvidenceIDs: []string{rootAtom.ID},
		Derivation:       verifier.Expr{Kind: verifier.ExprFactRef, EvidenceIDs: []string{rootAtom.ID}, FactKey: "fs.dir.observed"},
	}, reg)
	if repStatic.Accepted {
		t.Fatal("observed_raw_excerpt dir listing must NOT pass core.static_config_intent")
	}

	// 10. Ledger SaveJSONL / LoadJSONL digest & HMAC round-trip across non-empty and empty dir/glob atoms.
	jsonlPath := filepath.Join(t.TempDir(), "explore-ledger.jsonl")
	if err := l.SaveJSONL(jsonlPath); err != nil {
		t.Fatalf("SaveJSONL: %v", err)
	}
	reloaded, err := ledger.LoadJSONL(jsonlPath, hmacKey)
	if err != nil {
		t.Fatalf("LoadJSONL round-trip failed: %v", err)
	}
	if len(reloaded.List()) != len(l.List()) {
		t.Fatalf("reloaded atom count=%d, want %d", len(reloaded.List()), len(l.List()))
	}
}

func TestDirFSOpenReadOnlyAt(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "var", "lib", "etcd")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(sub, "db")
	payload := []byte("0123456789ABCDEFhello-bbolt-test")
	if err := os.WriteFile(dbFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "escape.bin")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(sub, "leaf_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "dir_link")); err != nil {
		t.Fatal(err)
	}

	sfs, err := snapshotfs.NewDirFS(root, "snap-rat", ir.PlaneHostPersisted, snapshotfs.Limits{MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	var rafs snapshotfs.ReaderAtFS = sfs

	// 1. Valid ReadAt and exact size.
	r, sz, cl, err := rafs.OpenReadOnlyAt("/var/lib/etcd/db")
	if err != nil {
		t.Fatalf("OpenReadOnlyAt valid file: %v", err)
	}
	defer cl.Close()
	if sz != int64(len(payload)) {
		t.Fatalf("size=%d, want %d", sz, len(payload))
	}
	buf := make([]byte, 16)
	n, err := r.ReadAt(buf, 16)
	if err != nil && err.Error() != "EOF" {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != 16 || string(buf) != "hello-bbolt-test" {
		t.Fatalf("ReadAt got n=%d %q", n, string(buf))
	}

	// 2. Refuse leaf symlink, intermediate symlink, traversal, NUL, backslash, directory.
	for _, bad := range []string{
		"/var/lib/etcd/leaf_link",
		"/dir_link/escape.bin",
		"/var/../../etc/passwd",
		"/var/lib/etcd/db\x00",
		"/var\\lib\\etcd\\db",
		"/var/lib/etcd",
	} {
		if _, _, cl2, err := rafs.OpenReadOnlyAt(bad); err == nil {
			cl2.Close()
			t.Fatalf("expected error for %q", bad)
		}
	}

	// 3. Missing file error hides host path.
	if _, _, _, err := rafs.OpenReadOnlyAt("/var/lib/etcd/nope"); err == nil {
		t.Fatal("expected error for missing file")
	} else if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), realRoot) {
		t.Fatalf("error leaked host path: %v", err)
	}

	// 4. MaxFiles quota enforcement (1st open succeeded above, 2nd succeeds, 3rd must fail).
	_, _, cl2, err := rafs.OpenReadOnlyAt("/var/lib/etcd/db")
	if err != nil {
		t.Fatalf("2nd OpenReadOnlyAt failed: %v", err)
	}
	cl2.Close()
	if _, _, cl3, err := rafs.OpenReadOnlyAt("/var/lib/etcd/db"); err == nil {
		cl3.Close()
		t.Fatal("expected MaxFiles quota failure on 3rd open")
	}
}

func TestRedactSecretLines(t *testing.T) {
	in := strings.Join([]string{
		"normal_key = normal_value",
		"proxy = https://admin:supersecret@internal.local/api",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"api_token = \"tok_live_123456\"",
		"root:$6$saltsalt$hashedpasswordvalue:19000:0:99999:7:::",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEpAIBAAKCAQEA0123456789abcdef",
		"-----END RSA PRIVATE KEY-----",
		"after_pem = ok",
		"-----BEGIN PRIVATE KEY-----",
		"UNTERMINATED_SECRET_BODY_LINE",
	}, "\n")

	got := snapshotfs.RedactSecretLines(in)
	for _, leak := range []string{
		"supersecret",
		"eyJhbGciOiJIUzI1NiJ9",
		"tok_live_123456",
		"hashedpasswordvalue",
		"MIIEpAIBAAKCAQEA0123456789abcdef",
		"UNTERMINATED_SECRET_BODY_LINE",
	} {
		if strings.Contains(got, leak) {
			t.Fatalf("RedactSecretLines leaked %q in:\n%s", leak, got)
		}
	}
	if !strings.Contains(got, "normal_key = normal_value") || !strings.Contains(got, "after_pem = ok") {
		t.Fatalf("RedactSecretLines unexpectedly stripped benign lines:\n%s", got)
	}
	if !strings.Contains(got, "[REDACTED-PRIVATE-KEY]") {
		t.Fatalf("expected [REDACTED-PRIVATE-KEY] marker in:\n%s", got)
	}
}
