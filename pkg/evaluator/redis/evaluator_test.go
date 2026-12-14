package redis_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wow220809/evproof/pkg/evaluator/redis"
	"github.com/wow220809/evproof/pkg/ir"
	"github.com/wow220809/evproof/pkg/ledger"
	"github.com/wow220809/evproof/pkg/logic"
	"github.com/wow220809/evproof/pkg/snapshotfs"
)

func mkRedisFS(t *testing.T, plane ir.Plane, files map[string]string) snapshotfs.SnapshotFS {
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
	sfs, err := snapshotfs.NewDirFS(root, "redis-unit", plane, snapshotfs.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return sfs
}

func TestRedisEvaluator_AuthStateMachineACLAndZeroSecretLeak(t *testing.T) {
	// 1. Mid-line '#' in ACL SHA-256 hash MUST NOT be treated as a comment, and NO secret or rename target may leak!
	sfs := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": `
user default on #abcdef0123456789SECRET_HASH_NEVER_LEAK ~* +@all
rename-command CONFIG "ULTRA_SECRET_RENAME_TOKEN"
rename-command SLAVEOF ""
rename-command REPLICAOF ""
enable-module-command no
`,
	})
	atom, err := redis.Evaluate(ledger.New(nil), sfs, redis.Options{})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	rawJSON, _ := json.Marshal(atom)
	s := string(rawJSON)
	if strings.Contains(s, "SECRET_HASH_NEVER_LEAK") || strings.Contains(s, "ULTRA_SECRET_RENAME_TOKEN") {
		t.Fatalf("secret leaked into EvidenceAtom: %s", s)
	}
	authF, _ := atom.FindFact("redis.auth.enabled")
	if authF.Value != true || authF.Polarity != ir.TruthTrue {
		t.Fatalf("expected auth enabled TRUE for #<hash>, got %+v", authF)
	}
	// CONFIG was renamed (not disabled), so dangerous_cmds.enabled MUST stay TRUE!
	cmdF, _ := atom.FindFact("redis.dangerous_cmds.enabled")
	if cmdF.Value != true || cmdF.Polarity != ir.TruthTrue {
		t.Fatalf("renamed (non-empty) CONFIG must keep dangerous_cmds.enabled TRUE, got %+v", cmdF)
	}
	// No explicit bind + protected-mode yes (default) + auth enabled -> Redis BYPASSES protected-mode -> remote_bind_exposed=TRUE!
	remF, _ := atom.FindFact("redis.remote_bind_exposed")
	if remF.Value != true || remF.Polarity != ir.TruthTrue {
		t.Fatalf("unset bind + protected-mode yes + auth enabled must yield remote_bind_exposed=TRUE, got %+v", remF)
	}

	// 2. aclfile overrides earlier requirepass (fresh default user in aclfile without password -> auth=FALSE!).
	sfsACLReset := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": `
requirepass "EXAMPLE_FAKE_PASS_1"
aclfile users.acl
`,
		"/etc/redis/users.acl": `user app on >EXAMPLE_FAKE_APP_PASS ~* +@read`,
	})
	atomACL, err := redis.Evaluate(ledger.New(nil), sfsACLReset, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	authACL, _ := atomACL.FindFact("redis.auth.enabled")
	if authACL.Value != false || authACL.Polarity != ir.TruthFalse {
		t.Fatalf("aclfile without default user password must reset earlier requirepass to auth=FALSE, got %+v", authACL)
	}

	// 3. Cumulative user default mutations: >pass + nopass -> FALSE; off + nopass -> TRUE; reset -> TRUE; resetpass -> TRUE.
	cases := []struct {
		name     string
		conf     string
		wantAuth bool
	}{
		{"pass_then_nopass", "user default on >EXAMPLE_PASS nopass\n", false},
		{"off_with_nopass", "user default off nopass\n", true},
		{"reset_disables_default", "user default reset\n", true},
		{"resetpass_clears_nopass", "user default on resetpass\n", true},
		{"aclfile_empty_unsets", "requirepass EXAMPLE_PASS\naclfile users.acl\naclfile \"\"\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{"/etc/redis/redis.conf": tc.conf})
			a, err := redis.Evaluate(ledger.New(nil), fs, redis.Options{})
			if err != nil {
				t.Fatal(err)
			}
			f, _ := a.FindFact("redis.auth.enabled")
			if f.Value != tc.wantAuth {
				t.Fatalf("%s: auth.enabled=%v, want %v", tc.name, f.Value, tc.wantAuth)
			}
		})
	}
}

func TestRedisEvaluator_ConflictsSyntaxGapsBindAndCycles(t *testing.T) {
	// 1. Explicit bind 0.0.0.0 + missing aclfile: auth.enabled degrades to UNKNOWN,
	//    but Lift(remote_bind_exposed) MUST STAY TRUE (not falsely degraded)!
	sfsExp := mkRedisFS(t, ir.PlaneContainerMerged, map[string]string{
		"/etc/redis/redis.conf": "bind 0.0.0.0\naclfile /etc/redis/missing.acl\n",
	})
	aExp, err := redis.Evaluate(ledger.New(nil), sfsExp, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tv, _ := logic.Lift(aExp, "redis.auth.enabled"); tv != ir.TruthUnknown {
		t.Fatalf("expected auth.enabled lifted to UNKNOWN, got %s", tv)
	}
	if tv, _ := logic.Lift(aExp, "redis.remote_bind_exposed"); tv != ir.TruthTrue {
		t.Fatalf("explicit bind 0.0.0.0 must stay TRUE even with missing aclfile, got %s", tv)
	}

	// 2. aclfile + inline user conflict -> unk-redis-acl-conflict + auth=UNKNOWN.
	sfsConf := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "aclfile users.acl\nuser default on >EXAMPLE_PASS\n",
		"/etc/redis/users.acl":  "user default off\n",
	})
	aConf, err := redis.Evaluate(ledger.New(nil), sfsConf, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tv, _ := logic.Lift(aConf, "redis.auth.enabled"); tv != ir.TruthUnknown {
		t.Fatalf("expected aclfile+inline user conflict to lift auth to UNKNOWN, got %s", tv)
	}

	// 3. Malformed quoted requirepass emits secret-safe SYNTAX_ERROR (never leaks secret!) + missing literal include emits MISSING_INCLUDE.
	sfsBad := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "requirepass \"UNTERMINATED_SUPER_SECRET_999\ninclude /etc/redis/does-not-exist.conf\nbind 127.0.0.1\nbind \"\"\nprotected-mode yes\n",
	})
	aBad, err := redis.Evaluate(ledger.New(nil), sfsBad, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(aBad)
	if strings.Contains(string(blob), "UNTERMINATED_SUPER_SECRET_999") {
		t.Fatalf("malformed requirepass leaked secret into gap/atom: %s", string(blob))
	}
	hasSyntax, hasMissingInc := false, false
	for _, g := range aBad.CoverageGaps {
		if g.Code == "SYNTAX_ERROR" {
			hasSyntax = true
		}
		if g.Code == "MISSING_INCLUDE" {
			hasMissingInc = true
		}
	}
	if !hasSyntax || !hasMissingInc {
		t.Fatalf("expected SYNTAX_ERROR and MISSING_INCLUDE gaps, got %+v", aBad.CoverageGaps)
	}
	// Malformed requirepass must fail closed: auth.enabled AND dependent remote_bind_exposed degrade to UNKNOWN!
	if tv, _ := logic.Lift(aBad, "redis.auth.enabled"); tv != ir.TruthUnknown {
		t.Fatalf("malformed requirepass must degrade auth.enabled to UNKNOWN, got %s", tv)
	}
	if tv, _ := logic.Lift(aBad, "redis.remote_bind_exposed"); tv != ir.TruthUnknown {
		t.Fatalf("malformed requirepass + bind \"\" + protected-mode yes must degrade remote_bind_exposed to UNKNOWN, got %s", tv)
	}

	// Clean bind "" reset (without malformed requirepass) + protected-mode yes + no auth -> remote_bind_exposed=FALSE!
	sfsReset := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "bind 127.0.0.1\nbind \"\"\nprotected-mode yes\n",
	})
	aReset, err := redis.Evaluate(ledger.New(nil), sfsReset, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	remReset, _ := aReset.FindFact("redis.remote_bind_exposed")
	if remReset.Value != false || remReset.Polarity != ir.TruthFalse {
		t.Fatalf("bind \"\" reset + protected-mode yes + no auth should yield remote_bind_exposed=FALSE, got %+v", remReset)
	}

	// 4. Include cycle detected cleanly + enable-module-command no disables MODULE.
	sfsCyc := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "include a.conf\nrename-command CONFIG \"\"\nrename-command SLAVEOF \"\"\nrename-command REPLICAOF \"\"\nenable-module-command no\n",
		"/etc/redis/a.conf":     "include redis.conf\n",
	})
	aCyc, err := redis.Evaluate(ledger.New(nil), sfsCyc, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cmdDis, _ := aCyc.FindFact("redis.dangerous_cmds.enabled")
	if cmdDis.Value != false || cmdDis.Polarity != ir.TruthFalse {
		t.Fatalf("expected enable-module-command no + renamed 3 cmds to disable dangerous_cmds, got %+v", cmdDis)
	}
	foundCycle := false
	for _, g := range aCyc.CoverageGaps {
		if g.Code == "INCLUDE_CYCLE" {
			foundCycle = true
		}
	}
	if !foundCycle {
		t.Fatalf("expected INCLUDE_CYCLE gap, got %+v", aCyc.CoverageGaps)
	}
}

func TestRedisEvaluator_CodeReviewRegressions(t *testing.T) {
	// 1. Explicit "user default on ~* +@all" WITHOUT "nopass" starts from disabled+nopass=false -> auth.enabled MUST be TRUE!
	sfsNoNopass := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "aclfile users.acl\n",
		"/etc/redis/users.acl":  "user default on ~* +@all\n",
	})
	aNoNopass, err := redis.Evaluate(ledger.New(nil), sfsNoNopass, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	af, _ := aNoNopass.FindFact("redis.auth.enabled")
	if af.Value != true || af.Polarity != ir.TruthTrue {
		t.Fatalf("explicit 'user default on ~* +@all' without nopass must require auth (TRUE), got %+v", af)
	}

	// 2. Username "default" is case-sensitive per acl.c ("user Default off" does NOT affect "default").
	sfsCase := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "user Default off\n",
	})
	aCase, err := redis.Evaluate(ledger.New(nil), sfsCase, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	afCase, _ := aCase.FindFact("redis.auth.enabled")
	if afCase.Value != false || afCase.Polarity != ir.TruthFalse {
		t.Fatalf("'user Default off' must not disable lowercase 'default', got %+v", afCase)
	}

	// 3. Syntax error inside aclfile must degrade auth.enabled to UNKNOWN (never fail open to FALSE).
	sfsACLSyn := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "aclfile users.acl\n",
		"/etc/redis/users.acl":  "user default on \"unterminated\n",
	})
	aACLSyn, err := redis.Evaluate(ledger.New(nil), sfsACLSyn, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tv, _ := logic.Lift(aACLSyn, "redis.auth.enabled"); tv != ir.TruthUnknown {
		t.Fatalf("syntax error in aclfile must degrade auth.enabled to UNKNOWN, got %s", tv)
	}

	// 4. Escapes (\x41, \xZZ literal 'x', single quotes, mid-token quotes) + multi-file glob LWW + custom Options.
	sfsEsc := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/opt/redis/custom.conf": `
include conf.d/*.conf
requirepass "\x41\xZZ"
protected-mode no
`,
		"/opt/redis/conf.d/01.conf": "bind 127.0.0.1\n",
		"/opt/redis/conf.d/02.conf": "bind '198.51.100.10'\n",
	})
	aEsc, err := redis.Evaluate(ledger.New(nil), sfsEsc, redis.Options{
		MainConfig: "/opt/redis/custom.conf",
		BaseDir:    "/opt/redis",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := aEsc.FindFact("redis.config.complete"); f.Value != true {
		t.Fatalf("expected valid escapes and multi-file glob to parse cleanly, got gaps=%+v", aEsc.CoverageGaps)
	}
	if f, _ := aEsc.FindFact("redis.bind.loopback_only"); f.Value != false {
		t.Fatalf("expected 02.conf LWW bind 198.51.100.10 to win over 01.conf, got %+v", f)
	}
	if f, _ := aEsc.FindFact("redis.protected_mode"); f.Value != false || f.Polarity != ir.TruthFalse {
		t.Fatalf("expected protected-mode no -> FALSE, got %+v", f)
	}

	// 5. Invalid protected-mode value, bad arities, INVALID_INCLUDE, nil writer/sfs, missing main config.
	sfsArity := mkRedisFS(t, ir.PlaneHostPersisted, map[string]string{
		"/etc/redis/redis.conf": "bind\nprotected-mode maybe\ninclude a b\nrequirepass\nrename-command CONFIG\nenable-module-command\n",
	})
	aArity, err := redis.Evaluate(ledger.New(nil), sfsArity, redis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := aArity.FindFact("redis.protected_mode"); f.Polarity != ir.TruthUnknown {
		t.Fatalf("invalid protected-mode value must yield UNKNOWN, got %+v", f)
	}
	if f, _ := aArity.FindFact("redis.config.complete"); f.Value != false {
		t.Fatal("bad arities must set redis.config.complete=false")
	}
	if _, err := redis.Evaluate(nil, sfsArity, redis.Options{}); err == nil {
		t.Fatal("expected nil writer to fail")
	}
	if _, err := redis.Evaluate(ledger.New(nil), nil, redis.Options{}); err == nil {
		t.Fatal("expected nil snapshotfs to fail")
	}
	if _, err := redis.Evaluate(ledger.New(nil), sfsArity, redis.Options{MainConfig: "/etc/redis/nope.conf"}); err == nil {
		t.Fatal("expected missing main config to fail")
	}
}
