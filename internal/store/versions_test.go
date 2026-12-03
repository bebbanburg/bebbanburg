package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.Warn = func(err error) { t.Errorf("warn: %v", err) }
	t.Cleanup(func() { st.Close() })
	return st
}

func versions(t *testing.T, st *Store) []Version {
	t.Helper()
	vs, err := st.Versions(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

func exec(t *testing.T, st *Store, q string, args ...any) {
	t.Helper()
	if _, err := st.DB.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func setting(t *testing.T, st *Store, key string) string {
	t.Helper()
	var v string
	if err := st.DB.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVersionsRecordChanges(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	vs := versions(t, st)
	if len(vs) != 1 || vs[0].Source != "initial" {
		t.Fatalf("fresh install: %+v", vs)
	}
	if _, err := st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	exec(t, st, "INSERT INTO events (ts, ip, method, host, path, action, score, reasons, ja4, h2, ua, observe) VALUES ('2026-01-01T00:00:00Z','192.0.2.1','GET','h','/','deny',0,'[]','','','',0)")
	exec(t, st, "UPDATE feeds SET last_attempt = '2026-01-01T00:00:00Z', last_count = 5")
	exec(t, st, "INSERT INTO ip_rules (cidr, action, source) VALUES ('198.51.100.9', 'deny', 'penalty')")
	if _, err := st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(versions(t, st)); n != 1 {
		t.Fatalf("reloads without a config change made %d versions", n)
	}

	if err := st.SetSetting(ctx, "deny_at", "120"); err != nil {
		t.Fatal(err)
	}
	vs = versions(t, st)
	if len(vs) != 2 || vs[0].Source != "edit" || vs[0].Summary != "settings ~deny_at" {
		t.Fatalf("setting edit: %+v", vs[0])
	}

	exec(t, st, "INSERT INTO policy_rules (name, path, action) VALUES ('block-admin', '^/admin', 'deny')")
	exec(t, st, "INSERT INTO ip_rules (cidr, action, note) VALUES ('203.0.113.0/24', 'allow', 'office')")
	if _, err := st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	vs = versions(t, st)
	if len(vs) != 3 || vs[0].Source != "change" || vs[0].Summary != "policy_rules +block-admin; ip_rules +203.0.113.0/24" {
		t.Fatalf("edit made outside: %+v", vs[0])
	}

	d, err := st.VersionDiff(ctx, vs[1].ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 || d[0].Table != "settings" || len(d[0].Changed) != 1 {
		t.Fatalf("diff: %+v", d)
	}
	f := d[0].Changed[0].Fields["value"]
	if d[0].Changed[0].Key != "deny_at" || f[1] != json.Number("120") && f[1] != "120" {
		t.Fatalf("changed field: %+v", d[0].Changed[0])
	}
	d, err = st.VersionDiff(ctx, vs[0].ID, vs[2].ID)
	if err != nil || len(d) != 3 {
		t.Fatalf("diff across two versions: %v %+v", err, d)
	}
	if _, err := st.VersionDiff(ctx, 9999, 0); !errors.Is(err, ErrNoVersion) {
		t.Fatalf("unknown version: %v", err)
	}
}

func TestRestoreVersion(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	initial := versions(t, st)[0].ID
	before := setting(t, st, "deny_at")

	if err := st.SetSetting(ctx, "deny_at", "150"); err != nil {
		t.Fatal(err)
	}
	exec(t, st, "INSERT INTO policy_rules (name, path, action) VALUES ('block-admin', '^/admin', 'deny')")
	exec(t, st, "UPDATE policy_rules SET enabled = 1 WHERE name = 'go-get'")
	exec(t, st, "INSERT INTO ip_rules (cidr, action) VALUES ('203.0.113.5', 'allow')")
	exec(t, st, "INSERT INTO ip_rules (cidr, action, source, expires) VALUES ('198.51.100.9', 'deny', 'penalty', ?)",
		time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	exec(t, st, "INSERT INTO settings (key, value) VALUES ('added_later', 'x')")
	exec(t, st, "DELETE FROM rate_rules WHERE name = 'login-guess'")
	exec(t, st, "INSERT INTO rate_rules (name, requests, period_seconds, action) VALUES ('flood', 100, 10, 'deny')")
	if _, err := st.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	r, err := st.RestoreVersion(ctx, initial)
	if err != nil {
		t.Fatal(err)
	}
	if setting(t, st, "deny_at") != before || r.Settings.DenyAt != st.Rules().Settings.DenyAt {
		t.Error("setting not restored or not live")
	}
	for _, p := range r.Policy {
		if p.Name == "block-admin" || p.Name == "go-get" {
			t.Errorf("policy %s still active", p.Name)
		}
	}
	var n int
	st.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE cidr = '203.0.113.5'").Scan(&n)
	if n != 0 {
		t.Error("manual IP rule added later kept")
	}
	st.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE cidr = '198.51.100.9'").Scan(&n)
	if n != 1 {
		t.Error("a ban is not configuration and must survive a restore")
	}
	if setting(t, st, "added_later") != "x" {
		t.Error("a setting the old version lacks must keep its value")
	}
	st.DB.QueryRow("SELECT COUNT(*) FROM rate_rules WHERE name IN ('login-guess', 'flood')").Scan(&n)
	if n != 1 || len(r.Rates) != 0 {
		t.Errorf("rate rules not restored: %d rows, %d enabled", n, len(r.Rates))
	}
	vs := versions(t, st)
	if vs[0].Source != "restore" || !strings.HasPrefix(vs[0].Summary, "restore of #1: ") {
		t.Fatalf("restore not recorded as a version: %+v", vs[0])
	}
	d, err := st.VersionDiff(ctx, vs[0].ID, initial)
	if err != nil || len(d) != 1 || d[0].Table != "settings" {
		t.Fatalf("restored config should equal the initial one but for the later setting: %v %+v", err, d)
	}

	// Restoring again what is already live still leaves a trace.
	if _, err := st.RestoreVersion(ctx, vs[0].ID); err != nil {
		t.Fatal(err)
	}
	if vs2 := versions(t, st); len(vs2) != len(vs)+1 || !strings.HasSuffix(vs2[0].Summary, "no changes") {
		t.Fatalf("idempotent restore: %+v", vs2[0])
	}
}

func TestRestoreRefusesBrokenVersion(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	raw, err := takeSnapshot(ctx, st.DB)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := decodeSnapshot(raw)
	snap["policy_rules"] = append(snap["policy_rules"], map[string]any{"name": "bad", "enabled": 1, "priority": 1,
		"methods": "", "path": "(", "query": "", "ua": "", "header": "", "asns": "", "countries": "", "ip_feed": "",
		"expr": "", "action": "deny", "weight": 0, "note": ""})
	b, _ := json.Marshal(snap)
	exec(t, st, "INSERT INTO config_versions (created, hash, source, summary, data) VALUES ('2026-01-01T00:00:00Z', 'x', 'change', '', ?)", gz(b))
	var id int64
	st.DB.QueryRow("SELECT MAX(id) FROM config_versions").Scan(&id)
	if err := st.SetSetting(ctx, "deny_at", "140"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RestoreVersion(ctx, id); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("broken version restored: %v", err)
	}
	if setting(t, st, "deny_at") != "140" {
		t.Fatal("a refused restore changed the database")
	}
	var n int
	st.DB.QueryRow("SELECT COUNT(*) FROM policy_rules WHERE name = 'bad'").Scan(&n)
	if n != 0 {
		t.Fatal("a refused restore left rows behind")
	}
}

func TestEditValidates(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	_, err := st.Edit(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO rate_rules (name, expr, requests, period_seconds, action) VALUES ('x', 'http.host eq', 1, 1, 'deny')`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), `rate_rules "x" expr`) {
		t.Fatalf("invalid rule accepted: %v", err)
	}
	if err := st.SetSetting(ctx, "challenge_fail_bits", "9"); err == nil {
		t.Fatal("out-of-range setting accepted")
	}
	if err := st.SetSetting(ctx, "no_such_setting", "1"); err == nil {
		t.Fatal("unknown setting accepted")
	}
	if len(versions(t, st)) != 1 {
		t.Fatal("refused edits recorded a version")
	}
}

func TestVersionsPruned(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	if err := st.SetSetting(ctx, "config_versions_keep", "3"); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := st.SetSetting(ctx, "deny_at", strings.Repeat("1", 3)+string(rune('0'+i))); err != nil {
			t.Fatal(err)
		}
	}
	if vs := versions(t, st); len(vs) != 3 || vs[0].Summary != "settings ~deny_at" {
		t.Fatalf("kept %d: %+v", len(vs), vs)
	}
}

func TestRateRulesLoad(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	exec(t, st, "UPDATE rate_rules SET enabled = 1")
	r, err := st.Reload(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rates) != 3 {
		t.Fatalf("%d seeded rate rules", len(r.Rates))
	}
	byName := map[string]RateRule{}
	for _, rr := range r.Rates {
		byName[rr.Name] = rr
	}
	if k := byName["api-per-key"].Keys; len(k) != 1 || k[0] != (RateKey{Kind: "header", Name: "Authorization"}) {
		t.Errorf("keys %+v", k)
	}
	if lg := byName["login-guess"]; lg.Period != time.Minute || lg.Timeout != 10*time.Minute || lg.Expr == nil {
		t.Errorf("login-guess %+v", lg)
	}
	for keys, want := range map[string]string{
		"ip, header:X-Api-Key, cookie:sid, query:q": "",
		"":           "",
		"ip:x":       "takes no name",
		"header":     "needs a name",
		"fingerprnt": "unknown key",
	} {
		_, err := ParseRateKeys(keys)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v", keys, err)
		}
	}
	exec(t, st, "UPDATE rate_rules SET keys = 'header' WHERE name = 'login-guess'")
	if _, err := st.Reload(ctx); err == nil || !strings.Contains(err.Error(), `rate_rules "login-guess" keys`) {
		t.Fatalf("bad keys: %v", err)
	}
}
