package store

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/rulex"
)

func envOf(r *http.Request, asn int, cc string, inFeed func(string) bool) *rulex.Env {
	return &rulex.Env{Req: r, ASN: asn, Country: cc, IP: netip.MustParseAddr("192.0.2.1"),
		InList: func(name string, _ netip.Addr) bool { return inFeed(name) }}
}

func TestPolicyRuleMatch(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB.Exec(`UPDATE policy_rules SET enabled = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`INSERT INTO policy_rules (name, methods, path, header, asns, countries, action, weight) VALUES
		('api-json', 'post', '^/api/', 'Content-Type: ^application/json', '', '', 'score', 15),
		('no-lang', '', '', '!Accept-Language', '64496, 64497', 'de,fr', 'challenge', 0)`); err != nil {
		t.Fatal(err)
	}
	r, err := st.Reload(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*PolicyRule{}
	for i := range r.Policy {
		byName[r.Policy[i].Name] = &r.Policy[i]
	}
	if r.Policy[0].Name != "google-fetchers" {
		t.Errorf("priority order: first is %s", r.Policy[0].Name)
	}
	never := func(string) bool { return false }
	always := func(string) bool { return true }

	get := httptest.NewRequest("GET", "/repo.git/info/refs?service=git-upload-pack", nil)
	get.Header.Set("User-Agent", "git/2.47.1")
	if !byName["git-smart-http"].Match(envOf(get, 0, "", never)) {
		t.Error("git clone not matched")
	}
	get.Header.Set("User-Agent", "Mozilla/5.0")
	if byName["git-smart-http"].Match(envOf(get, 0, "", never)) {
		t.Error("git rule matched a browser UA")
	}
	gg := httptest.NewRequest("GET", "/pkg?go-get=1", nil)
	if !byName["go-get"].Match(envOf(gg, 0, "", never)) || byName["go-get"].Match(envOf(httptest.NewRequest("GET", "/pkg?go-get=10", nil), 0, "", never)) {
		t.Error("go-get query")
	}
	if byName["google-fetchers"].Match(envOf(get, 0, "", never)) || !byName["google-fetchers"].Match(envOf(get, 0, "", always)) {
		t.Error("ip_feed condition")
	}
	if byName["google-fetchers"].Match(envOf(httptest.NewRequest("POST", "/", nil), 0, "", always)) {
		t.Error("google-fetchers is GET/HEAD only")
	}

	post := httptest.NewRequest("POST", "/api/x", strings.NewReader("{}"))
	post.Header.Set("Content-Type", "application/json; charset=utf-8")
	if !byName["api-json"].Match(envOf(post, 0, "", never)) {
		t.Error("method (lower-case in the row), path and header regex")
	}
	post.Header.Set("Content-Type", "text/plain")
	if byName["api-json"].Match(envOf(post, 0, "", never)) {
		t.Error("header regex ignored")
	}

	bare := httptest.NewRequest("GET", "/", nil)
	if !byName["no-lang"].Match(envOf(bare, 64497, "fr", never)) {
		t.Error("absent header, ASN and country")
	}
	if byName["no-lang"].Match(envOf(bare, 64497, "us", never)) || byName["no-lang"].Match(envOf(bare, 1, "fr", never)) {
		t.Error("country or ASN ignored")
	}
	bare.Header.Set("Accept-Language", "fr")
	if byName["no-lang"].Match(envOf(bare, 64497, "fr", never)) {
		t.Error("!header matched a present header")
	}
}

func TestPolicyRuleBadRegex(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.DB.Exec(`INSERT INTO policy_rules (name, path, action) VALUES ('broken', '(', 'deny')`)
	if _, err := st.Reload(ctx); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("bad regex: %v", err)
	}
	if st.Rules() == nil {
		t.Fatal("a failed reload must keep the loaded rules")
	}
}

func TestPolicyRuleExpr(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB.Exec(`INSERT INTO policy_rules (name, methods, expr, action) VALUES
		('wp', 'GET', 'http.request.uri.path wildcard "/wp-*" and not ip.src in {192.0.2.0/24}', 'deny')`); err != nil {
		t.Fatal(err)
	}
	r, err := st.Reload(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var wp *PolicyRule
	for i := range r.Policy {
		if r.Policy[i].Name == "wp" {
			wp = &r.Policy[i]
		}
	}
	never := func(string) bool { return false }
	e := envOf(httptest.NewRequest("GET", "/wp-login.php", nil), 0, "", never)
	e.IP = netip.MustParseAddr("198.51.100.4")
	if !wp.Match(e) {
		t.Error("expression not applied")
	}
	e.IP = netip.MustParseAddr("192.0.2.4")
	if wp.Match(e) {
		t.Error("expression's exception ignored")
	}
	e = envOf(httptest.NewRequest("POST", "/wp-login.php", nil), 0, "", never)
	if wp.Match(e) {
		t.Error("columns and expression must both hold")
	}

	st.DB.Exec(`UPDATE policy_rules SET expr = 'http.request.uri.pth eq "/"' WHERE name = 'wp'`)
	if _, err := st.Reload(ctx); err == nil || !strings.Contains(err.Error(), `policy_rules "wp" expr: at 0: unknown field`) {
		t.Fatalf("bad expression: %v", err)
	}
}
