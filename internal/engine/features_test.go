package engine_test

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/ipset"
)

func setSettings(t *testing.T, h *harness, kv ...string) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i+1 < len(kv); i += 2 {
		if err := h.st.SetSetting(ctx, kv[i], kv[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
}

func dbExec(t *testing.T, h *harness, q string, args ...any) {
	t.Helper()
	if _, err := h.st.DB.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func drain(h *harness) {
	for {
		select {
		case <-h.seen:
		default:
			return
		}
	}
}

func TestClientIPHeadersReplaced(t *testing.T) {
	h := newHarness(t)
	dbExec(t, h, `INSERT INTO ip_rules (cidr, action) VALUES ('127.0.0.1','allow')`)
	r := browserReq("GET", h.url+"/", "")
	for _, k := range []string{"X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "X_Client_IP", "Fastly-Client-IP"} {
		r.Header.Set(k, "6.6.6.6")
	}
	r.Header.Set("Connection", "X-Real-IP") // would make the proxy drop ours as hop-by-hop
	if resp, _ := do(t, h.client(false), r); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got := <-h.seen
	if got.Get("X-Real-IP") != "127.0.0.1" {
		t.Errorf("X-Real-IP %q", got.Get("X-Real-IP"))
	}
	for k, v := range got {
		if strings.Contains(strings.Join(v, ","), "6.6.6.6") {
			t.Errorf("spoofed %s reached the backend", k)
		}
	}
}

func TestUnknownHostDenied(t *testing.T) {
	h := newHarness(t)
	h.eng.HostAllowed = func(host string) bool { return host == "127.0.0.1" }
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", "")); resp.StatusCode != 403 || !strings.Contains(body, "ab-token") {
		t.Fatalf("own host should get the challenge: %d", resp.StatusCode)
	}
	r := browserReq("GET", h.url+"/", "")
	r.Host = "intranet.internal"
	resp, body := do(t, h.client(false), r)
	if resp.StatusCode != 403 || strings.Contains(body, "ab-token") {
		t.Fatalf("other host: %d", resp.StatusCode)
	}
	h.reasonEventually("host-unknown")
}

func challengeWith(t *testing.T, h *harness, c *http.Client, r *http.Request) string {
	t.Helper()
	resp, body := do(t, c, r)
	m := tokRe.FindStringSubmatch(body)
	if resp.StatusCode != 403 || m == nil {
		t.Fatalf("expected the challenge: %d", resp.StatusCode)
	}
	return strings.ReplaceAll(m[1], "&#43;", "+")
}

func TestRefererRestoredAfterChallenge(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	first := browserReq("GET", h.url+"/portfolio?x=1", "")
	first.Header.Set("Referer", "https://www.google.com/search?q=jane")
	tok := challengeWith(t, h, c, first)
	if code, out := h.verify(c, tok, cleanSignals()); code != 200 {
		t.Fatalf("verify: %d %v", code, out)
	}
	drain(h)
	// location.replace from the challenge page: this site is the Referer.
	back := browserReq("GET", h.url+"/portfolio?x=1", "")
	back.Header.Set("Referer", h.url+"/portfolio?x=1")
	do(t, c, back)
	got := <-h.seen
	if got.Get("Referer") != "https://www.google.com/search?q=jane" {
		t.Fatalf("backend Referer %q", got.Get("Referer"))
	}
	if strings.Contains(got.Get("Cookie"), "__ab_clr") {
		t.Errorf("our cookies reached the backend: %q", got.Get("Cookie"))
	}
	next := browserReq("GET", h.url+"/about", "")
	next.Header.Set("Referer", h.url+"/portfolio?x=1")
	do(t, c, next)
	if got := <-h.seen; got.Get("Referer") != h.url+"/portfolio?x=1" {
		t.Fatalf("restored twice: %q", got.Get("Referer"))
	}
}

func TestCookielessPassDoesNotLoop(t *testing.T) {
	h := newHarness(t)
	tok := h.getChallenge(h.client(true))
	code, out := h.verify(h.client(true), tok, cleanSignals()) // a jar without the page's cookie
	if code != 403 || out["nc"] != true || out["ref"] == "" {
		t.Fatalf("cookieless pass: %d %v", code, out)
	}
	h.reasonEventually("no-cookies")
}

func TestPagesGzipped(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct {
		ae   string
		gzip bool
	}{{"gzip, deflate, br", true}, {"br;q=1, gzip;q=0.5", true}, {"identity", false}, {"gzip;q=0", false}} {
		r := browserReq("GET", h.url+"/", "")
		r.Header.Set("Accept-Encoding", tc.ae)
		resp, body := do(t, h.client(true), r)
		if gz := resp.Header.Get("Content-Encoding") == "gzip"; gz != tc.gzip || !strings.Contains(body, "ab-token") {
			t.Errorf("%q: gzip=%v, page ok=%v", tc.ae, gz, strings.Contains(body, "ab-token"))
		}
		if !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
			t.Errorf("%q: no Vary", tc.ae)
		}
	}
	dbExec(t, h, `INSERT INTO ua_rules (kind, match, pattern) VALUES ('deny','contains','Firefox/140')`)
	resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	if resp.StatusCode != 403 || resp.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(body, "reference") {
		t.Fatalf("block page: %d %q", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
}

func TestLegalLinksAndScriptTrap(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "imprint_url", "/impressum", "privacy_url", "https://example.com/privacy")
	r := browserReq("GET", h.url+"/", "")
	r.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	_, body := do(t, h.client(true), r)
	for _, want := range []string{`<a href="/impressum">Impressum</a>`, `<a href="https://example.com/privacy">Datenschutz</a>`,
		`<script type="text/x-trap"><a href="/archive/full-index/raw/">`} {
		if !strings.Contains(body, want) {
			t.Errorf("challenge page lacks %s", want)
		}
	}
	dbExec(t, h, `INSERT INTO ua_rules (kind, match, pattern) VALUES ('deny','contains','Firefox/140')`)
	_, body = do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	if !strings.Contains(body, `<a href="/impressum">Imprint</a>`) {
		t.Error("block page lacks the imprint link")
	}
	// A regex link extractor follows the hidden link; a browser never does.
	resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/archive/full-index/raw/", ""))
	if resp.StatusCode != 403 {
		t.Fatalf("script-hidden trap link: %d", resp.StatusCode)
	}
	h.reasonEventually("honeypot")
}

var refreshRe = regexp.MustCompile(`http-equiv="refresh" content="(\d+);url=([^"]+)"`)

func TestNoJSPass(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "learn_promote_after", "1")
	clearedClient(t, h) // the test client's fingerprint is now a known browser
	if _, body := do(t, h.client(true), browserReq("GET", h.url+"/work", "")); refreshRe.MatchString(body) {
		t.Fatal("no-JS pass offered while nojs_challenge is off")
	}
	setSettings(t, h, "nojs_challenge", "1", "nojs_wait_seconds", "1")

	c := h.client(true)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, body := do(t, c, browserReq("GET", h.url+"/work", ""))
	m := refreshRe.FindStringSubmatch(body)
	if resp.StatusCode != 403 || m == nil || m[1] != "1" {
		t.Fatalf("no meta refresh for a known browser: %d", resp.StatusCode)
	}
	pass := h.url + html.UnescapeString(m[2])
	cleared := func(resp *http.Response) bool {
		for _, ck := range resp.Cookies() {
			if ck.Name == challenge.CookieName && ck.Value != "" {
				return true
			}
		}
		return false
	}
	resp, _ = do(t, c, browserReq("GET", pass, ""))
	if resp.StatusCode != 303 || cleared(resp) {
		t.Fatalf("followed before the wait: %d cleared=%v", resp.StatusCode, cleared(resp))
	}
	time.Sleep(1100 * time.Millisecond)
	resp, _ = do(t, c, browserReq("GET", pass, ""))
	if resp.StatusCode != 303 || !cleared(resp) || resp.Header.Get("Location") != "/work" {
		t.Fatalf("after the wait: %d cleared=%v -> %s", resp.StatusCode, cleared(resp), resp.Header.Get("Location"))
	}
	if resp, body := do(t, c, browserReq("GET", h.url+"/work", "")); resp.StatusCode != 200 || body != "hello from backend" {
		t.Fatalf("with the no-JS clearance: %d", resp.StatusCode)
	}
	if resp, _ := do(t, h.client(true), browserReq("GET", pass, "")); cleared(resp) {
		t.Fatal("pass replayed")
	}
}

func TestNoJSPassNeedsKnownFingerprint(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "nojs_challenge", "1")
	if _, body := do(t, h.client(true), browserReq("GET", h.url+"/", "")); refreshRe.MatchString(body) {
		t.Fatal("no-JS pass offered to an unknown fingerprint")
	}
}

func TestPolicyRulesEndToEnd(t *testing.T) {
	h := newHarness(t)
	dbExec(t, h, `INSERT INTO policy_rules (name, path, action) VALUES ('block-admin', '^/admin', 'deny')`)
	dbExec(t, h, `INSERT INTO policy_rules (name, header, action, weight) VALUES ('odd-ref', 'Referer: evil\.example', 'score', 7)`)
	dbExec(t, h, `UPDATE policy_rules SET enabled = 1 WHERE name = 'git-smart-http'`)

	resp, body := do(t, h.client(true), browserReq("GET", h.url+"/admin/users", ""))
	if resp.StatusCode != 403 || strings.Contains(body, "ab-token") {
		t.Fatalf("deny rule: %d", resp.StatusCode)
	}
	h.reasonEventually("rule:block-admin")

	git, _ := http.NewRequest("GET", h.url+"/me/site.git/info/refs?service=git-upload-pack", nil)
	git.Header.Set("User-Agent", "git/2.47.1")
	if resp, body := do(t, h.client(true), git); resp.StatusCode != 200 || body != "hello from backend" {
		t.Fatalf("git clone: %d", resp.StatusCode)
	}

	r := browserReq("GET", h.url+"/", "")
	r.Header.Set("Referer", "https://evil.example/")
	do(t, h.client(true), r)
	h.reasonEventually("rule:odd-ref")
}

func TestPolicyChallengeOverridesFingerprintAdmit(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "learn_promote_after", "1")
	clearedClient(t, h)
	setSettings(t, h, "admit_on_fingerprint", "1")
	dbExec(t, h, `INSERT INTO policy_rules (name, path, action) VALUES ('always-check', '^/checkout', 'challenge')`)
	if resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/", "")); resp.StatusCode != 200 {
		t.Fatalf("known fingerprint not admitted: %d", resp.StatusCode)
	}
	if resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/checkout", "")); resp.StatusCode != 403 {
		t.Fatalf("challenge rule ignored: %d", resp.StatusCode)
	}
}

// Google Translate's proxy fetches from Google's published ranges.
func TestGoogleFetchersAdmitted(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "log_admits", "1")
	lo := ipset.FromAddr(netip.MustParseAddr("127.0.0.1")).Bytes()
	dbExec(t, h, `INSERT INTO ip_ranges (feed, lo, hi) VALUES ('ips-google-fetchers', ?, ?)`, lo, lo)
	h.reloadData()
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/page", "")); resp.StatusCode != 200 || body != "hello from backend" {
		t.Fatalf("Google fetcher range: %d", resp.StatusCode)
	}
	h.reasonEventually("rule:google-fetchers")
	if resp, _ := do(t, h.client(true), browserReq("POST", h.url+"/form", "x=1")); resp.StatusCode == 200 {
		t.Fatal("the rule is GET/HEAD only")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	h := newHarness(t)
	do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	w := httptest.NewRecorder()
	h.eng.AdminHandler("").ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(w.Body)
	for _, want := range []string{`bebbanburg_outcomes_total{outcome="challenge"} 1`, "# TYPE bebbanburg_penalty_box gauge", "bebbanburg_observe_mode 0"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("metrics lack %q:\n%s", want, b)
		}
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type %q", ct)
	}
}
