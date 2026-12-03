package engine_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/ipset"
)

func TestExpressionPolicyRules(t *testing.T) {
	h := newHarness(t)
	dbExec(t, h, `INSERT INTO policy_rules (name, expr, action) VALUES
		('private', 'http.request.uri.path wildcard "/private-*" and ssl and http.user_agent contains "Firefox"', 'deny'),
		('office', 'ip.src in $office-net and http.request.method in {"GET" "HEAD"}', 'admit')`)
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/PRIVATE-notes", "")); resp.StatusCode != 403 || strings.Contains(body, "ab-token") {
		t.Fatalf("expression deny: %d", resp.StatusCode)
	}
	h.reasonEventually("rule:private")
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", "")); !strings.Contains(body, "ab-token") {
		t.Fatalf("rule matched outside its expression: %d", resp.StatusCode)
	}

	lo := ipset.FromAddr(netip.MustParseAddr("127.0.0.1")).Bytes()
	dbExec(t, h, `INSERT INTO feeds (name, kind, format, url) VALUES ('office-net', 'bot_ip', 'auto', 'https://example.invalid/office.txt')`)
	dbExec(t, h, `INSERT INTO ip_ranges (feed, lo, hi) VALUES ('office-net', ?, ?)`, lo, lo)
	h.reloadData()
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", "")); resp.StatusCode != 200 || body != "hello from backend" {
		t.Fatalf("$list admit: %d", resp.StatusCode)
	}
}

func TestRateRuleCountsPerKey(t *testing.T) {
	h := newHarness(t)
	dbExec(t, h, `INSERT INTO rate_rules (name, expr, keys, requests, period_seconds, action) VALUES
		('api', 'starts_with(http.request.uri.path, "/api/")', 'header:X-Api-Key', 3, 60, 'ratelimit')`)
	get := func(path, key string) *http.Response {
		r := browserReq("GET", h.url+path, "")
		r.Header.Set("X-Api-Key", key)
		resp, _ := do(t, h.client(true), r)
		return resp
	}
	for i := range 3 {
		if resp := get("/api/items", "a"); resp.StatusCode == 429 {
			t.Fatalf("request %d limited", i+1)
		}
	}
	resp := get("/api/items", "a")
	if resp.StatusCode != 429 {
		t.Fatalf("4th request with one key: %d", resp.StatusCode)
	}
	if ra, _ := strconv.Atoi(resp.Header.Get("Retry-After")); ra < 1 || ra > 60 {
		t.Fatalf("Retry-After %q", resp.Header.Get("Retry-After"))
	}
	h.reasonEventually("rate:api")
	if resp := get("/api/items", "b"); resp.StatusCode == 429 {
		t.Fatal("another key shares the count")
	}
	if resp := get("/about", "a"); resp.StatusCode == 429 {
		t.Fatal("a request the expression does not match was limited")
	}
}

func TestRateRuleDenyKeepsTimeout(t *testing.T) {
	h := newHarness(t)
	dbExec(t, h, `INSERT INTO rate_rules (name, requests, period_seconds, action, timeout_seconds) VALUES ('flood', 2, 1, 'deny', 600)`)
	codes := []int{}
	for range 4 {
		resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", ""))
		if strings.Contains(body, "ab-token") {
			resp.StatusCode = 0 // challenged, not denied
		}
		codes = append(codes, resp.StatusCode)
	}
	if codes[0] != 0 || codes[1] != 0 || codes[2] != 403 || codes[3] != 403 {
		t.Fatalf("codes %v", codes)
	}
	h.reasonEventually("rate:flood")
}

func TestRateRuleChallengeAndLog(t *testing.T) {
	h := newHarness(t)
	c := clearedClient(t, h)
	dbExec(t, h, `INSERT INTO rate_rules (name, expr, requests, period_seconds, action) VALUES
		('chk', 'http.request.uri.path eq "/limited"', 1, 60, 'challenge'),
		('watch', 'http.request.uri.path eq "/watched"', 1, 60, 'log')`)
	for range 3 {
		if resp, _ := do(t, c, browserReq("GET", h.url+"/limited", "")); resp.StatusCode != 200 {
			t.Fatalf("cleared client challenged by a challenge rule: %d", resp.StatusCode)
		}
	}
	do(t, h.client(true), browserReq("GET", h.url+"/limited", ""))
	if resp, body := do(t, h.client(true), browserReq("GET", h.url+"/limited", "")); resp.StatusCode != 403 || !strings.Contains(body, "ab-token") {
		t.Fatalf("over a challenge rule: %d", resp.StatusCode)
	}
	h.reasonEventually("rate:chk")

	setSettings(t, h, "log_admits", "1")
	do(t, c, browserReq("GET", h.url+"/watched", ""))
	if resp, _ := do(t, c, browserReq("GET", h.url+"/watched", "")); resp.StatusCode != 200 {
		t.Fatalf("log rule blocked: %d", resp.StatusCode)
	}
	h.reasonEventually("rate:watch")
}

func tokenRange(t *testing.T, tok string) uint32 {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(tok[:strings.LastIndexByte(tok, '.')])
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		M uint32 `json:"m"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.M == 0 {
		t.Fatalf("token %s: %v", raw, err)
	}
	return v.M
}

func failVerify(t *testing.T, h *harness, c *http.Client, tok string) {
	t.Helper()
	b, _ := json.Marshal(challenge.Submission{Token: tok, Counter: "123456789", Signals: cleanSignals()})
	if resp, _ := do(t, c, browserReq("POST", h.url+"/.bebbanburg/verify", string(b))); resp.StatusCode != 403 {
		t.Fatalf("wrong answer accepted: %d", resp.StatusCode)
	}
}

// pow_range 8 in the harness: a page with n extra bits offers 8<<n + 2<<n counters.
func TestPowHarderAfterFailures(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "challenge_bits_per", "0", "challenge_reissue_per_bit", "0", "challenge_surge_per_minute", "0")
	c := h.client(true)
	tok := h.getChallenge(c)
	if m := tokenRange(t, tok); m != 10 {
		t.Fatalf("base range %d", m)
	}
	failVerify(t, h, c, tok)
	if m := tokenRange(t, h.getChallenge(c)); m != 20 {
		t.Fatalf("after one failure: range %d, want one extra bit", m)
	}
	h.reasonEventually("pow-failures")
	failVerify(t, h, c, h.getChallenge(c))
	if m := tokenRange(t, h.getChallenge(c)); m != 40 {
		t.Fatalf("after two failures: range %d", m)
	}
	clearedClient(t, h)
	if m := tokenRange(t, h.getChallenge(h.client(true))); m != 10 {
		t.Fatalf("a pass must reset the client's difficulty: range %d", m)
	}
}

func TestPowHarderForUnsolvedPages(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "challenge_bits_per", "0", "challenge_reissue_per_bit", "2", "challenge_surge_per_minute", "0")
	var got []uint32
	for range 5 {
		got = append(got, tokenRange(t, h.getChallenge(h.client(true))))
	}
	if want := []uint32{10, 10, 20, 20, 40}; !equal(got, want) {
		t.Fatalf("ranges %v, want %v", got, want)
	}
	h.reasonEventually("pow-unsolved")
}

func TestPowSurgeAndMobileCap(t *testing.T) {
	h := newHarness(t)
	setSettings(t, h, "challenge_bits_per", "0", "challenge_reissue_per_bit", "0", "challenge_surge_per_minute", "2")
	var got []uint32
	for range 4 {
		got = append(got, tokenRange(t, h.getChallenge(h.client(true))))
	}
	if want := []uint32{10, 10, 20, 20}; !equal(got, want) {
		t.Fatalf("ranges %v, want %v", got, want)
	}
	h.reasonEventually("pow-surge")

	setSettings(t, h, "challenge_surge_per_minute", "0", "challenge_reissue_per_bit", "1", "challenge_extra_bits_max", "2")
	phone := func() uint32 {
		r := browserReq("GET", h.url+"/", "")
		r.Header.Set("User-Agent", "Mozilla/5.0 (Android 14; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0")
		_, body := do(t, h.client(true), r)
		m := tokRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no challenge for the phone")
		}
		return tokenRange(t, strings.ReplaceAll(m[1], "&#43;", "+"))
	}
	for range 3 {
		phone()
	}
	if m := phone(); m != 20 {
		t.Fatalf("phones get half the cap: range %d", m)
	}
}

func equal(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRuleAdminAPI(t *testing.T) {
	h := newHarness(t)
	code, body := h.admin("PUT", "/rate-rules/api", `{"expr": "http.host eq", "requests": 5, "period_seconds": 60, "action": "ratelimit"}`)
	if code != 400 || !strings.Contains(body, `rate_rules \"api\" expr`) {
		t.Fatalf("bad expression: %d %s", code, body)
	}
	if code, body := h.admin("PUT", "/rate-rules/api", `{"expr": "starts_with(http.request.uri.path, \"/api/\")", "keys": "ip,header:X-Api-Key", "requests": 5, "period_seconds": 60, "action": "ratelimit", "enabled": true}`); code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, body := h.admin("PUT", "/rate-rules/api", `{"requests": 7}`); code != 200 {
		t.Fatalf("update: %d %s", code, body)
	}
	if code, body := h.admin("PUT", "/rate-rules/api", `{"bogus": 1}`); code != 400 || !strings.Contains(body, "unknown field") {
		t.Fatalf("unknown field: %d %s", code, body)
	}
	if code, body := h.admin("PUT", "/rate-rules/api", `{"requests": 1.5}`); code != 400 {
		t.Fatalf("fractional count: %d %s", code, body)
	}
	if code, body := h.admin("PUT", "/rate-rules/api", `{"action": "explode"}`); code != 400 || !strings.Contains(body, "CHECK") {
		t.Fatalf("bad action: %d %s", code, body)
	}
	_, body = h.admin("GET", "/rate-rules", "")
	var rows []map[string]any
	json.Unmarshal([]byte(body), &rows)
	found := false
	for _, r := range rows {
		if r["name"] == "api" {
			found = r["requests"] == float64(7) && r["enabled"] == true && r["keys"] == "ip,header:X-Api-Key"
		}
	}
	if !found {
		t.Fatalf("rule not listed as written: %s", body)
	}
	if n := len(h.st.Rules().Rates); n != 1 {
		t.Fatalf("%d live rate rules", n)
	}

	if code, body := h.admin("PUT", "/policy-rules/admin", `{"expr": "http.request.uri.path wildcard \"/admin*\"", "action": "deny"}`); code != 200 {
		t.Fatalf("policy rule: %d %s", code, body)
	}
	if resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/admin", "")); resp.StatusCode != 403 {
		t.Fatalf("policy rule from the API not applied: %d", resp.StatusCode)
	}

	code, body = h.admin("POST", "/rules/check", `{"expr": "http.host eq \"a\" and http.uri eq \"/\""}`)
	if code != 400 || !strings.Contains(body, `"pos": 21`) {
		t.Fatalf("check error: %d %s", code, body)
	}
	code, body = h.admin("POST", "/rules/check", `{"expr": "http.request.uri.path wildcard \"/admin*\" and ip.src in {10.0.0.0/8}",
		"request": {"url": "https://example.com/admin/users", "ip": "10.1.2.3"}}`)
	if code != 200 || !strings.Contains(body, `"match": true`) || !strings.Contains(body, `"ip.src"`) {
		t.Fatalf("check with a request: %d %s", code, body)
	}
	if code, body := h.admin("GET", "/rules/fields", ""); code != 200 || !strings.Contains(body, "cf.client.bot") {
		t.Fatalf("fields: %d", code)
	}

	_, body = h.admin("GET", "/config/versions", "")
	var vs []struct {
		ID      int64
		Source  string
		Summary string
	}
	json.Unmarshal([]byte(body), &vs)
	if len(vs) < 3 || vs[0].Summary != "policy_rules +admin" || vs[0].Source != "edit" {
		t.Fatalf("versions: %s", body)
	}
	before := vs[0].ID
	for _, v := range vs {
		if strings.Contains(v.Summary, "rate_rules +api") {
			before = v.ID - 1
		}
	}
	if code, body := h.admin("GET", "/config/versions/"+strconv.FormatInt(vs[0].ID, 10)+"/diff", ""); code != 200 || !strings.Contains(body, `"table": "policy_rules"`) {
		t.Fatalf("diff: %d %s", code, body)
	}
	if code, body := h.admin("POST", "/config/versions/"+strconv.FormatInt(before, 10)+"/restore", ""); code != 200 {
		t.Fatalf("restore: %d %s", code, body)
	}
	if n := len(h.st.Rules().Rates); n != 0 {
		t.Fatalf("restore left %d rate rules live", n)
	}
	if _, b := do(t, h.client(true), browserReq("GET", h.url+"/admin", "")); !strings.Contains(b, "ab-token") {
		t.Fatal("the restored configuration still denies /admin")
	}
	if code, _ := h.admin("POST", "/config/versions/99999/restore", ""); code != 404 {
		t.Fatalf("unknown version: %d", code)
	}
	if code, _ := h.admin("DELETE", "/policy-rules/admin", ""); code != 404 {
		t.Fatalf("deleting a restored-away rule: %d", code)
	}
	if code, _ := h.admin("DELETE", "/policy-rules/go-get", ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, body := h.admin("GET", "/", ""); code != 200 || !strings.Contains(body, "Configuration history") || !strings.Contains(body, "restore of #") {
		t.Fatalf("dashboard history: %d", code)
	}
}
