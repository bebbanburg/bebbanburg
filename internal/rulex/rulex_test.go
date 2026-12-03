package rulex

import (
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func env(t *testing.T, method, target string, hdr ...string) *Env {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	return &Env{Req: r, IP: netip.MustParseAddr("203.0.113.7"), ASN: 64500, Country: "DE", TLS: true,
		JA4: "t13d1516h2_8daaf6152771_02713d6af862", JA3: "773906b0efdefa24a7f2b8eb6985bf37",
		UAFamily: "gecko", UABrowser: "Firefox", UAOS: "Windows"}
}

func check(t *testing.T, e *Env, expr string, want bool) {
	t.Helper()
	x, err := Compile(expr)
	if err != nil {
		t.Fatalf("%s: %v", expr, err)
	}
	if got := x.Match(e); got != want {
		t.Errorf("%s = %v, want %v", expr, got, want)
	}
}

func TestOperators(t *testing.T) {
	e := env(t, "GET", "https://example.com:8443/Admin/login.PHP?a=1&b=two&a=3",
		"User-Agent", "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0",
		"Cookie", "session=abc; theme=dark",
		"X-Api-Key", "k1", "X-Api-Key", "k2")
	for _, c := range []struct {
		expr string
		want bool
	}{
		{`http.request.method eq "GET"`, true},
		{`http.request.method == "POST"`, false},
		{`http.request.method ne "POST"`, true},
		{`http.host eq "example.com"`, true},
		{`http.request.uri.path eq "/Admin/login.PHP"`, true},
		{`http.request.uri eq "/Admin/login.PHP?a=1&b=two&a=3"`, true},
		{`http.request.uri.query contains "b=two"`, true},
		{`http.request.uri.path.extension eq "php"`, true},
		{`http.request.full_uri eq "https://example.com:8443/Admin/login.PHP?a=1&b=two&a=3"`, true},
		{`http.user_agent contains "Firefox"`, true},
		{`http.user_agent contains "firefox"`, false},
		{`lower(http.user_agent) contains "firefox"`, true},
		{`upper(http.request.method) eq "GET"`, true},
		{`http.user_agent matches "Firefox/1[0-9]{2}"`, true},
		{`http.user_agent ~ "^curl/"`, false},
		{`http.request.uri.path wildcard "/admin/*"`, true},
		{`http.request.uri.path strict wildcard "/admin/*"`, false},
		{`http.request.uri.path strict wildcard "/Admin/*.PHP"`, true},
		{`http.request.uri.path in {"/" "/Admin/login.PHP"}`, true},
		{`http.request.uri.path in {"/", "/x"}`, false},
		{`http.cookie contains "theme=dark"`, true},
		{`http.request.cookies["session"][0] eq "abc"`, true},
		{`any(http.request.cookies["theme"][*] eq "light")`, false},
		{`http.request.uri.args["a"][1] eq "3"`, true},
		{`len(http.request.uri.args["a"]) eq 2`, true},
		{`any(http.request.uri.args.names[*] eq "b")`, true},
		{`http.request.headers["x-api-key"][0] eq "k1"`, true},
		{`any(http.request.headers["X-API-KEY"][*] eq "k2")`, true},
		{`all(http.request.headers["x-api-key"][*] eq "k1")`, false},
		{`all(starts_with(http.request.headers["x-api-key"][*], "k"))`, true},
		{`any(lower(http.request.headers.names[*]) eq "user-agent")`, true},
		{`http.request.headers.names[*] eq "cookie"`, true},
		{`len(http.user_agent) gt 20`, true},
		{`starts_with(http.request.uri.path, "/Admin")`, true},
		{`ends_with(http.request.uri.path, ".php")`, false},
		{`ip.src eq 203.0.113.7`, true},
		{`ip.src ne 203.0.113.7`, false},
		{`ip.src in {192.0.2.0/24 203.0.113.0/24}`, true},
		{`ip.src in {10.0.0.0/8}`, false},
		{`ip.src.asnum in {13335 64500..64510}`, true},
		{`ip.geoip.asnum eq 64500`, true},
		{`ip.src.asnum lt 64500`, false},
		{`ip.src.asnum ge 64500`, true},
		{`ip.src.country in {"DE" "FR"}`, true},
		{`ip.geoip.country ne "DE"`, false},
		{`ssl`, true},
		{`not ssl`, false},
		{`!ssl`, false},
		{`cf.bot_management.ja4 eq "t13d1516h2_8daaf6152771_02713d6af862"`, true},
		{`cf.bot_management.ja3_hash eq "773906b0efdefa24a7f2b8eb6985bf37"`, true},
		{`bebbanburg.ua.family eq "gecko" and bebbanburg.ua.os eq "Windows"`, true},
		{`bebbanburg.ua.mobile`, false},
		{`bebbanburg.cleared`, false},
		{`http.request.version eq "HTTP/1.1"`, true},
		{`url_decode(http.request.uri.query) contains "b=two"`, true},
	} {
		check(t, e, c.expr, c.want)
	}
}

func TestPrecedence(t *testing.T) {
	e := env(t, "GET", "/")
	tr, fa := `ssl`, `not ssl`
	for _, c := range []struct {
		expr string
		want bool
	}{
		{tr + " or " + fa + " and " + fa, true},         // or binds loosest
		{"(" + tr + " or " + fa + ") and " + fa, false}, // parentheses
		{"not " + tr + " or " + tr, true},               // not binds tightest
		{"not (" + tr + " or " + tr + ")", false},       //
		{tr + " xor " + tr, false},                      //
		{tr + " xor " + tr + " or " + tr, true},         // xor above or
		{tr + " ^^ " + fa + " && " + fa, true},          // and above xor
		{tr + " || " + fa, true},                        //
		{"not not " + tr, true},                         //
		{"((" + tr + "))", true},                        //
		{fa + " and " + fa + " or " + tr + " and " + tr, true},
	} {
		check(t, e, c.expr, c.want)
	}
}

func TestLists(t *testing.T) {
	e := env(t, "GET", "/")
	e.InList = func(name string, ip netip.Addr) bool {
		return name == "tor_exits" && ip == netip.MustParseAddr("203.0.113.7")
	}
	check(t, e, `ip.src in $ips-google-fetchers`, false)
	x, err := Compile(`ip.src in $tor_exits or ip.src in $other`)
	if err != nil {
		t.Fatal(err)
	}
	if !x.Match(e) {
		t.Error("list member not matched")
	}
	if got := x.Lists(); len(got) != 2 || got[0] != "tor_exits" {
		t.Errorf("lists %v", got)
	}
	e.IP = netip.MustParseAddr("198.51.100.1")
	if x.Match(e) {
		t.Error("non-member matched")
	}
	if x.Match(&Env{Req: e.Req, IP: e.IP}) {
		t.Error("no lists configured must not match")
	}
}

func TestIPv6AndMappedAddresses(t *testing.T) {
	e := env(t, "GET", "/")
	e.IP = netip.MustParseAddr("2001:db8::42")
	check(t, e, `ip.src in {2001:db8::/32}`, true)
	check(t, e, `ip.src in {fe80::/10 ::1}`, false)
	check(t, e, `ip.src eq 2001:db8::42`, true)
	e.IP = netip.MustParseAddr("::ffff:192.0.2.9")
	check(t, e, `ip.src in {192.0.2.0/24}`, true)
	check(t, e, `ip.src eq 192.0.2.9`, true)
	check(t, e, `ip.src in {::ffff:192.0.2.0/120}`, true)
}

func TestStrings(t *testing.T) {
	e := env(t, "GET", "/a*b", "User-Agent", `say "hi" \o/`)
	check(t, e, `http.user_agent contains "\"hi\""`, true)
	check(t, e, `http.user_agent contains "\\o/"`, true)
	check(t, e, `http.user_agent contains r"\o/"`, true)
	check(t, e, `http.user_agent contains r#""hi""#`, true)
	check(t, e, `http.user_agent matches "\"h\w\""`, true)
	check(t, e, `http.user_agent eq "\x73ay \"hi\" \\o/"`, true)
	check(t, e, `http.request.uri.path wildcard "/a\*b"`, true)
	check(t, e, `http.request.uri.path wildcard "/a\*"`, false)
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pat, s string
		fold   bool
		want   bool
	}{
		{"*", "", false, true},
		{"*", "anything", false, true},
		{"a*a", "a", false, false},
		{"a*a", "aa", false, true},
		{"*ab*b", "abb", false, true},
		{"*.example.com", "www.example.com", false, true},
		{"*.example.com", "example.com", false, false},
		{"/api/*/v*/users", "/api/x/v2/users", false, true},
		{"/api/*/v*/users", "/api/x/v2/user", false, false},
		{"ABC*", "abcdef", true, true},
		{"ABC*", "abcdef", false, false},
		{`\\*`, `\x`, false, true},
		{"exact", "exact", false, true},
		{"exact", "exactly", false, false},
	} {
		if got := compileGlob(c.pat, c.fold).match(c.s); got != c.want {
			t.Errorf("glob %q on %q (fold %v) = %v", c.pat, c.s, c.fold, got)
		}
	}
}

func TestVerifiedBotIsLazy(t *testing.T) {
	e := env(t, "GET", "/")
	calls := 0
	e.Bot = func() bool { calls++; return true }
	x, _ := Compile(`http.host eq "nope" and cf.client.bot`)
	x.Match(e)
	if calls != 0 {
		t.Error("bot verification ran although the rule had already failed")
	}
	check(t, e, `cf.client.bot`, true)
	check(t, e, `cf.bot_management.verified_bot`, true)
	if calls != 1 {
		t.Errorf("bot verification ran %d times, want once per request", calls)
	}
	if !x.Uses("cf.client.bot") || x.Uses("ip.src") {
		t.Error("Uses")
	}
}

// Rules as Cloudflare's documentation and dashboards write them.
func TestCloudflareExamples(t *testing.T) {
	for _, expr := range []string{
		`(http.request.uri.path eq "/xmlrpc.php")`,
		`(http.request.uri.path contains "/wp-login.php" and not ip.src in {192.0.2.0/24})`,
		`(ip.src.country in {"CN" "RU"} and not cf.client.bot)`,
		`(http.user_agent eq "" or http.user_agent contains "python-requests")`,
		`(http.request.uri.path matches "^/api/v[0-9]+/" and http.request.method in {"POST" "PUT" "DELETE"})`,
		`(any(lower(http.request.headers.names[*])[*] contains "x-forwarded"))`,
		`(ip.geoip.asnum in {14061 16509 24940} and not cf.bot_management.verified_bot)`,
		`(http.host wildcard "*.example.com" and ssl)`,
		`(http.request.full_uri strict wildcard "https://example.com/admin/*")`,
		`(not http.request.uri.path.extension in {"css" "js" "png" "jpg" "svg" "woff2"})`,
		`(raw.http.request.uri.path contains "%2e%2e")`,
		`(http.request.uri.args["debug"][0] eq "1")`,
		`(len(http.request.uri.query) gt 1024)`,
		// The README's examples.
		`http.request.uri.path eq "/wp-login.php" and not ip.src in {203.0.113.0/24}`,
		`http.request.method eq "POST" and http.request.uri.path wildcard "*/login*"`,
	} {
		if _, err := Compile(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	for _, c := range []struct {
		expr, msg string
	}{
		{``, "empty"},
		{`http.request.uri.pth eq "/"`, `unknown field "http.request.uri.pth"`},
		{`http.host eq 5`, "needs a string"},
		{`ip.src.asnum eq "5"`, "needs an integer"},
		{`url_decode("x") eq "x"`, "expected a field or function"},
		{`ip.src eq 10.0.0.0/8`, `use "in {...}"`},
		{`ip.src contains "1"`, "does not apply to an IP"},
		{`ip.src.asnum contains 5`, "does not apply to an integer"},
		{`http.host`, "not a condition"},
		{`http.host eq "a" and`, "expected a field"},
		{`(ssl`, `expected ")"`},
		{`ssl)`, `unexpected ")"`},
		{`http.host matches "("`, "bad regular expression"},
		{`http.host eq "a`, "unterminated string"},
		{`http.request.headers eq "a"`, "a map needs a key"},
		{`http.request.headers[0] eq "a"`, "cannot index"},
		{`http.host in $list`, "lists hold IP addresses"},
		{`http.host in {1 2}`, "cannot hold"},
		{`ip.src.asnum in {5..1}`, "bad range"},
		{`ssl in {"a"}`, "in cannot test"},
		{`ssl eq "a"`, "cannot compare"},
		{`nope(http.host)`, `unknown function "nope"`},
		{`len(ssl) eq 1`, "len takes"},
		{`any(http.host)`, "any takes"},
		{`http.host strict eq "a"`, `expected "wildcard"`},
		{`http.host eq "a" @`, `unexpected '@'`},
		{`ip.src eq 300.1.1.1`, "bad IP"},
		{strings.Repeat("(", 40) + "ssl" + strings.Repeat(")", 40), "nested too deeply"},
		{strings.Repeat("not ", 40) + "ssl", "nested too deeply"},
		{strings.Repeat("x", MaxLen+1), "longer than"},
	} {
		_, err := Compile(c.expr)
		var re *Error
		if err == nil || !errors.As(err, &re) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%.60s: got %v, want an error containing %q", c.expr, err, c.msg)
		}
	}
}

func TestErrorPosition(t *testing.T) {
	_, err := Compile(`http.host eq "a" and http.uri eq "/"`)
	var re *Error
	if !errors.As(err, &re) || re.Pos != 21 {
		t.Fatalf("got %v, want position 21", err)
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{`ssl`, `http.host eq "a" or not ip.src in {1.2.3.0/24 ::1}`,
		`any(lower(http.request.headers.names[*]) contains "x")`, `ip.src.asnum in {1..5 7}`,
		`http.request.uri.args["a"][0] wildcard "*x*"`, `r#"a"#`, `$x`, `fe80::1`} {
		f.Add(s)
	}
	e := &Env{Req: httptest.NewRequest("GET", "/x?a=1", nil), IP: netip.MustParseAddr("192.0.2.1")}
	f.Fuzz(func(t *testing.T, s string) {
		x, err := Compile(s)
		if err != nil {
			return
		}
		x.Match(e)
	})
}

func BenchmarkMatch(b *testing.B) {
	x, err := Compile(`(http.request.uri.path wildcard "/api/*" and http.request.method in {"POST" "PUT"}) or (ip.src in {10.0.0.0/8 192.0.2.0/24} and not ssl) or lower(http.user_agent) contains "python"`)
	if err != nil {
		b.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/index.html", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
	e := &Env{Req: r, IP: netip.MustParseAddr("203.0.113.7"), TLS: true}
	b.ReportAllocs()
	for b.Loop() {
		x.Match(e)
	}
}
