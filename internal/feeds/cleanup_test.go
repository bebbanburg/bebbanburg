package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONTar(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name, body string) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	add("gluetun-servers-main/pkg/servers/nordvpn.json", `{"servers":[{"hostname":"x.nordvpn.com","ips":["1.2.3.4","2001:db8::1"]}]}`)
	add("gluetun-servers-main/pkg/servers/private internet access.json", `{"servers":[{"ips":["5.6.7.8"]}]}`)
	add("gluetun-servers-main/README.json", `{"ips":["9.9.9.9"]}`)
	add("gluetun-servers-main/pkg/servers/notes.txt", `1.1.1.1`)
	tw.Close()

	res, err := parseJSONTar(Env{}, Feed{Param: "pkg/servers/"}, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Ranges {
		b, _ := r.MarshalText()
		got = append(got, string(b))
	}
	if strings.Join(got, " ") != "1.2.3.4/32 2001:db8::1/128 5.6.7.8/32" {
		t.Fatalf("got %v", got)
	}
	if _, err := parseJSONTar(Env{}, Feed{Param: "nothing/"}, buf.Bytes()); err == nil {
		t.Fatal("a tarball without matching files must fail")
	}
}

// A catalogue listing a verification URL that is already seeded must point its
// bot at the seeded feed instead of downloading the list a second time.
func TestCatalogueReusesSeededList(t *testing.T) {
	db := testStore(t, "http://unused")
	r := &Runner{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	const seeded = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"
	res := Result{
		Bots: []Bot{
			{ExtID: "google-crawler", Name: "google-crawler", Patterns: []string{"Googlebot"}, VerifyFeeds: []string{"cat-google"}},
			{ExtID: "other", Name: "other", Patterns: []string{"OtherBot"}, VerifyFeeds: []string{"cat-other"}},
		},
		BotFeeds: []Feed{
			{Name: "cat-google", Kind: "bot_ip", Format: "auto", URL: seeded, RefreshHours: 24},
			{Name: "cat-other", Kind: "bot_ip", Format: "auto", URL: "https://example.com/other.json", RefreshHours: 24},
		},
	}
	if _, err := r.write(context.Background(), Feed{Name: "cat", Kind: "bots"}, res); err != nil {
		t.Fatal(err)
	}
	var n int
	db.QueryRow("SELECT COUNT(*) FROM feeds WHERE url = ?", seeded).Scan(&n)
	if n != 1 {
		t.Fatalf("%d feeds download %s", n, seeded)
	}
	var verify string
	db.QueryRow("SELECT verify_feeds FROM bots WHERE feed = 'cat' AND ext_id = 'google-crawler'").Scan(&verify)
	if verify != "ips-googlebot" {
		t.Fatalf("google-crawler verifies against %q, want the seeded ips-googlebot", verify)
	}
	db.QueryRow("SELECT verify_feeds FROM bots WHERE feed = 'cat' AND ext_id = 'other'").Scan(&verify)
	if verify != "cat-other" {
		t.Fatalf("other verifies against %q", verify)
	}
	db.QueryRow("SELECT COUNT(*) FROM feeds WHERE name = 'cat-other'").Scan(&n)
	if n != 1 {
		t.Fatal("a new verification URL must still get its own feed")
	}
}

func TestBotPatternsMatchingBrowsersDropped(t *testing.T) {
	db := testStore(t, "http://unused")
	r := &Runner{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	res := r.dropBrowserMatches(context.Background(), Feed{Name: "x"}, Result{Bots: []Bot{
		{ExtID: "qq", Patterns: []string{`(?i)\b(?:MQQBrowser)\b`}},
		{ExtID: "wechat", Patterns: []string{`(?i)\b(?:MicroMessenger)\b`}},
		{ExtID: "iphone", Patterns: []string{"(?i)CPU iPhone OS 13_3_1"}},
		{ExtID: "mixed", Patterns: []string{"(?i)Mozilla", "(?i)AhrefsBot"}},
		{ExtID: "googlebot", Patterns: []string{"Googlebot"}, Negate: []string{"Mozilla"}},
		{ExtID: "broken", Patterns: []string{"(?<!x)"}},
	}})
	var kept []string
	for _, b := range res.Bots {
		kept = append(kept, b.ExtID+"="+strings.Join(b.Patterns, "|"))
	}
	if got := strings.Join(kept, " "); got != "mixed=(?i)AhrefsBot googlebot=Googlebot broken=(?<!x)" {
		t.Fatalf("kept %s", got)
	}
}

// An auto-discovered URL that turns out not to be a list is switched off, and
// the run still succeeds: a fresh install's first update must not exit with an error.
func TestUnreadableDiscoveredFeedDisabledQuietly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("<html>not a list</html>"))
	}))
	defer srv.Close()
	db := testStore(t, srv.URL)
	db.Exec("UPDATE settings SET value = 'direct' WHERE key = 'feeds_source'")
	if _, err := db.Exec(`INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, origin)
		VALUES ('cat-page', 'bot_ip', 'auto', ?, 1, 24, 'cat')`, srv.URL+"/page"); err != nil {
		t.Fatal(err)
	}
	r := &Runner{DB: db, Fetch: NewFetcher(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := r.Update(context.Background(), []string{"cat-page"}, true); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	var on int
	var why string
	db.QueryRow("SELECT enabled, last_error FROM feeds WHERE name = 'cat-page'").Scan(&on, &why)
	if on != 0 || why == "" {
		t.Fatalf("enabled=%d last_error=%q, want disabled with the reason kept", on, why)
	}
}
