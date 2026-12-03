package preview

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const page = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<title>  Jane Doe &amp;
 Portfolio </title>
<meta property="og:title" content="Jane Doe">
<meta property="og:description" content="Designer &amp; developer">
<meta property="og:image" content="https://example.com/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="description" content="Plain description">
<meta name="viewport" content="width=device-width">
<meta name="generator" content="Hugo">
<meta http-equiv="refresh" content="0;url=https://evil.example/">
<meta property="og:empty" content="">
<link rel="icon" href="/favicon.ico">
<link rel="Apple-Touch-Icon" href="https://cdn.example.com/a.png">
<link rel="stylesheet" href="/site.css">
<link rel="icon" href="javascript:alert(1)">
<script>var x = "<meta property='og:title' content='from script'>";</script>
</head>
<body><h1>Secret body text</h1><meta property="og:title" content="from body"></body></html>`

func TestParseKeepsHeadMetadataOnly(t *testing.T) {
	c := Parse(strings.NewReader(page))
	if c.Title != "Jane Doe & Portfolio" {
		t.Errorf("title %q", c.Title)
	}
	got := map[string]string{}
	for _, tg := range c.Tags {
		if _, dup := got[tg.Key]; dup {
			t.Errorf("duplicate %s (body or script tag read)", tg.Key)
		}
		got[tg.Key] = tg.Content
	}
	want := map[string]string{
		"og:title": "Jane Doe", "og:description": "Designer & developer", "og:image": "https://example.com/og.png",
		"twitter:card": "summary_large_image", "description": "Plain description",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"viewport", "generator", "refresh", "og:empty"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s should be dropped", k)
		}
	}
	if len(c.Links) != 2 || c.Links[0].Href != "/favicon.ico" || c.Links[1].Rel != "apple-touch-icon" {
		t.Errorf("links %+v", c.Links)
	}
	if c.Heading() != "Jane Doe" || c.Description() != "Designer & developer" {
		t.Errorf("heading %q description %q", c.Heading(), c.Description())
	}
}

func TestParseLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("<head><title>" + strings.Repeat("é", 2000) + "</title>")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, `<meta property="og:image" content="/%d.png">`, i)
	}
	b.WriteString(`<meta name="description" content="` + strings.Repeat("x", 5000) + `">`)
	c := Parse(strings.NewReader(b.String()))
	if len(c.Title) > maxValue || !strings.HasPrefix(c.Title, "é") {
		t.Errorf("title not clipped on a rune boundary: %d bytes", len(c.Title))
	}
	if len(c.Tags) != maxTags {
		t.Errorf("tags %d, want %d", len(c.Tags), maxTags)
	}
	// An unclosed title stops collecting instead of growing without bound.
	c = Parse(strings.NewReader("<head><title>" + strings.Repeat("a", 100000)))
	if len(c.Title) > maxValue {
		t.Errorf("unclosed title %d bytes", len(c.Title))
	}
}

func TestRenderEscapes(t *testing.T) {
	c := Card{Title: `</title><script>alert(1)</script>`,
		Tags:  []Tag{{Key: "og:description", Content: `"><script>alert(2)</script>`, Prop: true}},
		Links: []Link{{Rel: "icon", Href: "javascript:alert(3)"}}}
	var buf bytes.Buffer
	if err := Render(&buf, c); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>") || strings.Contains(out, "javascript:") {
		t.Fatalf("unescaped output:\n%s", out)
	}
	if !strings.Contains(out, `<meta property="og:description"`) || !strings.Contains(out, `name="robots" content="noindex"`) {
		t.Fatalf("missing tags:\n%s", out)
	}
}

func TestRenderRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, Parse(strings.NewReader(page))); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "Secret body text") {
		t.Fatal("body text leaked into the card")
	}
	again := Parse(strings.NewReader(out))
	if again.Heading() != "Jane Doe" || again.Description() != "Designer & developer" || len(again.Links) != 2 {
		t.Fatalf("card does not carry the metadata: %+v", again)
	}
}

func backend(hits *atomic.Int32, body func(w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body(w, r)
	})
}

func req(host, uri string) *http.Request {
	r := httptest.NewRequest("GET", "https://"+host+uri, nil)
	r.Header.Set("Cookie", "session=secret")
	r.Header.Set("Authorization", "Bearer secret")
	return r
}

func TestCacheFetchesCleanRequestOnce(t *testing.T) {
	var hits atomic.Int32
	var seen *http.Request
	next := backend(&hits, func(w http.ResponseWriter, r *http.Request) {
		seen = r
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
	})
	var c Cache
	res := c.Get(next, req("example.com", "/work?id=7"))
	if res.Image || res.Card.Heading() != "Jane Doe" {
		t.Fatalf("result %+v", res)
	}
	if seen.Host != "example.com" || seen.URL.RequestURI() != "/work?id=7" {
		t.Errorf("fetched %s %s", seen.Host, seen.URL.RequestURI())
	}
	if seen.Header.Get("Cookie") != "" || seen.Header.Get("Authorization") != "" {
		t.Error("visitor credentials forwarded to the backend")
	}
	if seen.Header.Get("User-Agent") != UserAgent {
		t.Errorf("UA %q", seen.Header.Get("User-Agent"))
	}
	c.Get(next, req("example.com", "/work?id=7"))
	if hits.Load() != 1 {
		t.Errorf("cached URL fetched %d times", hits.Load())
	}
	c.Get(next, req("other.example", "/work?id=7"))
	if hits.Load() != 2 {
		t.Error("cache must be per host")
	}
}

func TestCacheSharesInFlightFetch(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	next := backend(&hits, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, page)
	})
	var c Cache
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Get(next, req("example.com", "/")).Card.Heading() != "Jane Doe" {
				t.Error("waiter got no card")
			}
		}()
	}
	for hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	if hits.Load() != 1 {
		t.Errorf("%d backend fetches for one URL", hits.Load())
	}
}

func TestCacheCapsMissesPerMinute(t *testing.T) {
	var hits atomic.Int32
	next := backend(&hits, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, page)
	})
	var c Cache
	for i := 0; i < fetchesPerMin+20; i++ {
		c.Get(next, req("example.com", fmt.Sprintf("/?r=%d", i)))
	}
	if n := hits.Load(); n > fetchesPerMin {
		t.Errorf("%d backend fetches, cap %d", n, fetchesPerMin)
	}
	if c.Get(next, req("example.com", "/?r=0")).Card.Heading() != "Jane Doe" {
		t.Error("cached entry lost to the cap")
	}
}

func TestFetchKinds(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 64))
	cases := []struct {
		name   string
		h      http.HandlerFunc
		image  bool
		card   bool
		cached bool
	}{
		{"html", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, page) }, false, true, true},
		{"png sniffed", func(w http.ResponseWriter, r *http.Request) { w.Write(png) }, true, false, true},
		{"svg is not passed through", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/svg+xml")
			io.WriteString(w, "<svg><text>secret</text></svg>")
		}, false, false, true},
		{"json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"secret":1}`)
		}, false, false, true},
		{"404", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, false, false, false},
		{"gzip body", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			w.Write([]byte{0x1f, 0x8b})
		}, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, ok := fetch(tc.h, "example.com", "/x")
			if res.Image != tc.image || (res.Card.Heading() != "") != tc.card || ok != tc.cached {
				t.Errorf("got image=%v card=%q ok=%v", res.Image, res.Card.Heading(), ok)
			}
		})
	}
}

func TestFetchStopsKeepingAfterHead(t *testing.T) {
	big := page + strings.Repeat("<p>filler</p>", 100000)
	res, ok := fetch(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		for i := 0; i < len(big); i += 4096 {
			io.WriteString(w, big[i:min(i+4096, len(big))])
		}
	}), "example.com", "/")
	if !ok || res.Card.Heading() != "Jane Doe" {
		t.Fatalf("large page: %+v %v", res, ok)
	}
}
