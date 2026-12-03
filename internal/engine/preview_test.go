package engine_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/preview"
)

const sitePage = `<!doctype html><html><head>
<title>Jane Doe</title>
<meta property="og:title" content="Jane Doe, designer">
<meta property="og:description" content="Selected work 2020-2026">
<meta property="og:image" content="/og.png">
</head><body><article>Private case study text</article></body></html>`

var pngBytes = []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 64))

// sharp-search falls back to these when a site refuses its Safari fetch.
const (
	slackUA    = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"
	iMessageUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0"
)

type backendLog struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (b *backendLog) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.reqs = append(b.reqs, r.Clone(context.Background()))
		b.mu.Unlock()
		switch r.URL.Path {
		case "/og.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(pngBytes)
		case "/api/data":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"private":true}`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, sitePage)
		}
	})
}

func (b *backendLog) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.reqs)
}

func (b *backendLog) last() *http.Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.reqs) == 0 {
		return nil
	}
	return b.reqs[len(b.reqs)-1]
}

func previewHarness(t *testing.T) (*harness, *backendLog) {
	h := newHarness(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.st.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// As in the Arcjet catalogue: slack-crawler (allowed by override) and
	// imessage-preview (category preview), neither verifiable.
	for _, b := range []struct{ id, cats, pat string }{
		{"slack-crawler", "slack", "Slackbot"},
		{"imessage-preview", "apple,preview,social", `facebookexternalhit/1\.1 Facebot Twitterbot/1\.0`},
	} {
		var bid int64
		if err := h.st.DB.QueryRow(`INSERT INTO bots (feed, ext_id, name, categories) VALUES ('arcjet-bots',?,?,?) RETURNING id`, b.id, b.id, b.cats).Scan(&bid); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO bot_patterns (bot_id, pattern) VALUES (?,?)`, bid, b.pat)
	}
	h.reloadData()
	bl := &backendLog{}
	h.eng.Next = bl.handler()
	return h, bl
}

func botGet(t *testing.T, h *harness, method, path, ua string) (*http.Response, string) {
	t.Helper()
	r, _ := http.NewRequest(method, h.url+path, nil)
	r.Header.Set("User-Agent", ua)
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Cookie", "session=visitor-secret")
	return do(t, h.client(true), r)
}

func TestPreviewCardForUnverifiablePreviewBots(t *testing.T) {
	h, bl := previewHarness(t)
	if s := h.st.Rules().Settings; s.UnverifiedBotRPM != 0 || !s.PreviewCards {
		t.Fatalf("defaults: unverified_bot_rpm=%d preview_cards=%v", s.UnverifiedBotRPM, s.PreviewCards)
	}
	for _, ua := range []string{slackUA, iMessageUA} {
		resp, body := botGet(t, h, "GET", "/work/case-study?ref=x", ua)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", ua[:20], resp.StatusCode)
		}
		if strings.Contains(body, "Private case study text") {
			t.Fatalf("%s: page body leaked:\n%s", ua[:20], body)
		}
		for _, want := range []string{`<meta property="og:title" content="Jane Doe, designer">`, `<meta property="og:image" content="/og.png">`, "<title>Jane Doe</title>", "<h1>Jane Doe, designer</h1>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: card lacks %s:\n%s", ua[:20], want, body)
			}
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("card Cache-Control %q", cc)
		}
		h.reasonEventually("preview-card")
	}
	// Both UAs asked for the same URL: one backend fetch, made without the
	// visitor's cookies.
	if n := bl.count(); n != 1 {
		t.Errorf("%d backend fetches, want 1", n)
	}
	if r := bl.last(); r.Header.Get("Cookie") != "" || r.Header.Get("User-Agent") != preview.UserAgent || r.URL.RequestURI() != "/work/case-study?ref=x" {
		t.Errorf("backend fetch: uri=%s cookie=%q ua=%q", r.URL.RequestURI(), r.Header.Get("Cookie"), r.Header.Get("User-Agent"))
	}

	// og:image is fetched with the same UA: images pass through untouched.
	h.st.SetSetting(context.Background(), "log_admits", "1")
	h.st.Reload(context.Background())
	resp, body := botGet(t, h, "GET", "/og.png", slackUA)
	if resp.StatusCode != 200 || body != string(pngBytes) {
		t.Fatalf("og:image: status %d, %d bytes", resp.StatusCode, len(body))
	}
	h.reasonEventually("preview-image")

	// Anything else that isn't HTML gets an empty card, never the data.
	resp, body = botGet(t, h, "GET", "/api/data", slackUA)
	if resp.StatusCode != 200 || strings.Contains(body, "private") {
		t.Fatalf("json for a claimed bot: %d %s", resp.StatusCode, body)
	}

	resp, body = botGet(t, h, "HEAD", "/", slackUA)
	if resp.StatusCode != 200 || body != "" {
		t.Errorf("HEAD: %d %q", resp.StatusCode, body)
	}
	if resp, _ := botGet(t, h, "POST", "/contact", slackUA); resp.StatusCode == 200 {
		t.Error("claimed bot POST admitted")
	}
}

func TestPreviewCardNotForBrowsers(t *testing.T) {
	h, bl := previewHarness(t)
	resp, body := do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	if resp.StatusCode != 403 || !strings.Contains(body, "ab-token") {
		t.Fatalf("browser should get the challenge: %d", resp.StatusCode)
	}
	if bl.count() != 0 {
		t.Error("a browser's challenge fetched preview metadata")
	}
}

func TestPreviewCardsOff(t *testing.T) {
	h, bl := previewHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "preview_cards", "0")
	h.st.Reload(ctx)
	resp, body := botGet(t, h, "GET", "/", slackUA)
	if resp.StatusCode == 200 || strings.Contains(body, "og:title") {
		t.Fatalf("preview_cards=0 still served a card: %d", resp.StatusCode)
	}
	if bl.count() != 0 {
		t.Error("backend fetched with preview cards off")
	}
}

func TestUnverifiedBudgetStillAdmits(t *testing.T) {
	h, _ := previewHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "unverified_bot_rpm", "60")
	h.st.Reload(ctx)
	resp, body := botGet(t, h, "GET", "/", slackUA)
	if resp.StatusCode != 200 || !strings.Contains(body, "Private case study text") {
		t.Fatalf("operator opted back into full access: %d", resp.StatusCode)
	}
}
