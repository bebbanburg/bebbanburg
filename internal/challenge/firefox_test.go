package challenge

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// servePage serves page over plain HTTP on 127.0.0.1 (a secure context) to the
// browser launch starts, and returns what the page posts to /out.
func servePage(t *testing.T, page string, launch func(ctx context.Context, url string) *exec.Cmd) string {
	t.Helper()
	out := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			select {
			case out <- string(b):
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := launch(ctx, srv.URL+"/")
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	select {
	case s := <-out:
		return s
	case <-time.After(90 * time.Second):
		t.Fatal("the browser posted nothing")
		return ""
	}
}

// pageInFirefox runs page in headless Firefox (no automation attached) with
// prefs in user.js. Set BEBBANBURG_FIREFOX to a Firefox binary.
func pageInFirefox(t *testing.T, page string, prefs map[string]string) string {
	t.Helper()
	bin := os.Getenv("BEBBANBURG_FIREFOX")
	if bin == "" {
		t.Skip("no Firefox; set BEBBANBURG_FIREFOX")
	}
	// Not t.TempDir: on Windows Firefox's database files stay locked a moment
	// after it exits.
	profile, err := os.MkdirTemp("", "bebbanburg-firefox-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(profile)
	var js strings.Builder
	for k, v := range prefs {
		js.WriteString(`user_pref("` + k + `", ` + v + ");\n")
	}
	os.WriteFile(filepath.Join(profile, "user.js"), []byte(js.String()), 0o644)
	return servePage(t, page, func(ctx context.Context, url string) *exec.Cmd {
		return exec.CommandContext(ctx, bin, "--headless", "--no-remote", "--profile", profile, url)
	})
}

// pageInChrome runs page in headless Chrome with extra flags. Set
// BEBBANBURG_CHROME to a Chrome, Chromium or Edge binary when none is on PATH.
func pageInChrome(t *testing.T, page string, flags ...string) string {
	t.Helper()
	bin := os.Getenv("BEBBANBURG_CHROME")
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if bin != "" {
			break
		}
		bin, _ = exec.LookPath(name)
	}
	if bin == "" {
		t.Skip("no Chrome; set BEBBANBURG_CHROME")
	}
	// Not t.TempDir: on Windows Chrome's crash handler outlives the browser and
	// holds a file in the profile.
	dir, err := os.MkdirTemp("", "bebbanburg-chrome-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	return servePage(t, page, func(ctx context.Context, url string) *exec.Cmd {
		args := append([]string{"--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--user-data-dir=" + dir}, flags...)
		return exec.CommandContext(ctx, bin, append(args, url)...)
	})
}

var browsers = map[string]func(*testing.T, string) string{
	"chrome":  func(t *testing.T, page string) string { return pageInChrome(t, page) },
	"firefox": func(t *testing.T, page string) string { return pageInFirefox(t, page, nil) },
}

const postOut = `<script>fetch("/out",{method:"POST",body:out.join(",")});</script>`

func TestProbeFirefox(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var page strings.Builder
	page.WriteString("<!DOCTYPE html><html><body><script>var out=[];</script>\n")
	var want []string
	for i := range 200 {
		tok, _ := is.Issue("b", "/")
		page.WriteString("<script>" + string(is.ProbeJS(tok)) + "out.push(String(__abp(" + bindArg(probeSignals(i)) + ")));</script>\n")
		want = append(want, is.ProbeAnswer(tok, probeSignals(i)))
	}
	page.WriteString(postOut + "</body></html>")
	for _, scale := range []string{"1", "1.25", "1.5"} {
		got := strings.Split(pageInFirefox(t, page.String(), map[string]string{"layout.css.devPixelsPerPx": `"` + scale + `"`}), ",")
		if len(got) != len(want) {
			t.Fatalf("scale %s: got %d results", scale, len(got))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("scale %s, probe %d: firefox %s, go %s", scale, i, got[i], want[i])
			}
		}
	}
}

// The cssText a real engine gives each token's declarations must be the one
// Go expects; Safari is not covered here, so the check ships in shadow.
func TestCSSProbeInBrowsers(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var page strings.Builder
	page.WriteString("<!DOCTYPE html><html><body><script>var out=[];</script>\n")
	var want []string
	for range 150 {
		tok, _ := is.Issue("b", "/")
		n, _ := is.tokenNonce(tok)
		_, w := is.cssProbe(n)
		want = append(want, w)
		page.WriteString("<script>" + string(is.ProbeJS(tok)) + "out.push(__abc());</script>\n")
	}
	page.WriteString(`<script>fetch("/out",{method:"POST",body:out.join("|")});</script></body></html>`)
	for name, run := range browsers {
		t.Run(name, func(t *testing.T) {
			got := strings.Split(run(t, page.String()), "|")
			if len(got) != len(want) {
				t.Fatalf("got %d results", len(got))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("token %d:\n%s got\n%s want", i, got[i], want[i])
				}
			}
		})
	}
}
