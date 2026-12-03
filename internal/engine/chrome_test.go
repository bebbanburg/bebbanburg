package engine_test

import (
	"bufio"
	"context"
	"encoding/json"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/engine"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"golang.org/x/net/websocket"
)

// A minimal DevTools client: real Chrome runs the real challenge page against
// the engine, and Input.dispatchMouseEvent gives trusted pointer events.
// Set BEBBANBURG_CHROME to a Chrome, Chromium or Edge binary.
type devtools struct {
	t    *testing.T
	ws   *websocket.Conn
	mu   sync.Mutex
	next int
	wait map[int]chan reply
}

type reply struct{ result, err json.RawMessage }

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func startChrome(t *testing.T) *devtools {
	t.Helper()
	bin := os.Getenv("BEBBANBURG_CHROME")
	if bin == "" {
		t.Skip("no Chrome; set BEBBANBURG_CHROME")
	}
	// Not t.TempDir: Chrome's crash handler on Windows outlives the browser.
	profile, err := os.MkdirTemp("", "bebbanburg-chrome-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	mode := []string{"--headless", "--disable-gpu"}
	if os.Getenv("BEBBANBURG_RECORD_CLEAN") != "" {
		// The self-check fixture comes from a windowed Chrome on the real GPU,
		// placed off screen, so it carries no headless traits.
		mode = []string{"--window-position=-3000,-3000", "--no-first-run", "--no-default-browser-check"}
	}
	cmd := exec.CommandContext(ctx, bin, append(mode, "--no-sandbox", "--ignore-certificate-errors",
		"--remote-debugging-port=0", "--remote-allow-origins=*", "--window-size=1280,800", "--user-agent="+chromeUA, "--user-data-dir="+profile, "about:blank")...)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait(); os.RemoveAll(profile) })

	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		re := regexp.MustCompile(`DevTools listening on ws://([^/]+)/`)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				found <- m[1]
			}
		}
	}()
	var host string
	select {
	case host = <-found:
	case <-time.After(20 * time.Second):
		t.Fatal("Chrome did not start")
	}
	resp, err := http.Get("http://" + host + "/json/list")
	if err != nil {
		t.Fatal(err)
	}
	var targets []struct{ Type, WebSocketDebuggerURL string }
	json.NewDecoder(resp.Body).Decode(&targets)
	resp.Body.Close()
	for _, tg := range targets {
		if tg.Type != "page" {
			continue
		}
		ws, err := websocket.Dial(tg.WebSocketDebuggerURL, "", "http://localhost/")
		if err != nil {
			t.Fatal(err)
		}
		d := &devtools{t: t, ws: ws, wait: map[int]chan reply{}}
		go d.read()
		t.Cleanup(func() { ws.Close() })
		return d
	}
	t.Fatal("no page target")
	return nil
}

func (d *devtools) read() {
	for {
		var msg struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := websocket.JSON.Receive(d.ws, &msg); err != nil {
			return
		}
		if msg.ID == 0 {
			continue
		}
		d.mu.Lock()
		ch := d.wait[msg.ID]
		delete(d.wait, msg.ID)
		d.mu.Unlock()
		if ch != nil {
			ch <- reply{msg.Result, msg.Error}
		}
	}
}

func (d *devtools) call(method string, params any) json.RawMessage {
	d.t.Helper()
	d.mu.Lock()
	d.next++
	id := d.next
	ch := make(chan reply, 1)
	d.wait[id] = ch
	d.mu.Unlock()
	if err := websocket.JSON.Send(d.ws, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		d.t.Fatal(err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			d.t.Fatalf("%s: %s", method, r.err)
		}
		return r.result
	case <-time.After(30 * time.Second):
		d.t.Fatalf("%s: no reply", method)
		return nil
	}
}

// eval returns the JSON value of a page expression.
func (d *devtools) eval(expr string) json.RawMessage {
	d.t.Helper()
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	json.Unmarshal(d.call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}), &r)
	return r.Result.Value
}

func (d *devtools) until(what, expr string, limit time.Duration) json.RawMessage {
	d.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		if v := d.eval(expr); len(v) > 0 && string(v) != "null" && string(v) != "false" {
			return v
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (d *devtools) mouse(kind string, x, y float64, extra map[string]any) {
	p := map[string]any{"type": kind, "x": x, "y": y}
	for k, v := range extra {
		p[k] = v
	}
	d.call("Input.dispatchMouseEvent", p)
}

// humanPress moves along a curved, uneven path to an off-centre point on
// the element, pauses, and presses for a human length of time.
func (d *devtools) humanPress(selector string) {
	d.t.Helper()
	var r struct{ X, Y, W, H float64 }
	json.Unmarshal(d.eval(`(function(){var b=document.querySelector(`+jsString(selector)+`).getBoundingClientRect();return {X:b.left,Y:b.top,W:b.width,H:b.height}})()`), &r)
	if r.W == 0 {
		d.t.Fatalf("%s has no box", selector)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	tx, ty := r.X+r.W*0.37, r.Y+r.H*0.62
	sx, sy := tx-340, ty+260
	cx, cy := sx+120, ty+40 // control point bends the path
	steps := 34
	for i := 1; i <= steps; i++ {
		f := float64(i) / float64(steps)
		f = 1 - math.Pow(1-f, 2.2) // decelerate into the target
		x := (1-f)*(1-f)*sx + 2*(1-f)*f*cx + f*f*tx + rng.NormFloat64()*0.8
		y := (1-f)*(1-f)*sy + 2*(1-f)*f*cy + f*f*ty + rng.NormFloat64()*0.8
		d.mouse("mouseMoved", math.Round(x*100)/100, math.Round(y*100)/100, nil)
		time.Sleep(time.Duration(9+rng.IntN(14)) * time.Millisecond)
	}
	time.Sleep(180 * time.Millisecond)
	d.mouse("mousePressed", tx, ty, map[string]any{"button": "left", "clickCount": 1, "buttons": 1})
	time.Sleep(time.Duration(85+rng.IntN(40)) * time.Millisecond)
	d.mouse("mouseReleased", tx, ty, map[string]any{"button": "left", "clickCount": 1})
}

func jsString(s string) string { b, _ := json.Marshal(s); return string(b) }

// chromeHarness forces every visitor through the challenge and leaves only the
// checks under test scored: Chrome headless trips many page checks by design.
func chromeHarness(t *testing.T, extra map[string]string) *harness {
	h := newHarness(t)
	ctx := context.Background()
	for k, v := range map[string]string{"admit_on_fingerprint": "0", "pow_cost": "2000", "pow_range": "160"} {
		h.st.SetSetting(ctx, k, v)
	}
	for k, v := range extra {
		if err := h.st.SetSetting(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	keep := "'js-probe','js-probe-no-layout','js-incomplete','js-timing-impossible','js-too-fast'"
	if _, err := h.st.DB.Exec("UPDATE weights SET weight = 0 WHERE (code LIKE 'js-%' OR code LIKE 'verify-%' OR code LIKE 'ch-%') AND code NOT IN (" + keep + ")"); err != nil {
		t.Fatal(err)
	}
	h.st.Reload(ctx)
	h.eng.Apply(h.st.Rules())
	return h
}

// verifyEvents returns the reasons of every verify decision so far, oldest first.
func (h *harness) verifyEvents(atLeast int) []store.Event {
	h.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		evs, err := h.st.RecentEvents(context.Background(), store.EventFilter{Limit: 200})
		if err != nil {
			h.t.Fatal(err)
		}
		var out []store.Event
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Path == "/.bebbanburg/verify" {
				out = append(out, evs[i])
			}
		}
		if len(out) >= atLeast {
			return out
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%d verify events, want %d", len(out), atLeast)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func noneOf(t *testing.T, ev store.Event, codes ...string) {
	t.Helper()
	for _, c := range codes {
		if has(ev.Reasons, c) {
			t.Errorf("verify raised %s: %v", c, ev.Reasons)
		}
	}
}

// The page's own script, probe program and worker in real Chrome must satisfy
// the Go verifier: probe bound to the signals, every key present, timings
// consistent with the token's age.
func TestChallengePageInChrome(t *testing.T) {
	h := chromeHarness(t, nil)
	d := startChrome(t)
	d.call("Page.navigate", map[string]any{"url": h.url + "/portfolio?x=1"})
	ev := h.verifyEvents(1)[0]
	noneOf(t, ev, "js-probe", "js-probe-no-layout", "js-incomplete", "shadow:js-timing-impossible", "stale-script")
	// Chrome itself, undisturbed, must pass every consistency check in shadow.
	for _, r := range ev.Reasons {
		if strings.HasPrefix(r, "shadow:") {
			t.Errorf("clean Chrome raised %s: %v", r, ev.Reasons)
		}
	}
	if ev.Action != engine.Pass {
		t.Fatalf("verify: %s %v", ev.Action, ev.Reasons)
	}
	d.until("the page behind the check", `document.body && document.body.innerText.indexOf("hello from backend") >= 0`, 20*time.Second)
	if path := os.Getenv("BEBBANBURG_RECORD_CLEAN"); path != "" {
		os.WriteFile(path, cleanFixture(t, <-h.tap), 0o644)
	}
}

// cleanFixture keeps the signals of a recorded submission for the self check
// (internal/challenge/selfcheck.json), with the test machine's time zone
// replaced by Tokyo's (no DST, so the offsets hold all year) and headless
// Chrome's webdriver flag cleared.
func cleanFixture(t *testing.T, body []byte) []byte {
	var sub struct {
		S map[string]any `json:"s"`
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		t.Fatal(err)
	}
	s := sub.S
	s["tz"], s["tzo"], s["wd"] = "Asia/Tokyo", []int{-540, -540}, false
	for _, k := range []string{"w", "ifr"} {
		if m, ok := s[k].(map[string]any); ok {
			m["tz"], m["wd"] = "Asia/Tokyo", false
		}
	}
	if x, ok := s["x"].(map[string]any); ok {
		x["tzn"], x["tzd"] = -540, 0
	}
	out, _ := json.MarshalIndent(map[string]any{"s": s}, "", " ")
	return append(out, '\n')
}

func continueOffered(t *testing.T, d *devtools, h *harness) {
	t.Helper()
	d.call("Page.navigate", map[string]any{"url": h.url + "/portfolio?x=1"})
	d.until("the Continue button", `!!document.querySelector("#box button")`, 60*time.Second)
	if ev := h.verifyEvents(1)[0]; !has(ev.Reasons, "offer-continue") {
		t.Fatalf("first round: %v", ev.Reasons)
	}
	time.Sleep(400 * time.Millisecond) // a person reads the message first
}

// js-too-fast is made a soft 70 so the first round always ends at Continue.
var continueSettings = map[string]string{"min_solve_ms": "600000"}

func softTooFast(t *testing.T, h *harness) {
	if _, err := h.st.DB.Exec("UPDATE weights SET weight = 70 WHERE code = 'js-too-fast'"); err != nil {
		t.Fatal(err)
	}
	h.st.Reload(context.Background())
	h.eng.Apply(h.st.Rules())
}

func TestContinuePressInChrome(t *testing.T) {
	h := chromeHarness(t, continueSettings)
	softTooFast(t, h)
	d := startChrome(t)
	continueOffered(t, d, h)
	d.humanPress("#box button")
	evs := h.verifyEvents(2)
	ev := evs[1]
	noneOf(t, ev, "js-probe", "js-incomplete", "bh-no-activation", "bh-automated", "bh-suspicious")
	if ev.Action != engine.Pass || !has(ev.Reasons, "continue-click") {
		t.Fatalf("Continue round: %s %v", ev.Action, ev.Reasons)
	}
	d.until("the page behind the check", `document.body && document.body.innerText.indexOf("hello from backend") >= 0`, 20*time.Second)
}

// The page script shows the server's wording for the visitor's language.
func TestContinueInFrench(t *testing.T) {
	h := chromeHarness(t, continueSettings)
	softTooFast(t, h)
	d := startChrome(t)
	d.call("Network.enable", map[string]any{})
	d.call("Network.setExtraHTTPHeaders", map[string]any{"headers": map[string]string{"Accept-Language": "fr-FR,fr;q=0.9"}})
	continueOffered(t, d, h)
	d.until("French wording", `document.documentElement.lang === "fr" && document.querySelector("#box button").textContent === "Continuer" && document.getElementById("msg").textContent.indexOf("Encore une étape") === 0`, 5*time.Second)
}

// Enter on the focused button with no input before it: a trusted press, so
// it passes, but the trace says nothing came first.
func TestColdEnterInChrome(t *testing.T) {
	h := chromeHarness(t, continueSettings)
	softTooFast(t, h)
	d := startChrome(t)
	continueOffered(t, d, h)
	key := map[string]any{"key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13}
	down := map[string]any{"type": "keyDown", "text": "\r"}
	for k, v := range key {
		down[k] = v
	}
	d.call("Input.dispatchKeyEvent", down)
	time.Sleep(90 * time.Millisecond)
	key["type"] = "keyUp"
	d.call("Input.dispatchKeyEvent", key)
	ev := h.verifyEvents(2)[1]
	noneOf(t, ev, "bh-no-activation", "bh-automated", "bh-suspicious", "bh:idle_then_act")
	if ev.Action != engine.Pass || !has(ev.Reasons, "bh:cold_key") {
		t.Fatalf("cold Enter: %s %v", ev.Action, ev.Reasons)
	}
}

func TestScriptedContinueCaught(t *testing.T) {
	h := chromeHarness(t, continueSettings)
	softTooFast(t, h)
	d := startChrome(t)
	continueOffered(t, d, h)
	d.eval(`document.querySelector("#box button").click()`)
	ev := h.verifyEvents(2)[1]
	if ev.Action == engine.Pass || !has(ev.Reasons, "bh-automated") || !has(ev.Reasons, "bh:untrusted_activation") {
		t.Fatalf("scripted click: %s %v", ev.Action, ev.Reasons)
	}
	// Screen readers hear the failure once, from the alert region present since load.
	d.until("the failure in the alert region", `(function(){var a=document.getElementById("alert"),m=document.getElementById("msg");
		return a.textContent.indexOf("Reference: ") > 0 && a.textContent === m.textContent && m.getAttribute("aria-live") === "off"})()`, 10*time.Second)
	if h.eng.PenaltyCount() == 0 {
		return
	}
	var n int
	h.st.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE source = 'penalty'").Scan(&n)
	if n != 0 {
		t.Fatal("a behaviour verdict alone must not persist a ban")
	}
}

// What a Playwright-style session leaves in the page: an init script's global
// in every frame, a marker attribute, an agent's overlay, an emulated zone.
func TestAutomationTracesInChrome(t *testing.T) {
	h := chromeHarness(t, nil)
	d := startChrome(t)
	d.call("Page.enable", nil)
	d.call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `window.__pwInitScripts = {};
document.addEventListener("DOMContentLoaded", function () {
  document.documentElement.setAttribute("data-puppeteer-root", "1");
  var o = document.createElement("div");
  o.id = "claude-agent-glow-border";
  document.body.appendChild(o);
});`})
	d.call("Emulation.setTimezoneOverride", map[string]any{"timezoneId": "Pacific/Kiritimati"})
	d.call("Page.navigate", map[string]any{"url": h.url + "/portfolio?x=1"})
	ev := h.verifyEvents(1)[0]
	for _, want := range []string{"shadow:js-injected-globals", "ig:__pwInitScripts", "shadow:js-html-automation-attr",
		"shadow:js-agent-marks", "mark:cic_active", "shadow:js-tz-override"} {
		if !has(ev.Reasons, want) {
			t.Errorf("%s missing: %v", want, ev.Reasons)
		}
	}
	if ev.Action != engine.Pass {
		t.Fatalf("shadow codes must not change the verdict: %s %v", ev.Action, ev.Reasons)
	}
}

// A browser that drops cookies passes, gets the check again and would solve
// forever: the page must stop and say why.
func TestBlockedCookiesInChrome(t *testing.T) {
	h := chromeHarness(t, nil)
	h.before = func(r *http.Request) {
		if r.URL.Path == engine.VerifyPath {
			r.Header.Del("Cookie")
		}
	}
	d := startChrome(t)
	d.call("Page.navigate", map[string]any{"url": h.url + "/portfolio?x=1"})
	d.until("the cookie message", `document.body && document.body.innerText.indexOf("blocking cookies") >= 0`, 30*time.Second)
	if ev := h.verifyEvents(1)[0]; ev.Action != engine.Fail || !has(ev.Reasons, "no-cookies") {
		t.Fatalf("verify: %s %v", ev.Action, ev.Reasons)
	}
}
