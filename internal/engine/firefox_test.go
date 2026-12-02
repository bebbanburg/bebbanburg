package engine_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/engine"
	"golang.org/x/net/websocket"
)

// A minimal WebDriver BiDi client: real Firefox runs the real challenge page
// against the engine. BiDi sets navigator.webdriver, which the harness does
// not score. Set BEBBANBURG_FIREFOX to a Firefox binary.
type bidi struct {
	t    *testing.T
	ws   *websocket.Conn
	mu   sync.Mutex
	next int
	wait map[int]chan reply
	ctx  string
}

func startFirefox(t *testing.T) *bidi {
	t.Helper()
	bin := os.Getenv("BEBBANBURG_FIREFOX")
	if bin == "" {
		t.Skip("no Firefox; set BEBBANBURG_FIREFOX")
	}
	profile, err := os.MkdirTemp("", "bebbanburg-firefox-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "--headless", "--no-remote", "--profile", profile,
		"--remote-debugging-port=0", "--remote-allow-origins=http://localhost", "--width=1280", "--height=800", "about:blank")
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait(); os.RemoveAll(profile) })
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		re := regexp.MustCompile(`WebDriver BiDi listening on (ws://\S+)`)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				found <- m[1]
			}
		}
	}()
	var url string
	select {
	case url = <-found:
	case <-time.After(30 * time.Second):
		t.Fatal("Firefox did not start")
	}
	ws, err := websocket.Dial(url+"/session", "", "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	b := &bidi{t: t, ws: ws, wait: map[int]chan reply{}}
	go b.read()
	t.Cleanup(func() { ws.Close() })
	b.call("session.new", map[string]any{"capabilities": map[string]any{"alwaysMatch": map[string]any{"acceptInsecureCerts": true}}})
	var tree struct {
		Contexts []struct{ Context string } `json:"contexts"`
	}
	json.Unmarshal(b.call("browsingContext.getTree", map[string]any{}), &tree)
	if len(tree.Contexts) == 0 {
		t.Fatal("no browsing context")
	}
	b.ctx = tree.Contexts[0].Context
	return b
}

func (b *bidi) read() {
	for {
		var msg struct {
			Type    string          `json:"type"`
			ID      int             `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   string          `json:"error"`
			Message string          `json:"message"`
		}
		if err := websocket.JSON.Receive(b.ws, &msg); err != nil {
			return
		}
		if msg.Type == "event" {
			continue
		}
		b.mu.Lock()
		ch := b.wait[msg.ID]
		delete(b.wait, msg.ID)
		b.mu.Unlock()
		if ch != nil {
			var e json.RawMessage
			if msg.Type == "error" {
				e, _ = json.Marshal(msg.Error + ": " + msg.Message)
			}
			ch <- reply{msg.Result, e}
		}
	}
}

func (b *bidi) call(method string, params any) json.RawMessage {
	b.t.Helper()
	b.mu.Lock()
	b.next++
	id := b.next
	ch := make(chan reply, 1)
	b.wait[id] = ch
	b.mu.Unlock()
	if err := websocket.JSON.Send(b.ws, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		b.t.Fatal(err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			b.t.Fatalf("%s: %s", method, r.err)
		}
		return r.result
	case <-time.After(30 * time.Second):
		b.t.Fatalf("%s: no reply", method)
		return nil
	}
}

func (b *bidi) navigate(url string) {
	b.call("browsingContext.navigate", map[string]any{"context": b.ctx, "url": url, "wait": "none"})
}

func (b *bidi) until(what, expr string, limit time.Duration) {
	b.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		var r struct {
			Result struct {
				Value any `json:"value"`
			} `json:"result"`
		}
		raw, _ := json.Marshal(map[string]any{"expression": expr, "target": map[string]any{"context": b.ctx}, "awaitPromise": false})
		var params map[string]any
		json.Unmarshal(raw, &params)
		json.Unmarshal(b.call("script.evaluate", params), &r)
		if v, ok := r.Result.Value.(bool); ok && v {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Firefox runs the page's script, worker and probe program; the verifier must
// pass it, and no check in shadow may fire on a real Gecko.
func TestChallengePageInFirefox(t *testing.T) {
	h := chromeHarness(t, nil)
	b := startFirefox(t)
	b.navigate(h.url + "/portfolio?x=1")
	ev := h.verifyEvents(1)[0]
	noneOf(t, ev, "js-probe", "js-probe-no-layout", "js-incomplete", "shadow:js-timing-impossible", "stale-script")
	for _, r := range ev.Reasons {
		if strings.HasPrefix(r, "shadow:") {
			t.Errorf("Firefox raised %s: %v", r, ev.Reasons)
		}
	}
	if ev.Action != engine.Pass {
		t.Fatalf("verify: %s %v", ev.Action, ev.Reasons)
	}
	b.until("the page behind the check", `!!document.body && document.body.innerText.indexOf("hello from backend") >= 0`, 30*time.Second)
}
