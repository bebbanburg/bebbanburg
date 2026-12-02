package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/store"
)

func selfCheckEngine(t *testing.T, scripts *challenge.Scripts, settings map[string]string) *Engine {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for k, v := range settings {
		if err := st.SetSetting(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	iss, _ := challenge.NewIssuer(make([]byte, 32), challenge.Config{})
	e := &Engine{Store: st, Iss: iss, Scripts: scripts, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.Apply(st.Rules())
	return e
}

// With the shipped defaults (PBKDF2 included) the recorded Chrome passes,
// through plain names and through a rotated script's.
func TestSelfCheckPasses(t *testing.T) {
	for name, sc := range map[string]*challenge.Scripts{"plain": nil, "rotated": challenge.NewScripts([]byte("install key"))} {
		if err := selfCheckEngine(t, sc, nil).SelfCheck(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Settings under which real pages cannot pass are caught: here tokens expire
// before a page can finish.
func TestSelfCheckCatchesBrokenSettings(t *testing.T) {
	err := selfCheckEngine(t, nil, map[string]string{"token_ttl_seconds": "1"}).SelfCheck()
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("got %v", err)
	}
}

// The check runs at start and again when the day, and so the script, turns
// over; a failure goes to the webhook.
func TestSelfCheckAlertsDaily(t *testing.T) {
	e := selfCheckEngine(t, nil, map[string]string{"token_ttl_seconds": "1", "alert_webhook": "https://hooks.example/x"})
	sent := make(chan string, 4)
	a := alerter{post: func(_ string, body []byte) {
		var m map[string]string
		json.Unmarshal(body, &m)
		sent <- m["text"]
	}}
	expect := func(when string, want bool) {
		t.Helper()
		select {
		case msg := <-sent:
			if !want {
				t.Fatalf("%s: unexpected alert %q", when, msg)
			}
			if !strings.Contains(msg, "self check failed") || !strings.Contains(msg, "expired") {
				t.Fatalf("%s: alert text %q", when, msg)
			}
		case <-time.After(500 * time.Millisecond):
			if want {
				t.Fatalf("%s: no alert", when)
			}
		}
	}
	day := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	a.selfCheck(e, day)
	expect("start", true)
	a.selfCheck(e, day.Add(2*time.Hour))
	expect("same day", false)
	a.selfCheck(e, day.Add(26*time.Hour))
	expect("next day", true)
}
