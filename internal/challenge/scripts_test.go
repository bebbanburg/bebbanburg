package challenge

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// A submission names its token key first; pull that key out of a build's script.
func tokenKey(t *testing.T, js string) string {
	t.Helper()
	m := regexp.MustCompile(`\{(\w+):\w+,\w+:\w+\.counter`).FindStringSubmatch(js)
	if m == nil {
		t.Fatal("no submission literal in script")
	}
	return m[1]
}

func TestScriptsRotateDaily(t *testing.T) {
	now := time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC)
	s := NewScripts(make([]byte, 32))
	s.now = func() time.Time { return now }

	day1, err := s.Script()
	if err != nil {
		t.Fatal(err)
	}
	sent := []byte(`{"` + tokenKey(t, day1) + `":"tok"}`)
	if out, ok := s.Decode(sent); !ok || string(out) != `{"t":"tok"}` {
		t.Fatalf("today's submission: %s %v", out, ok)
	}

	now = now.Add(2 * time.Hour)
	day2, _ := s.Script()
	if day2 == day1 {
		t.Fatal("script did not rotate at midnight")
	}
	if _, ok := s.Decode(sent); !ok {
		t.Fatal("yesterday's script must still be accepted")
	}

	now = now.Add(24 * time.Hour)
	if _, ok := s.Decode(sent); ok {
		t.Fatal("a script two days old must be refused")
	}

	if _, ok := s.Decode([]byte(`{"t":"tok"}`)); ok {
		t.Fatal("plain names must be refused")
	}
}

func TestPlainScripts(t *testing.T) {
	s := NewScripts(nil)
	js, err := s.Script()
	if err != nil || strings.Contains(js, "ua_") || tokenKey(t, js) != "t" {
		t.Fatalf("plain script: %v", err)
	}
	if out, ok := s.Decode([]byte(`{"t":"tok","s":{"ua":"x"}}`)); !ok || string(out) != `{"s":{"ua":"x"},"t":"tok"}` {
		t.Fatalf("plain decode: %s", out)
	}
}
