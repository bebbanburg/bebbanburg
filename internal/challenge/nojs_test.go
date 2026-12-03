package challenge

import (
	"strings"
	"testing"
	"time"
)

func TestNoJSToken(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute})
	tok := is.IssueNoJS("bind-a", "/work?x=1")
	if _, why := is.CheckNoJS(tok, "bind-a", time.Hour); why != "nojs-too-fast" {
		t.Fatalf("before the wait: %q", why)
	}
	if _, why := is.CheckNoJS(tok, "bind-b", 0); why != "binding-mismatch" {
		t.Fatalf("another client: %q", why)
	}
	if _, why := is.CheckNoJS(tok[:len(tok)-2]+"xx", "bind-a", 0); why != "nojs-bad-token" {
		t.Fatalf("tampered: %q", why)
	}
	other := is.IssueNoJS("bind-a", "/")
	if _, why := is.CheckNoJS(is.sign("clearance", other[:strings.LastIndexByte(other, '.')]), "bind-a", 0); why != "nojs-bad-token" {
		t.Fatalf("other purpose: %q", why)
	}
	if ret, why := is.CheckNoJS(tok, "bind-a", 0); why != "" || ret != "/work?x=1" {
		t.Fatalf("pass: %q %q", ret, why)
	}
	if _, why := is.CheckNoJS(tok, "bind-a", 0); why != "replayed" {
		t.Fatalf("second use: %q", why)
	}
	if ret, _ := is.CheckNoJS(is.IssueNoJS("bind-a", "https://evil.example/"), "bind-a", 0); ret != "/" {
		t.Fatalf("open redirect: %q", ret)
	}

	short, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Millisecond})
	old := short.IssueNoJS("bind-a", "/")
	time.Sleep(5 * time.Millisecond)
	if _, why := short.CheckNoJS(old, "bind-a", 0); why != "expired" {
		t.Fatalf("old token: %q", why)
	}
}
