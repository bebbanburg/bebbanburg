package engine_test

import (
	"regexp"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/engine"
)

func TestClientErrorReported(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	for _, stage := range []string{"timeout", "<script>"} {
		resp, body := do(t, c, browserReq("POST", h.url+engine.ErrorPath, stage))
		if resp.StatusCode != 200 || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(body) {
			t.Fatalf("%s: %d %q", stage, resp.StatusCode, body)
		}
	}
	if n := h.eng.Counts()["client-error"]; n != 2 {
		t.Fatalf("client-error count %d", n)
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("a client error must not count towards a ban")
	}
}
