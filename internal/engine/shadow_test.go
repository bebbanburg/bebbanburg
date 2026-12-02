package engine_test

import (
	"context"
	"testing"
)

// A hard check put in shadow passes the visitor and is logged, not scored.
func TestShadowWeightPasses(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.st.DB.Exec("UPDATE weights SET shadow = 1 WHERE code = 'js-webdriver'"); err != nil {
		t.Fatal(err)
	}
	h.st.Reload(ctx)
	h.eng.Apply(h.st.Rules())
	if h.st.Rules().W("js-webdriver") != 0 || h.st.Rules().Judge("js-webdriver") != -1 {
		t.Fatal("shadow flag not loaded")
	}
	c := h.client(true)
	sig := cleanSignals()
	sig.Webdriver = true
	if code, out := h.verify(c, h.getChallenge(c), sig); code != 200 {
		t.Fatalf("shadowed webdriver failed the check: %d %v", code, out)
	}
	if rs := h.lastReasons(1); !has(rs[0], "shadow:js-webdriver") || has(rs[0], "js-webdriver") {
		t.Fatalf("reasons: %v", rs)
	}
}
