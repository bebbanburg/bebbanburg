package challenge

import (
	"crypto/sha256"
	"strconv"
	"testing"
	"time"
)

// A full replay store must turn real visitors away with "busy", which carries
// no penalty, and leave their nonce unused for a later retry.
func TestFullReplayStoreIsBusy(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	tok, _ := is.Issue("b", "/")
	sub := Submission{Token: tok, Counter: solveTok(t, is, tok)}
	w := func(string) int { return 0 }

	exp := time.Now().Add(time.Minute)
	for i := range maxUsed {
		is.used[strconv.Itoa(i)] = exp
	}
	if r := is.Verify(sub, "b", "", UAView{}, w); r.Fatal != "busy" {
		t.Fatalf("full store: %+v", r)
	}
	is.used = map[string]time.Time{}
	if r := is.Verify(sub, "b", "", UAView{}, w); r.Fatal != "" || !r.OK {
		t.Fatalf("retry after the flood: %+v", r)
	}
	if r := is.Verify(sub, "b", "", UAView{}, w); r.Fatal != "replay" {
		t.Fatalf("second use: %+v", r)
	}
}

func solveTok(t *testing.T, is *Issuer, tok string) string {
	t.Helper()
	n, ok := is.tokenNonce(tok)
	if !ok {
		t.Fatal("bad token")
	}
	for c := 0; ; c++ {
		sum := sha256.Sum256([]byte(n + ":" + strconv.Itoa(c)))
		if LeadingZeroBits(sum[:]) >= 1 {
			return strconv.Itoa(c)
		}
	}
}
