package challenge

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func powIssuer(t *testing.T, cost, n int) *Issuer {
	t.Helper()
	is, err := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, PowCost: cost, PowRange: n})
	if err != nil {
		t.Fatal(err)
	}
	return is
}

func claimsOf(t *testing.T, tok string) token {
	t.Helper()
	raw, _ := base64.RawURLEncoding.DecodeString(tok[:strings.LastIndexByte(tok, '.')])
	var c token
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

var noWeights = func(string) int { return 0 }

// The key is PBKDF2-HMAC-SHA-256 of the big-endian counter, salted with the
// 16 nonce bytes: what WebCrypto deriveBits gives the page.
func TestPuzzleMatchesPBKDF2(t *testing.T) {
	is := powIssuer(t, 100, 8)
	for range 20 {
		tok, _ := is.Issue("b", "/")
		c := claimsOf(t, tok)
		salt, _ := base64.RawURLEncoding.DecodeString(c.Nonce)
		if len(salt) != 16 || c.Cost != 100 || c.Max != 10 || c.Diff != 1+fallbackExtraBits {
			t.Fatalf("token %+v", c)
		}
		ctr, key, ok := Solve(tok)
		if !ok {
			t.Fatal("unsolved")
		}
		n, _ := strconv.Atoi(ctr)
		var pw [4]byte
		binary.BigEndian.PutUint32(pw[:], uint32(n))
		want, _ := pbkdf2.Key(sha256.New, string(pw[:]), salt, 100, 32)
		if got, _ := base64.RawURLEncoding.DecodeString(key); string(got) != string(want) {
			t.Fatal("key is not PBKDF2(counter, nonce)")
		}
	}
}

func TestPBKDF2Verify(t *testing.T) {
	is := powIssuer(t, 100, 8)
	try := func(edit func(tok string, s *Submission)) Result {
		tok, _ := is.Issue("b", "/")
		c, k, _ := Solve(tok)
		s := Submission{Token: tok, Counter: c, Key: k}
		edit(tok, &s)
		return is.Verify(s, "b", "", UAView{}, noWeights)
	}
	if r := try(func(string, *Submission) {}); r.Fatal != "" || slices.Contains(r.Reasons, "js-pow-fallback") {
		t.Fatalf("solved: %+v", r)
	}
	flip := func(k string) string {
		b, _ := base64.RawURLEncoding.DecodeString(k)
		b[31] ^= 1
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for name, edit := range map[string]func(tok string, s *Submission){
		"second half wrong": func(_ string, s *Submission) { s.Key = flip(s.Key) },
		"short key":         func(_ string, s *Submission) { s.Key = s.Key[:40] },
		"not base64":        func(_ string, s *Submission) { s.Key = strings.Repeat("!", 43) },
		"counter past max":  func(_ string, s *Submission) { s.Counter = "11" },
		"counter not uint32": func(_ string, s *Submission) {
			s.Counter = "4294967296"
		},
		"negative counter": func(_ string, s *Submission) { s.Counter = "-1" },
		"prefix only":      func(tok string, s *Submission) { s.Key = claimsOf(t, tok).Pfx + strings.Repeat("A", 21) },
		"other token's key": func(_ string, s *Submission) {
			tok2, _ := is.Issue("b", "/")
			_, s.Key, _ = Solve(tok2)
		},
	} {
		if r := try(edit); r.Fatal != "bad-pow" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// A browser without WebCrypto solves the harder hashcash and is noted.
func TestPBKDF2Fallback(t *testing.T) {
	is := powIssuer(t, 100, 8)
	w := func(c string) int { return map[string]int{"js-pow-fallback": 30}[c] }
	tok, _ := is.Issue("b", "/")
	c := claimsOf(t, tok)
	r := is.Verify(Submission{Token: tok, Counter: SolveHashcash(c.Nonce, c.Diff)}, "b", "", UAView{}, w)
	if r.Fatal != "" || !slices.Contains(r.Reasons, "js-pow-fallback") || r.Score != 30 {
		t.Fatalf("fallback: %+v", r)
	}
	tok, _ = is.Issue("b", "/")
	c = claimsOf(t, tok)
	weak := ""
	for i := 0; ; i++ { // meets the configured bits but not the fallback's
		s := strconv.Itoa(i)
		if powOK(c.Nonce, s, 1) && !powOK(c.Nonce, s, c.Diff) {
			weak = s
			break
		}
	}
	if r := is.Verify(Submission{Token: tok, Counter: weak}, "b", "", UAView{}, w); r.Fatal != "bad-pow" {
		t.Fatalf("easier hashcash accepted: %+v", r)
	}
}

func TestPBKDF2Off(t *testing.T) {
	is := powIssuer(t, 0, 8)
	tok, diff := is.Issue("b", "/")
	if c := claimsOf(t, tok); c.Pfx != "" || c.Check != "" || diff != 1 {
		t.Fatalf("pow_cost 0 must issue hashcash only: %+v", c)
	}
	c, k, _ := Solve(tok)
	if r := is.Verify(Submission{Token: tok, Counter: c, Key: k}, "b", "", UAView{}, noWeights); r.Fatal != "" || slices.Contains(r.Reasons, "js-pow-fallback") {
		t.Fatalf("%+v", r)
	}
}

// Each extra bit doubles the counter range; the counter stays inside it.
func TestPBKDF2Escalation(t *testing.T) {
	is := powIssuer(t, 100, 8)
	for extra, max := range []uint32{10, 20, 40, 80, 160} {
		for range 10 {
			tok, _ := is.IssueHarder("b", "/", extra)
			c := claimsOf(t, tok)
			if c.Max != max {
				t.Fatalf("extra %d: max %d", extra, c.Max)
			}
			if n, _, ok := Solve(tok); !ok || n == "" {
				t.Fatalf("extra %d: no counter in range", extra)
			}
		}
	}
}

// The counter is spread over [lo, lo+n] with lo in [0, n/4].
func TestPuzzleCounterSpread(t *testing.T) {
	seen := map[uint32]int{}
	for range 1500 {
		p := newPuzzle(100, 8)
		for c := uint32(0); c <= p.max; c++ {
			if string(derive(p.nonce, c, 100)) == string(p.key) {
				seen[c]++
				break
			}
		}
	}
	for c := uint32(0); c <= 10; c++ {
		if seen[c] == 0 {
			t.Errorf("counter %d never chosen: %v", c, seen)
		}
	}
	if seen[0] > seen[5] || seen[10] > seen[5] {
		t.Errorf("ends should be rarer than the middle: %v", seen)
	}
}

// Busy derivation slots mean a hashcash-only token, never a wait.
func TestPuzzleBusy(t *testing.T) {
	is := powIssuer(t, 100, 8)
	for range cap(is.slots) {
		is.slots <- struct{}{}
	}
	// Flooding until the slots are busy must not buy the cheap hashcash.
	tok, _ := is.Issue("b", "/")
	if c := claimsOf(t, tok); c.Pfx != "" || c.Diff != 1+fallbackExtraBits {
		t.Fatalf("busy issuer: %+v", c)
	}
	sub := Submission{Token: tok, Counter: SolveHashcash(claimsOf(t, tok).Nonce, 1+fallbackExtraBits)}
	if r := is.Verify(sub, "b", "", UAView{}, noWeights); r.Fatal != "" || contains(r.Reasons, "js-pow-fallback") {
		t.Fatalf("a busy server's hashcash is not the client's choice: %+v", r)
	}
	for range cap(is.slots) {
		<-is.slots
	}
	if c := claimsOf(t, func() string { tok, _ := is.Issue("b", "/"); return tok }()); c.Pfx == "" {
		t.Fatal("free slots must derive")
	}
}

func TestPuzzlePool(t *testing.T) {
	is := powIssuer(t, 100, 8)
	cfg := is.Config()
	cfg.PowPool = true
	is.SetConfig(cfg)
	is.Issue("b", "/") // starts the pool
	deadline := time.Now().Add(5 * time.Second)
	for len(is.pool) < poolSize && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(is.pool) < poolSize {
		t.Fatalf("pool filled to %d", len(is.pool))
	}
	for range cap(is.slots) { // pooled puzzles need no slot
		is.slots <- struct{}{}
	}
	tok, _ := is.Issue("b", "/")
	if c, k, ok := Solve(tok); !ok || k == "" {
		t.Fatal("pooled token has no PBKDF2 puzzle")
	} else if r := is.Verify(Submission{Token: tok, Counter: c, Key: k}, "b", "", UAView{}, noWeights); r.Fatal != "" {
		t.Fatalf("%+v", r)
	}
	// After a settings change, stale entries are dropped, not served.
	cfg.PowRange = 16
	is.SetConfig(cfg)
	for range cap(is.slots) {
		<-is.slots
	}
	tok, _ = is.Issue("b", "/")
	if c := claimsOf(t, tok); c.Max != 20 {
		t.Fatalf("stale pool entry served: max %d", c.Max)
	}
}

func BenchmarkPuzzle(b *testing.B) {
	for range b.N {
		newPuzzle(2000, 160)
	}
}

// With the PoW off the hashcash is the configured one, and the fallback's
// extra bits never take it past what a JavaScript page can do.
func TestHashcashBits(t *testing.T) {
	for _, c := range []struct{ diff, cost, extra, want int }{
		{16, 0, 0, 16}, {16, 0, 3, 19}, {16, 100, 0, 20}, {16, 100, 4, 24}, {20, 100, 0, 24}, {20, 100, 4, 24},
	} {
		is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: c.diff, PowCost: c.cost, PowRange: 8})
		if _, d := is.IssueHarder("b", "/", c.extra); d != c.want {
			t.Errorf("%+v: %d bits", c, d)
		}
	}
}

func TestPowTooFast(t *testing.T) {
	pb := token{Pfx: "p", Cost: 2000}
	sub := func(c string, tick float64, solve float64) Submission {
		s := Submission{Counter: c, Signals: Signals{TimerStep: tick}}
		if solve >= 0 {
			s.Signals.Timing = []float64{3, solve, 2, 900}
		}
		return s
	}
	for _, c := range []struct {
		name     string
		t        token
		s        Submission
		fallback bool
		el       int64
		want     bool
	}{
		{"browser pace", pb, sub("200", .1, 40), false, 3000, false},
		{"within the first batch", pb, sub("5", .1, 0), false, 0, false},
		{"whole flow under a millisecond", pb, sub("200", .1, -1), false, 0, true},
		{"escalated puzzle solved off the page", pb, sub("20000", .1, -1), false, 50, true},
		{"escalated puzzle at browser pace", pb, sub("20000", .1, -1), false, 2000, false},
		{"made-up solve time", pb, sub("200", .1, .5), false, 3000, true},
		{"coarse clock's solve time is not trusted", pb, sub("200", 1, .5), false, 3000, false},
		{"hashcash fallback at page pace", pb, sub("1000000", .1, 900), true, 3000, false},
		{"hashcash fallback on cores", pb, sub("1000000", .1, -1), true, 10, true},
		{"hashcash-only token", token{}, sub("1000000", .1, -1), false, 10, true},
		{"not a counter", pb, sub("x", .1, -1), false, 0, false},
	} {
		if got := powTooFast(c.t, c.s, c.fallback, c.el); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// The check runs inside Verify, in shadow until promoted.
func TestPowRateLogged(t *testing.T) {
	is := powIssuer(t, 1000, 400)
	shadow := func(code string) int {
		if code == "js-pow-rate" {
			return -1
		}
		return 0
	}
	for _, c := range []struct {
		solve float64
		want  bool
	}{{.01, true}, {80.3, false}} {
		var s Submission
		for range 10 {
			tok, _ := is.Issue("b", "/")
			cnt, k, _ := Solve(tok)
			if n, _ := strconv.Atoi(cnt); n >= 20 {
				s = Submission{Token: tok, Counter: cnt, Key: k}
				break
			}
		}
		if s.Token == "" {
			t.Fatal("no token with a counter past 20")
		}
		s.Signals = Signals{TimerStep: .1, Timing: []float64{3.2, c.solve, 1.4, 120.7}}
		r := is.Verify(s, "b", "", UAView{}, shadow)
		if r.Fatal != "" || slices.Contains(r.Reasons, "shadow:js-pow-rate") != c.want {
			t.Errorf("solve %.2f ms: %+v", c.solve, r)
		}
	}
}
