package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Difficulty     int
	TokenTTL       time.Duration
	ClearanceTTL   time.Duration
	BindV4Bits     int
	BindV6Bits     int
	BindOS         bool // bind clearance to the TCP stack's OS family
	SignalFailAt   int
	MinSolveMillis int
	// PBKDF2 PoW (pow.go): iterations per counter (0 = hashcash only), the
	// counter range, and whether a goroutine keeps derived puzzles ready.
	PowCost  int
	PowRange int
	PowPool  bool
}

type Issuer struct {
	key []byte
	cfg atomic.Pointer[Config]

	mu   sync.Mutex
	used map[string]time.Time

	poolOnce sync.Once
	pool     chan puzzle
	slots    chan struct{}
}

func NewIssuer(key []byte, cfg Config) (*Issuer, error) {
	if len(key) < 32 {
		return nil, errors.New("challenge: key must be at least 32 bytes")
	}
	is := &Issuer{key: key, used: map[string]time.Time{}, slots: make(chan struct{}, derivationSlots())}
	is.SetConfig(cfg)
	return is, nil
}

func (is *Issuer) SetConfig(cfg Config) { is.cfg.Store(&cfg) }

func (is *Issuer) Config() Config { return *is.cfg.Load() }

func (is *Issuer) Binding(ip netip.Addr, ja4, h2, ua string) string {
	pfx := ""
	ip = ip.Unmap()
	cfg := is.Config()
	bitsN := cfg.BindV4Bits
	if ip.Is6() {
		bitsN = cfg.BindV6Bits
	}
	if bitsN > 0 && ip.IsValid() {
		if p, err := ip.Prefix(bitsN); err == nil {
			pfx = p.String()
		}
	}
	sum := sha256.Sum256([]byte(pfx + "\x00" + ja4 + "\x00" + h2 + "\x00" + ua))
	return hex.EncodeToString(sum[:16])
}

func Prefix(ip netip.Addr, v4, v6 int) string {
	ip = ip.Unmap()
	b := v4
	if ip.Is6() {
		b = v6
	}
	if b <= 0 {
		b = ip.BitLen()
	}
	p, err := ip.Prefix(b)
	if err != nil {
		return ip.String()
	}
	return p.String()
}

type token struct {
	Nonce  string `json:"n"`
	Issued int64  `json:"i"` // unix millis
	Exp    int64  `json:"e"` // unix seconds
	Diff   int    `json:"d"`
	Bind   string `json:"b"`
	Return string `json:"r"`
	Button bool   `json:"k,omitempty"`
	// The PBKDF2 puzzle: iterations, counter bound, the key's first half and
	// a MAC of the whole key. Absent, only the hashcash at Diff is offered.
	Cost  int    `json:"x,omitempty"`
	Max   uint32 `json:"m,omitempty"`
	Pfx   string `json:"p,omitempty"`
	Check string `json:"q,omitempty"`
}

func (is *Issuer) mac(domain, payload string) string {
	m := hmac.New(sha256.New, is.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (is *Issuer) sign(domain, payload string) string {
	return payload + "." + is.mac(domain, payload)
}

func (is *Issuer) open(domain, s string) (string, bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", false
	}
	payload, mac := s[:i], s[i+1:]
	want := is.mac(domain, payload)
	return payload, subtle.ConstantTimeCompare([]byte(mac), []byte(want)) == 1
}

func (is *Issuer) Issue(bind, ret string) (tok string, difficulty int) {
	return is.IssueHarder(bind, ret, 0)
}

func (is *Issuer) IssueHarder(bind, ret string, extraBits int) (tok string, difficulty int) {
	return is.issue(bind, ret, extraBits, false)
}

func (is *Issuer) IssueButton(bind, ret string) string {
	tok, _ := is.issue(bind, ret, 0, true)
	return tok
}

func (is *Issuer) issue(bind, ret string, extraBits int, button bool) (tok string, difficulty int) {
	cfg := is.Config()
	extraBits = max(extraBits, 0)
	cfg.Difficulty += extraBits
	n := make([]byte, 16)
	_, _ = rand.Read(n)
	t := token{
		Issued: time.Now().UnixMilli(),
		Exp:    time.Now().Add(cfg.TokenTTL).Unix(),
		Diff:   cfg.Difficulty,
		Bind:   bind,
		Return: safeReturn(ret),
		Button: button,
	}
	if cfg.PowCost > 0 && cfg.PowRange > 0 {
		// The hashcash, offered beside the puzzle or alone when every
		// derivation slot is busy, must not be the cheaper way through.
		t.Diff = max(t.Diff, min(t.Diff+fallbackExtraBits, maxHashcashBits))
		if p, ok := is.puzzleFor(cfg, extraBits); ok {
			n = p.nonce
			t.Cost, t.Max = p.cost, p.max
			t.Pfx = base64.RawURLEncoding.EncodeToString(p.key[:16])
			t.Check = is.mac("pow", string(p.key))
		}
	}
	t.Nonce = base64.RawURLEncoding.EncodeToString(n)
	b, _ := json.Marshal(t)
	return is.sign("tok", base64.RawURLEncoding.EncodeToString(b)), t.Diff
}

type Submission struct {
	Token   string  `json:"t"`
	Counter string  `json:"c"`
	Key     string  `json:"k"` // the PBKDF2 key; empty for the hashcash
	Signals Signals `json:"s"`
	Probe   string  `json:"p"`

	Missing []string `json:"-"` // required signal keys the payload lacked
}

// requiredSignals are the keys the script always sends. A payload without one
// was written by hand, and the checks on the missing keys never ran.
var requiredSignals = []string{
	"ua", "uad", "brands", "mob", "plat", "wd", "langs", "plugins", "hwc", "tz", "outer", "scr", "glr", "glh",
	"chr", "cdp", "evl", "ntf", "glb", "wdt", "pl", "ifr", "eng", "uadn", "ftr", "vis", "cnv", "det", "dm", "glx",
	"mtp", "sbw", "arch", "hov", "fonts", "tmd", "bid", "osc", "h264", "tamp", "papi", "plg", "tick", "loc", "proc",
	"brave", "ddg", "pdf", "tzo", "wdtype", "perms", "gpufb", "he", "aerr", "inp", "act", "bh", "tm", "x", "rs", "css",
}

// ParseSubmission reads a decoded payload and notes the required keys it lacks.
func ParseSubmission(plain []byte) (Submission, error) {
	var sub Submission
	if err := json.Unmarshal(plain, &sub); err != nil {
		return sub, err
	}
	var raw struct {
		S map[string]json.RawMessage `json:"s"`
	}
	_ = json.Unmarshal(plain, &raw)
	for _, k := range requiredSignals {
		if _, ok := raw.S[k]; !ok {
			sub.Missing = append(sub.Missing, k)
		}
	}
	return sub, nil
}

type Result struct {
	OK      bool     `json:"ok"`
	Return  string   `json:"return,omitempty"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons,omitempty"`
	Fatal   string   `json:"fatal,omitempty"`
	Button  bool     `json:"-"`
}

func (is *Issuer) Verify(sub Submission, bind, headerUA string, info UAView, w Weights) Result {
	cfg := is.Config()
	payload, ok := is.open("tok", sub.Token)
	if !ok {
		return Result{Fatal: "bad-token"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Result{Fatal: "bad-token"}
	}
	var t token
	if json.Unmarshal(raw, &t) != nil {
		return Result{Fatal: "bad-token"}
	}
	now := time.Now()
	if now.Unix() > t.Exp {
		return Result{Fatal: "expired"}
	}
	if subtle.ConstantTimeCompare([]byte(t.Bind), []byte(bind)) != 1 {
		return Result{Fatal: "binding-mismatch"}
	}
	solved, fallback := is.powCheck(t, sub)
	if !solved {
		return Result{Fatal: "bad-pow"}
	}
	switch is.markUsed(t.Nonce, time.Unix(t.Exp, 0)) {
	case usedBefore:
		return Result{Fatal: "replay"}
	case usedFull:
		return Result{Fatal: "busy"}
	}
	res := Result{Return: t.Return, Button: t.Button}
	res.Score, res.Reasons = Score(sub.Signals, headerUA, info, w)
	if fallback {
		res.Add("js-pow-fallback", w, cfg.SignalFailAt)
	}
	if len(sub.Missing) > 0 {
		res.Add("js-incomplete", w, cfg.SignalFailAt)
	}
	bound := sub.Signals.BindString()
	probeRan := true
	switch sub.Probe {
	case strconv.FormatUint(uint64(is.probeAnswer(t.Nonce, true, bound)), 10):
	case strconv.FormatUint(uint64(is.probeAnswer(t.Nonce, false, bound)), 10):
		res.Add("js-probe-no-layout", w, cfg.SignalFailAt)
	default:
		probeRan = false
		res.Add("js-probe", w, cfg.SignalFailAt)
	}
	// The CSS block ships in the probe's script: once that ran, an empty
	// answer is a client without a CSS engine, not a failed script.
	if _, want := is.cssProbe(t.Nonce); sub.Signals.CSS != want && (sub.Signals.CSS != "" || probeRan) {
		res.Add("js-css-mismatch", w, cfg.SignalFailAt)
	}
	el := now.UnixMilli() - t.Issued
	if cfg.MinSolveMillis > 0 && el < int64(cfg.MinSolveMillis) {
		res.Add("js-too-fast", w, cfg.SignalFailAt)
	}
	for _, code := range timingCodes(sub.Signals, el, t.Button) {
		res.Add(code, w, cfg.SignalFailAt)
	}
	if powTooFast(t, sub, fallback, el) {
		res.Add("js-pow-rate", w, cfg.SignalFailAt)
	}
	is.judgeBehavior(&res, sub.Signals.Behavior, t, w, cfg.SignalFailAt)
	res.OK = res.Score < cfg.SignalFailAt
	return res
}

// Page-wide counters apply to every round. The press itself is judged only on
// the Continue round, where a missing press is a failure.
func (is *Issuer) judgeBehavior(res *Result, b *Behavior, t token, w Weights, failAt int) {
	if b != nil && len(b.N) >= 10 {
		for _, c := range []struct {
			hit  bool
			code string
		}{
			{b.count(nUntrustedClick) >= 3, "bh-synthetic-clicks"},
			{b.count(nUntrustedKey) >= 3, "bh-synthetic-keys"},
			{b.count(nUntrustedInput) > 0, "bh-untrusted-input"},
			{b.count(nKeylessInsert) > 0, "bh-keyless-insert"},
			{b.count(nPhantomShift) >= 2, "bh-phantom-shift"},
		} {
			if c.hit {
				res.Add(c.code, w, failAt)
			}
		}
	}
	if !t.Button {
		return
	}
	if b == nil || b.A == nil {
		res.Add("bh-no-activation", w, failAt)
		return
	}
	replayed := false
	if d := b.Digest(); d != "" {
		replayed = is.markUsed("bh:"+d, time.Unix(t.Exp, 0)) == usedBefore
	}
	v := b.Judge(replayed)
	for _, f := range v.Flags {
		res.Reasons = append(res.Reasons, "bh:"+f)
	}
	for _, a := range v.Agents {
		res.Reasons = append(res.Reasons, "agent:"+a)
	}
	switch {
	case v.Score >= behaviorAutomated:
		res.Add("bh-automated", w, failAt)
	case v.Score >= behaviorSuspicious:
		res.Add("bh-suspicious", w, failAt)
	}
	for _, a := range v.Agents {
		if !strings.Contains(a, ":") {
			res.Add("bh-agent", w, failAt)
			break
		}
	}
}

// timingCodes reads the page's stage timings against the server's clock: the
// script starts after the token is issued, so it can't have run longer than
// the token has existed. A Continue token is issued mid-page, after the clock
// started.
func timingCodes(s Signals, elapsedMs int64, continued bool) []string {
	tm := s.Timing
	if len(tm) != 4 {
		return nil
	}
	var out []string
	if (!continued && tm[3] > float64(elapsedMs)+1000) || tm[0] > tm[3]+1 || tm[1] > tm[3]+1 {
		out = append(out, "js-timing-impossible")
	}
	// A timer finer than 1 ms gives fractional durations; recorded or
	// computed timings come out whole.
	if s.TimerStep > 0 && s.TimerStep < .5 && tm[0] > 0 && tm[1] > 0 && tm[3] > 0 {
		flat := true
		for _, x := range tm {
			flat = flat && x == math.Trunc(x)
		}
		if flat {
			out = append(out, "js-timing-flat")
		}
	}
	return out
}

// TimingKey identifies one timing vector, to spot the same one from many networks.
// TimingKey is empty under a coarse clock (Safari, Firefox, Tor), whose
// timings people share.
func (s Signals) TimingKey() string {
	if len(s.Timing) != 4 || s.TimerStep <= 0 || s.TimerStep >= .5 {
		return ""
	}
	parts := make([]string, len(s.Timing))
	for i, x := range s.Timing {
		parts[i] = strconv.FormatFloat(x, 'f', 1, 64)
	}
	return "tm:" + strings.Join(parts, ",")
}

// Add scores code by its weight, or logs it when the code is in shadow.
func (r *Result) Add(code string, w Weights, failAt int) {
	switch n := w(code); {
	case n < 0:
		r.Reasons = append(r.Reasons, "shadow:"+code)
	case n > 0:
		r.Score += n
		r.Reasons = append(r.Reasons, code)
		r.OK = r.Score < failAt
	}
}

const (
	usedNow = iota
	usedBefore
	usedFull
)

// Under a flood the store refuses rather than grows; the nonce stays unused,
// so the visitor can submit the same solution again later.
func (is *Issuer) markUsed(nonce string, exp time.Time) int {
	is.mu.Lock()
	defer is.mu.Unlock()
	if _, dup := is.used[nonce]; dup {
		return usedBefore
	}
	if len(is.used) >= maxUsed {
		now := time.Now()
		for k, e := range is.used {
			if now.After(e) {
				delete(is.used, k)
			}
		}
		if len(is.used) >= maxUsed {
			return usedFull
		}
	}
	is.used[nonce] = exp
	return usedNow
}

const maxUsed = 200000

func (is *Issuer) Sweep() {
	now := time.Now()
	is.mu.Lock()
	for k, e := range is.used {
		if now.After(e) {
			delete(is.used, k)
		}
	}
	is.mu.Unlock()
}

func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.HasPrefix(p, "/.bebbanburg/") {
		return "/"
	}
	if len(p) > 2048 {
		return "/"
	}
	return p
}
