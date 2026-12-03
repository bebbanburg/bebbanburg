package engine

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/allowlist"
	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/dataset"
	"github.com/bebbanburg/bebbanburg/internal/feeds"
	"github.com/bebbanburg/bebbanburg/internal/goodbots"
	"github.com/bebbanburg/bebbanburg/internal/gpu"
	"github.com/bebbanburg/bebbanburg/internal/preview"
	"github.com/bebbanburg/bebbanburg/internal/ratelimit"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/bebbanburg/internal/webbotauth"
)

const (
	Admit     = "admit"
	Challenge = "challenge"
	Deny      = "deny"
	RateLimit = "ratelimit"
	Pass      = "challenge-pass"
	Fail      = "challenge-fail"
)

type Decision struct {
	Action  string   `json:"action"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`

	refresh string
	retry   time.Duration // Retry-After for a rate limit
	pow     int           // extra proof-of-work bits on the challenge page

	clearID string
	// A claimed link-preview bot gets a preview card, not the challenge.
	card bool
	// The challenge page may offer the no-JavaScript pass.
	nojs bool
}

type Engine struct {
	Store *store.Store
	Allow *allowlist.Store
	DNS   *goodbots.Verifier
	Iss   *challenge.Issuer
	// Nil serves the challenge script with plain key names.
	Scripts *challenge.Scripts
	Feeds   *feeds.Runner
	Next    http.Handler
	Log     *slog.Logger
	// HostAllowed, when set, says whether a Host header names a site this
	// server holds a certificate for; other hosts are denied.
	HostAllowed func(host string) bool

	data atomic.Pointer[dataset.Data]

	mu      sync.Mutex
	applied *store.Rules
	lim     atomic.Pointer[ratelimit.Limiter]
	botLim  atomic.Pointer[ratelimit.Limiter]
	sess    sessions

	GPU *gpu.Store

	// Enable only when every page loads the beacon script.
	BeaconEnforce bool
	pen           atomic.Pointer[ratelimit.Penalty]
	beh           ratelimit.Counter
	probe         ratelimit.Buckets
	strikes       strikes
	rot           rotation
	reuse         reuse
	windows       ratelimit.Windows
	fails         ratelimit.Decay
	issues        ratelimit.Decay
	surge         ratelimit.Windows
	wba           webbotauth.Verifier
	cards         preview.Cache

	counts sync.Map
}

func (e *Engine) SetData(d *dataset.Data) { e.data.Store(d) }

// Data may be nil before the first load.
func (e *Engine) Data() *dataset.Data { return e.data.Load() }

func (e *Engine) Apply(r *store.Rules) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.applied == r {
		return
	}
	s := r.Settings
	old := e.applied
	if old == nil || old.Settings.RateRPS != s.RateRPS || old.Settings.RateBurst != s.RateBurst {
		e.lim.Store(ratelimit.New(s.RateRPS, s.RateBurst))
	}
	if old == nil || old.Settings.UnverifiedBotRPM != s.UnverifiedBotRPM {
		e.botLim.Store(ratelimit.New(float64(s.UnverifiedBotRPM)/60, s.UnverifiedBotRPM))
	}
	if old == nil || old.Settings.MaxFailures != s.MaxFailures || old.Settings.Penalty != s.Penalty {
		np := ratelimit.NewPenalty(s.MaxFailures, s.Penalty)
		np.Adopt(e.pen.Load()) // keep current bans
		e.pen.Store(np)
	}
	e.Iss.SetConfig(challenge.Config{
		Difficulty: s.Difficulty, TokenTTL: s.TokenTTL, ClearanceTTL: s.Clearance,
		BindV4Bits: s.BindV4, BindV6Bits: s.BindV6, BindOS: s.BindTCPOS, SignalFailAt: s.SignalFailAt, MinSolveMillis: s.MinSolveMillis,
		PowCost: s.PowCost, PowRange: s.PowRange, PowPool: true,
	})
	e.applied = r
}

func (e *Engine) Sweep() {
	if l := e.lim.Load(); l != nil {
		l.Sweep()
	}
	if p := e.pen.Load(); p != nil {
		p.Sweep()
	}
	e.Iss.Sweep()
	e.sess.sweep(time.Now(), 24*time.Hour)
	if r := e.Store.Rules(); r != nil {
		e.beh.Sweep(10 * time.Minute)
		e.probe.Sweep(r.Settings.ProbeLeak)
		e.strikes.sweep(time.Now(), r.Settings.StrikeMemory)
		e.rot.sweep(r.Settings.UARotationWindow)
		e.reuse.sweep(r.Settings.SignalsReuseWindow)
		now := time.Now()
		e.windows.Sweep(now)
		e.surge.Sweep(now)
		e.fails.Sweep(r.Settings.ChallengeAdaptHalfLife, now)
		e.issues.Sweep(r.Settings.ChallengeAdaptHalfLife, now)
	}
}

func (e *Engine) count(action string) {
	v, _ := e.counts.LoadOrStore(action, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

func (e *Engine) Counts() map[string]int64 {
	out := map[string]int64{}
	e.counts.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

func (e *Engine) record(r *http.Request, f facts, d Decision, rules *store.Rules) string {
	e.count(d.Action)
	if d.Action == Admit && !rules.Settings.LogAdmits {
		return ""
	}
	ref := fmt.Sprintf("%012x", rand.Uint64()>>16)
	ja4Full := ""
	if f.tls != nil {
		ja4Full = f.tls.JA4.Full
	}
	ev := store.Event{
		TS: time.Now(), IP: f.ip.String(), Method: r.Method, Host: r.Host, Path: r.URL.Path,
		Action: d.Action, Score: d.Score, Reasons: d.Reasons, JA4: ja4Full, H2: f.h2, UA: f.uaRaw,
		Observe: rules.Settings.Observe, ASN: f.asn.ASN, Org: f.asn.Org, CC: f.cc, Ref: ref,
	}
	e.Store.LogEvent(ev)
	e.Log.Info("decision", "action", d.Action, "score", d.Score, "reasons", d.Reasons, "ip", ev.IP, "asn", ev.ASN,
		"method", r.Method, "path", r.URL.Path, "ja4", ja4Full, "ja3", ja3Of(f), "ja4_r", ja4rOf(f), "tcp", f.tcp, "h2", f.h2, "ua", f.uaRaw, "observe", ev.Observe, "ref", ref)
	return ref
}

func (e *Engine) PenaltyCount() int {
	if p := e.pen.Load(); p != nil {
		return p.Count()
	}
	return 0
}

var plainScripts = challenge.NewScripts(nil)

func (e *Engine) scripts() *challenge.Scripts {
	if e.Scripts == nil {
		return plainScripts
	}
	return e.Scripts
}
