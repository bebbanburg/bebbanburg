package engine

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/gpu"
	"github.com/bebbanburg/bebbanburg/internal/knownfp"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/ua"
)

func (e *Engine) bind(f facts) string { return e.Iss.Binding(f.ip, f.ja4, f.h2, f.uaRaw) }

func (e *Engine) serveChallenge(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts, d Decision, ref string) {
	score := d.Score
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Robots-Tag", "noindex")
	if !wantsHTML(r) {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"challenge_required"}`)
		return
	}
	// Phones get half the extra-bit cap: their CPUs are slow.
	s := rules.Settings
	extra := 0
	if s.ChallengeBitsPer > 0 {
		extra = min(score/s.ChallengeBitsPer, s.ChallengeExtraBitsMax)
		if f.ua.Mobile {
			extra = min(extra, s.ChallengeExtraBitsMax/2)
		}
	}
	text := challenge.TextFor(r.Header.Get("Accept-Language"))
	h.Set("Accept-CH", acceptCH)
	h.Set("Content-Language", text.Lang)
	h.Set("Content-Type", "text/html; charset=utf-8")
	if r.Method != http.MethodHead {
		setTestCookie(w)
		rememberReferer(w, r)
	}
	out, done := compressed(w, r)
	defer done()
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return // no token: HEAD must not drain the puzzle pool
	}
	tok, diff := e.Iss.IssueHarder(e.bind(f), r.URL.RequestURI(), extra)
	js, err := e.scripts().Script()
	if err != nil {
		e.Log.Error("challenge script", "err", err)
		return
	}
	page := challenge.PageData{Token: tok, Difficulty: diff, SiteName: s.SiteName, Probe: e.Iss.ProbeJS(tok), Honeypot: s.HoneypotPath, Script: template.JS(js),
		Ref: ref, Contact: s.DenyContact, T: text, Legal: challenge.Legal{Imprint: s.ImprintURL, Privacy: s.PrivacyURL}}
	if d.nojs {
		page.NoJS = NoJSPath + "?t=" + url.QueryEscape(e.Iss.IssueNoJS(e.bind(f), r.URL.RequestURI()))
		page.NoJSWait = int(s.NoJSWait.Seconds())
	}
	if err := challenge.Render(out, page); err != nil {
		e.Log.Error("render challenge", "err", err)
	}
}

func (e *Engine) serveInternal(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts) {
	switch {
	case r.URL.Path == BeaconPath && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		io.WriteString(w, beaconJS)
		return
	case r.URL.Path == strings.TrimSuffix(BeaconPath, ".js") && r.Method == http.MethodPost:
		if c, err := r.Cookie(challenge.CookieName); err == nil {
			if ok, _, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.osClass(), f.ip); ok {
				e.sess.beacon(id, time.Now())
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == ErrorPath && r.Method == http.MethodPost {
		e.clientError(w, r, rules, f)
		return
	}
	if r.URL.Path == NoJSPath && r.Method == http.MethodGet {
		e.noJSPass(w, r, rules, f)
		return
	}
	if r.URL.Path != VerifyPath || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	writeJSON := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	key := clientKey(f.ip)
	e.probe.Reset(key)
	pen := e.pen.Load()
	if rules.IPDeny.Contains(f.ip) || pen.Banned(key) {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	}
	if !e.lim.Load().Allow(key) {
		writeJSON(http.StatusTooManyRequests, map[string]any{"ok": false})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false})
		return
	}
	plain, ok := e.scripts().Decode(body)
	if !ok {
		// A tab left open past rotation, or a submission written against the public source.
		e.record(r, f, Decision{Action: Fail, Reasons: []string{"stale-script"}}, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "retry": true})
		return
	}
	sub, err := challenge.ParseSubmission(plain)
	if err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false})
		return
	}
	view := challenge.UAView{Family: string(f.ua.Family), EngineMajor: f.ua.EngineMajor, Mobile: f.ua.Mobile,
		OS: f.ua.OS, SecCHUA: r.Header.Get("Sec-CH-UA"), AcceptLang: r.Header.Get("Accept-Language"),
		Hints: challenge.Hints{FullVersionList: r.Header.Get("Sec-CH-UA-Full-Version-List"), PlatformVersion: r.Header.Get("Sec-CH-UA-Platform-Version"),
			Arch: r.Header.Get("Sec-CH-UA-Arch"), Bitness: r.Header.Get("Sec-CH-UA-Bitness")}}
	res := e.Iss.Verify(sub, e.bind(f), f.uaRaw, view, rules.Judge)
	failAt := e.Iss.Config().SignalFailAt
	if res.Fatal == "" {
		for _, code := range e.verifyRequest(r, f) {
			res.Add(code, rules.Judge, failAt)
		}
	}
	if d := e.Data(); d != nil && res.Fatal == "" && f.cc != "" && sub.Signals.TZ != "" && !challenge.PrivacyMode(sub.Signals, view) {
		if ccs := d.Geo.TZCountries(sub.Signals.TZ); len(ccs) > 0 && !slices.Contains(ccs, f.cc) {
			res.Add("js-tz-country-mismatch", rules.Judge, failAt)
		}
	}

	if s := rules.Settings; res.Fatal == "" && s.SignalsReuseMax > 0 && s.SignalsReuseWindow > 0 && !challenge.PrivacyMode(sub.Signals, view) {
		prefix := challenge.Prefix(f.ip, s.BindV4, s.BindV6)
		if e.reuse.observe(sub.Signals.ReplayKey(), prefix, s.SignalsReuseWindow) > s.SignalsReuseMax {
			res.Add("js-signals-reused", rules.Judge, failAt)
		}
	}
	// Measured timings never repeat to a tenth of a millisecond; recorded ones do.
	if s := rules.Settings; res.Fatal == "" && s.SignalsReuseWindow > 0 {
		if k := sub.Signals.TimingKey(); k != "" && e.reuse.observe(k, challenge.Prefix(f.ip, s.BindV4, s.BindV6), s.SignalsReuseWindow) > 1 {
			res.Add("js-timing-reused", rules.Judge, failAt)
		}
	}

	// A software rasteriser's pixel hash under a renderer string naming a
	// real GPU means the string is spoofed.
	if res.Fatal == "" {
		if kind := rules.RenderHashes[strings.ToLower(sub.Signals.GLHash)]; kind == "software" {
			code := "js-gl-software-pixels"
			if sub.Signals.GLRenderer != "" && !challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "js-gl-software-spoofed"
			}
			if challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "" // already js-software-gl
			}
			if code != "" {
				res.Add(code, rules.Judge, failAt)
			}
		}
	}

	if res.Fatal == "" && e.GPU != nil && sub.Signals.GLX && !challenge.PrivacyMode(sub.Signals, view) {
		vm, om := e.GPU.Index().Verdict(sub.Signals.GLHash, gpu.Vendor(sub.Signals.GLRenderer), f.ua.OS)
		if vm {
			res.Add("js-gl-hash-vendor-mismatch", rules.Judge, failAt)
		}
		if om {
			res.Add("js-gl-hash-os-mismatch", rules.Judge, failAt)
		}
	}

	// Forged or replayed submissions and hard tells are bot work; a failure on
	// soft signals alone may be a real browser we misjudge, so its ban stays
	// in memory.
	failed := func(certain bool) {
		s := rules.Settings
		s.PersistBans = s.PersistBans && certain
		if !s.Observe && pen.Fail(key) {
			e.ban(f.ip, "penalty", "challenge failures", s.Penalty, s)
		}
	}
	d := Decision{Score: res.Score, Reasons: res.Reasons}
	switch {
	case res.Fatal == "busy":
		e.count("busy")
		w.Header().Set("Retry-After", "5")
		writeJSON(http.StatusServiceUnavailable, map[string]any{"ok": false, "busy": true})
		return
	case res.Fatal == "expired" || res.Fatal == "binding-mismatch":
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "retry": true})
		return
	case res.Fatal != "":
		failed(true)
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "ref": e.record(r, f, d, rules)})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && !res.Button:
		// Soft signals only (privacy tools, odd setups): offer a Continue
		// button instead of a dead end, without a penalty.
		d.Action, d.Reasons = Fail, append(d.Reasons, "offer-continue")
		e.record(r, f, d, rules)
		btn := e.Iss.IssueButton(e.bind(f), res.Return)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "button": btn, "probe": string(e.Iss.ProbeJS(btn))})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && res.Button:
		res.OK = true
		d.Reasons = append(d.Reasons, "continue-click")
	case !res.OK:
		failed(certainReason(res.Reasons, rules))
		d.Action = Fail
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "ref": e.record(r, f, d, rules)})
		return
	}

	if _, err := r.Cookie(testCookie); err != nil {
		d.Action, d.Reasons = Fail, append(d.Reasons, "no-cookies")
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "nc": true, "ref": e.record(r, f, d, rules)})
		return
	}
	var short time.Duration
	if res.Score > 0 {
		short = time.Duration(rules.Settings.ClearanceBorderlineMin) * time.Minute
	}
	val, ttl := e.Iss.ClearanceFor(e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.osClass(), f.ip, short)
	setClearance(w, val, ttl)
	d.Action = Pass
	if s := sub.Signals; e.GPU != nil && res.Score == 0 && s.GLX && s.GLHash != "" && !challenge.PrivacyMode(s, view) {
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		hash, vendor, os := strings.ToLower(s.GLHash), gpu.Vendor(s.GLRenderer), f.ua.OS
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := e.GPU.Record(ctx, hash, vendor, os, prefix); err != nil {
				e.Log.Error("gpu learner", "err", err)
			}
		}()
	}
	if f.tls != nil && f.ua.Family != ua.Unknown {
		if err := e.Allow.RecordVersion(r.Context(), f.ja4, f.ua); err != nil {
			e.Log.Error("version learner", "err", err)
		}
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		after := rules.Settings.PromoteAfter
		if !e.learnable(f) {
			after = 0 // counted as a pass, never promoted
		}
		promoted, err := e.Allow.ChallengePassed(r.Context(), f.ja4, f.h2, f.ua.Family, f.ua.Label(), prefix, after)
		if err != nil {
			e.Log.Error("learner", "err", err)
		} else if promoted {
			d.Reasons = append(d.Reasons, "learned")
			e.Log.Info("allowlist learned tuple", "ja4", f.ja4, "h2", f.h2, "family", f.ua.Family, "label", f.ua.Label())
		}
	}
	e.record(r, f, d, rules)
	writeJSON(http.StatusOK, map[string]any{"ok": true, "return": res.Return})
}

// ErrorPath receives the challenge page's report when its check could not
// finish (worker blocked, timeout, network): failures the verify endpoint
// never sees.
const ErrorPath = "/.bebbanburg/e"

var clientStages = map[string]bool{"timeout": true, "network": true, "reply": true, "reload-loop": true, "pass-loop": true, "script": true}

// NoJSPath is where the challenge page's meta refresh sends a visitor
// without JavaScript (nojs_challenge).
const NoJSPath = "/.bebbanburg/nojs"

func (e *Engine) noJSPass(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts) {
	s := rules.Settings
	key := clientKey(f.ip)
	if !s.NoJS || rules.IPDeny.Contains(f.ip) || e.pen.Load().Banned(key) || !e.lim.Load().Allow(key) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	ret, why := e.Iss.CheckNoJS(r.URL.Query().Get("t"), e.bind(f), s.NoJSWait)
	if why != "" {
		e.record(r, f, Decision{Action: Fail, Reasons: []string{why}}, rules)
		if ret == "" {
			ret = "/"
		}
		http.Redirect(w, r, ret, http.StatusSeeOther)
		return
	}
	val, ttl := e.Iss.ClearanceFor(e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.osClass(), f.ip, s.NoJSClearance)
	setClearance(w, val, ttl)
	e.record(r, f, Decision{Action: Pass, Reasons: []string{"nojs"}}, rules)
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

func (e *Engine) clientError(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts) {
	key := clientKey(f.ip)
	if rules.IPDeny.Contains(f.ip) || e.pen.Load().Banned(key) || !e.lim.Load().Allow(key) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
	stage := strings.TrimSpace(string(b))
	if !clientStages[stage] {
		stage = "other"
	}
	e.count("client-error")
	ref := e.record(r, f, Decision{Action: Fail, Reasons: []string{"client-error", "client-" + stage}}, rules)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, ref)
}

// Asked for on the challenge page; Chromium sends them on the page's verify fetch().
const acceptCH = "Sec-CH-UA-Full-Version-List, Sec-CH-UA-Platform-Version, Sec-CH-UA-Arch, Sec-CH-UA-Bitness"

// The verify request is the page's own fetch(), so a browser always sends it
// the same way. Its header order is only known on HTTP/2 (the listener follows it).
func (e *Engine) verifyRequest(r *http.Request, f facts) []string {
	var out []string
	if ua.SendsFetchMetadata(f.ua) {
		h := r.Header
		origin := h.Get("Origin")
		if h.Get("Sec-Fetch-Site") != "same-origin" || h.Get("Sec-Fetch-Mode") != "cors" || h.Get("Sec-Fetch-Dest") != "empty" ||
			(origin != "https://"+r.Host && origin != "http://"+r.Host) {
			out = append(out, "verify-fetch-meta")
		}
	}
	if d := e.Data(); d != nil && f.st != nil && f.http != nil && f.http.proto == "h2" && (f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) {
		if order := f.st.FollowedOrder(); len(order) > 0 && !knownfp.OrderConsistent(order, d.Known.FetchOrders(string(f.ua.Family), engineMajor(f.ua))) {
			out = append(out, "verify-hdr-order")
		}
	}
	return out
}

// Tool, library and malware fingerprints are never promoted, however often they pass.
func (e *Engine) learnable(f facts) bool {
	d := e.Data()
	if d == nil || f.tls == nil {
		return true
	}
	if _, tool := d.Known.ToolTuple(f.ja4, f.h2); tool {
		return false
	}
	for _, k := range d.Known.Lookup(f.tls.JA4.Full, f.ja4) {
		switch k.Kind {
		case "tool", "library", "malware":
			return false
		}
	}
	return true
}

// Weight 100+ is a tell no real browser produces: no click-to-continue round.
func hardReason(reasons []string, rules *store.Rules) bool {
	for _, r := range reasons {
		if rules.W(r) >= 100 {
			return true
		}
	}
	return false
}

// certainReason is a hard reason that isn't a judgement of how a person moved:
// only those make a ban permanent.
func certainReason(reasons []string, rules *store.Rules) bool {
	for _, r := range reasons {
		if rules.W(r) >= 100 && !strings.HasPrefix(r, "bh-") {
			return true
		}
	}
	return false
}

// The version recordings are keyed by: Chrome/ for Chromium forks.
func engineMajor(in ua.Info) int {
	if in.Family == ua.Chromium {
		return in.EngineMajor
	}
	return in.Major
}
