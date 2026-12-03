package engine

import (
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/preview"
	"github.com/bebbanburg/bebbanburg/internal/store"
)

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rules := e.Store.Rules()
	e.Apply(rules)
	f := e.gather(r)
	e.warnPrivate(f.ip)

	if strings.HasPrefix(r.URL.Path, "/.bebbanburg/") {
		e.serveInternal(w, r, rules, f)
		return
	}
	if r.URL.Path == "/robots.txt" && rules.Settings.RobotsTxt != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, rules.Settings.RobotsTxt)
		if hp := rules.Settings.HoneypotPath; hp != "" { // well-behaved crawlers never reach it
			io.WriteString(w, "\n\nUser-agent: *\nDisallow: "+hp+"\n")
		}
		return
	}

	d := e.decide(r.Context(), r, rules, &f)
	var card preview.Card
	if d.card && !rules.Settings.Observe {
		res := e.cards.Get(e.Next, r)
		if res.Image {
			d.Action, d.card = Admit, false
			d.Reasons = append(d.Reasons, "preview-image")
		}
		card = res.Card
	}
	if d.Action == Challenge && !d.card && !rules.Settings.Observe && r.Method != http.MethodHead && wantsHTML(r) {
		var why []string
		d.pow, why = e.issuePow(rules.Settings, &f, d.Score, time.Now())
		d.Reasons = append(d.Reasons, why...)
	}
	ref := e.record(r, f, d, rules)

	if rules.Settings.Observe {
		e.forward(w, r, rules, f, d)
		return
	}
	if d.card {
		e.probed(r, f, rules.Settings)
		e.serveCard(w, r, card, rules.Settings.SiteName)
		return
	}
	switch d.Action {
	case Admit:
		e.forward(w, r, rules, f, d)
	case Challenge:
		e.probed(r, f, rules.Settings)
		e.serveChallenge(w, r, rules, f, d, ref)
	case RateLimit:
		e.probed(r, f, rules.Settings)
		retry := 10
		if d.retry > 0 {
			retry = int(math.Ceil(d.retry.Seconds()))
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		e.blocked(w, r, rules, http.StatusTooManyRequests, ref)
	default:
		e.probed(r, f, rules.Settings)
		e.blocked(w, r, rules, http.StatusForbidden, ref)
	}
}

func (e *Engine) serveCard(w http.ResponseWriter, r *http.Request, c preview.Card, site string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if c.Title == "" {
		c.Title = site
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if err := preview.Render(w, c); err != nil {
		e.Log.Error("render preview card", "err", err)
	}
}

func (e *Engine) blocked(w http.ResponseWriter, r *http.Request, rules *store.Rules, code int, ref string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("X-Content-Type-Options", "nosniff")
	if !wantsHTML(r) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		io.WriteString(w, http.StatusText(code)+" (ref "+ref+")\n")
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	out, done := compressed(w, r)
	defer done()
	w.WriteHeader(code)
	if r.Method == http.MethodHead {
		return
	}
	title := "Access denied"
	if code == http.StatusTooManyRequests {
		title = "Slow down"
	}
	s := rules.Settings
	if err := challenge.RenderBlocked(out, challenge.BlockedData{Title: title, SiteName: s.SiteName, Ref: ref,
		RateLimited: code == http.StatusTooManyRequests, Contact: s.DenyContact,
		Legal: challenge.Legal{Imprint: s.ImprintURL, Privacy: s.PrivacyURL}, T: challenge.TextFor(r.Header.Get("Accept-Language"))}); err != nil {
		e.Log.Error("render block page", "err", err)
	}
}

var internalHeaderPrefixes = []string{"x-bebbanburg-", "x-ja4", "x-ja3", "x-http2", "x-h2-"}

// Headers that frameworks read as the client address (chi's RealIP reads
// True-Client-IP first, nginx's real_ip_header any of them). httputil's
// Rewrite already drops X-Forwarded-* and Forwarded.
var clientIPHeaders = []string{"x-real-ip", "true-client-ip", "cf-connecting-ip", "x-client-ip", "fastly-client-ip", "x-cluster-client-ip", "client-ip"}

func isClientIPHeader(k string) bool {
	return slices.Contains(clientIPHeaders, strings.ToLower(strings.ReplaceAll(k, "_", "-")))
}

// CGI-style backends map "_" and "-" to the same variable.
func isInternalHeader(k string) bool {
	k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
	for _, p := range internalHeaderPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush/Hijack etc.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func setClearance(w http.ResponseWriter, val string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: challenge.CookieName, Value: val, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func (e *Engine) forward(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts, d Decision) {
	if d.refresh != "" {
		setClearance(w, d.refresh, e.Iss.Config().ClearanceTTL)
	}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		s := rules.Settings
		if d.clearID != "" && isPageView(r, sw.code, sw.Header().Get("Content-Type")) {
			beaconMax := 0
			if e.BeaconEnforce {
				beaconMax = s.BeaconMissMax
			}
			if why := e.sess.pageView(d.clearID, time.Now(), beaconMax, s.PageViewsPerMin, s.Clearance); why != "" {
				e.Log.Info("clearance revoked", "ip", f.ip.String(), "reason", why)
				e.count("revoked-" + why)
				e.record(r, f, Decision{Action: "revoke", Reasons: []string{"revoked-" + why}}, rules)
			}
		}
		if s.BadStatus[sw.code] {
			e.probed(r, f, s)
		}
	}()
	w = sw
	for k := range r.Header {
		if isInternalHeader(k) || isClientIPHeader(k) {
			delete(r.Header, k)
		}
	}
	r.Header.Set("X-Real-IP", f.ip.String())
	// "Connection: X-Bebbanburg-Action" would make the proxy drop our verdict
	// (or X-Real-IP) as a hop-by-hop header.
	if conn := r.Header.Values("Connection"); len(conn) > 0 {
		var keep []string
		for _, v := range conn {
			for _, tok := range strings.Split(v, ",") {
				if tok = strings.TrimSpace(tok); tok != "" && !isInternalHeader(tok) && !isClientIPHeader(tok) {
					keep = append(keep, tok)
				}
			}
		}
		r.Header.Del("Connection")
		if len(keep) > 0 {
			r.Header.Set("Connection", strings.Join(keep, ", "))
		}
	}
	stripCookie(r, challenge.CookieName) // the origin never needs it, and it would defeat caching
	stripCookie(r, testCookie)
	restoreReferer(w, r)
	r.Header.Set("X-Bebbanburg-Action", d.Action)
	r.Header.Set("X-Bebbanburg-Score", strconv.Itoa(d.Score))
	if len(d.Reasons) > 0 {
		r.Header.Set("X-Bebbanburg-Reasons", strings.Join(d.Reasons, ","))
	}
	if f.tls != nil {
		r.Header.Set("X-Bebbanburg-Ja4", f.tls.JA4.Full)
	}
	if f.h2 != "" {
		r.Header.Set("X-Bebbanburg-H2", f.h2)
		if f.tls != nil && f.tls.TCPRTT > 0 {
			r.Header.Set("X-Bebbanburg-Rtt", "tcp="+strconv.FormatInt(f.tls.TCPRTT.Milliseconds(), 10)+"ms tls="+strconv.FormatInt(f.tls.Handshake.Milliseconds(), 10)+"ms")
		}
		if f.st != nil {
			if hf := f.st.HTTP(); hf != nil && hf.HeadersPrio != "" {
				r.Header.Set("X-Bebbanburg-H2-Prio", hf.HeadersPrio)
			}
		}
	}
	if f.asn.ASN != 0 {
		r.Header.Set("X-Bebbanburg-Asn", strconv.Itoa(f.asn.ASN))
	}
	if f.cc != "" {
		r.Header.Set("X-Bebbanburg-Country", f.cc)
	}
	if f.tcp != nil {
		r.Header.Set("X-Bebbanburg-Ja4t", f.tcp.JA4T)
		if f.tcp.OS != "" {
			r.Header.Set("X-Bebbanburg-Tcp-Os", f.tcp.OS)
		}
	}
	e.Next.ServeHTTP(w, r)
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// Edited as text: re-serialising would drop cookies Go considers malformed.
func stripCookie(r *http.Request, name string) {
	vals := r.Header.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if k, _, _ := strings.Cut(p, "="); strings.TrimSpace(k) == name {
				continue
			}
			keep = append(keep, p)
		}
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}
