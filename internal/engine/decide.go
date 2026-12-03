package engine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/allowlist"
	"github.com/bebbanburg/bebbanburg/internal/bots"
	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/bebbanburg/internal/dataset"
	"github.com/bebbanburg/bebbanburg/internal/goodbots"
	"github.com/bebbanburg/bebbanburg/internal/iprep"
	"github.com/bebbanburg/bebbanburg/internal/knownfp"
	"github.com/bebbanburg/bebbanburg/internal/rulex"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/bebbanburg/internal/webbotauth"
	"github.com/bebbanburg/fingerprint/tcp"
	"github.com/bebbanburg/ua"
)

type evaluation struct {
	ctx   context.Context
	e     *Engine
	r     *http.Request
	rules *store.Rules
	s     store.Settings
	f     *facts
	data  *dataset.Data

	d          Decision
	soft       int
	cleared    bool
	claimed    bool
	forced     bool // a policy rule asks for the challenge
	trusted    bool
	match      allowlist.Match
	scoreCodes []string
	env        *rulex.Env
}

func (e *Engine) decide(ctx context.Context, r *http.Request, rules *store.Rules, f *facts) Decision {
	v := &evaluation{ctx: ctx, e: e, r: r, rules: rules, s: rules.Settings, f: f, data: e.Data()}
	if v.gate() {
		return v.d
	}
	v.signedAgent(ctx)
	if v.identify(ctx) {
		return v.d
	}
	v.passive()
	v.fingerprints()
	v.consistency()
	v.reputation()
	return v.conclude()
}

func (v *evaluation) add(code string) {
	if v.rules.Shadow[code] {
		v.d.Reasons = append(v.d.Reasons, "shadow:"+code)
		return
	}
	if w := v.rules.W(code); w > 0 {
		v.d.Score += w
		v.d.Reasons = append(v.d.Reasons, code)
		if v.rules.Soft[code] {
			v.soft += w
		}
	}
}

func (v *evaluation) end(action, why string) bool {
	v.d.Action = action
	if why != "" {
		v.d.Reasons = append(v.d.Reasons, why)
	}
	return true
}

// signedAgent checks a Web Bot Auth signature. Flag only: a verified one
// names who runs the client, a broken one is a forgery.
func (v *evaluation) signedAgent(ctx context.Context) {
	if !v.s.WebBotAuth || v.r.Header.Get("Signature-Input") == "" {
		return
	}
	r := v.r
	if v.f.tls != nil && r.TLS == nil {
		// TLS ends in the fingerprint listener, so the request can't say it
		// came over https; the signature base needs to.
		r = r.WithContext(ctx)
		r.TLS = &tls.ConnectionState{}
	}
	res := v.e.wba.Verify(ctx, r)
	switch {
	case !res.Present:
	case res.Err == "":
		v.d.Reasons = append(v.d.Reasons, "wba:"+res.Agent)
	case webbotauth.Forged(res.Err):
		v.add("wba-invalid")
		v.d.Reasons = append(v.d.Reasons, "wba-fail:"+res.Err)
	default:
		v.d.Reasons = append(v.d.Reasons, "wba-unchecked:"+res.Err)
	}
}

func (v *evaluation) gate() bool {
	e, r, f, s := v.e, v.r, v.f, v.s
	if v.rules.IPAllow.Contains(f.ip) {
		return v.end(Admit, "ip-allow")
	}
	if v.rules.IPDeny.Contains(f.ip) {
		v.add("ip-deny")
		return v.end(Deny, "")
	}
	// Domain fronting, or a scanner naming another vhost of the backend.
	if e.HostAllowed != nil && !e.HostAllowed(hostOnly(r.Host)) {
		return v.end(Deny, "host-unknown")
	}
	if hp := s.HoneypotPath; hp != "" && strings.HasPrefix(r.URL.Path, hp) {
		v.add("honeypot")
		if mode := r.Header.Get("Sec-Fetch-Mode"); r.Header.Get("Sec-Purpose") != "" || (mode != "" && mode != "navigate") {
			return v.end(Deny, "honeypot-no-ban") // prefetchers and link checkers
		}
		e.ban(f.ip, "honeypot", hp, s.TrapBan, s)
		return v.end(Deny, "")
	}
	if s.TrapsEnabled && r.ProtoMajor == 1 && (r.Method == http.MethodConnect || strings.HasPrefix(r.RequestURI, "http://") || strings.HasPrefix(r.RequestURI, "https://")) {
		v.add("open-proxy-probe") // browsers send these only to a configured proxy
		e.ban(f.ip, "trap", "open proxy probe", s.TrapBan, s)
		return v.end(Deny, "")
	}
	if s.TrapsEnabled {
		if t, hit := store.TrapHit(v.rules.Traps, r.URL.Path, r.RequestURI, f.uaRaw, r.Referer()); hit {
			v.add("trap")
			// A third-party page embedding <img src=".../.env"> makes its
			// visitors hit the trap: deny without banning them.
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" || sfs == "same-site" {
				return v.end(Deny, "trap-cross-site-no-ban")
			}
			// Payload patterns also show up in honest search queries and
			// referrers; scanners send dozens, so ban on the second.
			if t.Match == "contains" && !e.beh.Hit("payload|"+clientKey(f.ip), 10*time.Minute, 2) {
				return v.end(Deny, "trap-payload-first")
			}
			e.ban(f.ip, "trap", t.Match+":"+t.Pattern, s.TrapBan, s)
			return v.end(Deny, "")
		}
	}
	if len(r.Header.Values("User-Agent")) > 1 {
		v.add("hdr-dup-ua")
	}
	if hasDotSegment(r.URL.Path) {
		v.add("path-dot-segment")
		return v.end(Deny, "")
	}
	if e.pen.Load().Banned(clientKey(f.ip)) {
		return v.end(Deny, "penalty-box")
	}
	rlKey := clientKey(f.ip)
	if c, err := r.Cookie(challenge.CookieName); err == nil {
		if ok, refresh, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.osClass(), f.ip); ok {
			if e.sess.revoked(id, time.Now()) {
				v.d.Reasons = append(v.d.Reasons, "clearance-revoked")
			} else {
				v.cleared, v.d.refresh, v.d.clearID = true, refresh, id
				rlKey += "|c:" + id // NAT neighbours get their own buckets
			}
		}
	}
	if !e.lim.Load().Allow(rlKey) {
		return v.end(RateLimit, "rate-limit")
	}
	if v.rates() {
		return true
	}
	if cr, ok := v.rules.Countries[f.cc]; ok && f.cc != "" {
		if cr.Action == "deny" {
			return v.end(Deny, "geo-deny:"+f.cc)
		}
		if cr.Score != 0 {
			v.d.Score += cr.Score
			v.d.Reasons = append(v.d.Reasons, "geo:"+f.cc)
		}
	}
	return false
}

func (v *evaluation) identify(ctx context.Context) bool {
	r, f := v.r, v.f
	if f.uaRaw == "" {
		v.add("ua-empty")
		return v.end(Deny, "")
	}
	for _, m := range v.rules.Deny {
		if _, ok := m.Match(f.uaRaw); ok {
			return v.end(Deny, "ua-deny:"+m.Pattern)
		}
	}
	if v.policy() {
		return true
	}
	if v.forced {
		return false
	}
	if v.data != nil && v.bots(ctx) {
		return true
	}
	if pathExempt(r.URL.Path, v.rules.Exempt) {
		return v.end(Admit, "exempt-path")
	}
	return false
}

// ruleEnv is built once, after the clearance check, for every rule that runs.
func (v *evaluation) ruleEnv() *rulex.Env {
	if v.env != nil {
		return v.env
	}
	f := v.f
	env := &rulex.Env{Req: v.r, IP: f.ip.Unmap(), ASN: f.asn.ASN, Country: f.cc, TLS: f.tls != nil, JA3: ja3Of(*f), H2: f.h2,
		UAFamily: string(f.ua.Family), UABrowser: f.ua.Browser, UAOS: f.ua.OS, Mobile: f.ua.Mobile, Cleared: v.cleared, Bot: v.verifiedBot}
	if f.tls != nil {
		env.JA4 = f.tls.JA4.Full
	}
	if f.tcp != nil {
		env.TCPOS = f.tcp.OS
	}
	if data := v.data; data != nil {
		env.InList = func(name string, ip netip.Addr) bool { return data.IP.InFeed(name, ip) }
	}
	v.env = env
	return env
}

// verifiedBot is Cloudflare's cf.client.bot: a catalogued bot whose IP proves it.
func (v *evaluation) verifiedBot() bool {
	if v.data == nil {
		return false
	}
	for _, b := range v.data.Bots.Match(v.f.uaRaw) {
		if b.Verifiable() && v.e.verifyBot(v.ctx, v.data, b, v.f.ip, v.f.asn.ASN) {
			return true
		}
	}
	return false
}

func (v *evaluation) rates() bool {
	now := time.Now()
	for i := range v.rules.Rates {
		rr := &v.rules.Rates[i]
		if rr.Action == "challenge" && v.cleared {
			continue
		}
		if rr.Expr != nil && !rr.Expr.Match(v.ruleEnv()) {
			continue
		}
		over, retry := v.e.windows.Hit(rr.Name+"\x00"+v.rateKey(rr), rr.Requests, rr.Period, rr.Timeout, now)
		if !over {
			continue
		}
		why := "rate:" + rr.Name
		switch rr.Action {
		case "ratelimit":
			v.d.retry = retry
			return v.end(RateLimit, why)
		case "deny":
			return v.end(Deny, why)
		case "challenge":
			v.forced = true
		}
		v.d.Reasons = append(v.d.Reasons, why)
	}
	return false
}

func (v *evaluation) rateKey(rr *store.RateRule) string {
	var b strings.Builder
	for i, k := range rr.Keys {
		if i > 0 {
			b.WriteByte(0)
		}
		switch k.Kind {
		case "ip":
			b.WriteString(clientKey(v.f.ip))
		case "asn":
			b.WriteString(strconv.Itoa(v.f.asn.ASN))
		case "country":
			b.WriteString(v.f.cc)
		case "host":
			b.WriteString(hostOnly(v.r.Host))
		case "path":
			b.WriteString(v.r.URL.Path)
		case "ja4":
			b.WriteString(v.f.ja4)
		case "h2":
			b.WriteString(v.f.h2)
		case "ua":
			b.WriteString(v.f.uaRaw)
		case "header":
			b.WriteString(strings.Join(v.r.Header.Values(k.Name), ","))
		case "cookie":
			if c, err := v.r.Cookie(k.Name); err == nil {
				b.WriteString(c.Value)
			}
		case "query":
			b.WriteString(strings.Join(v.r.URL.Query()[k.Name], ","))
		}
	}
	if b.Len() > 64 { // long header values would make the counter map large
		sum := sha256.Sum256([]byte(b.String()))
		return hex.EncodeToString(sum[:16])
	}
	return b.String()
}

func (v *evaluation) policy() bool {
	for i := range v.rules.Policy {
		p := &v.rules.Policy[i]
		if !p.Match(v.ruleEnv()) {
			continue
		}
		switch p.Action {
		case "score":
			v.d.Score += p.Weight
			v.d.Reasons = append(v.d.Reasons, "rule:"+p.Name)
		case "admit":
			return v.end(Admit, "rule:"+p.Name)
		case "deny":
			return v.end(Deny, "rule:"+p.Name)
		case "challenge":
			v.forced = true
			v.d.Reasons = append(v.d.Reasons, "rule:"+p.Name)
			return false
		}
	}
	return false
}

func (v *evaluation) bots(ctx context.Context) bool {
	e, r, f, data := v.e, v.r, v.f, v.data
	matched := data.Bots.Match(f.uaRaw)

	var overridden []*bots.Bot
	for _, b := range matched {
		if b.Override {
			overridden = append(overridden, b)
		}
	}
	if len(overridden) > 0 {
		matched = overridden
	}
	var denyBot, allowBot *bots.Bot
	failedVerified, failedAllow := false, false
	for _, b := range matched {
		switch b.Action {
		case bots.AllowVerified, bots.Allow:
			if b.Verifiable() {
				if e.verifyBot(ctx, data, b, f.ip, f.asn.ASN) {
					return v.end(Admit, "bot-verified:"+b.Name)
				}
				if b.Action == bots.AllowVerified {
					failedVerified = true
				} else {
					failedAllow = true
				}
			} else if b.Action == bots.Allow && allowBot == nil {
				allowBot = b
			}
		case bots.Deny:
			if denyBot == nil {
				denyBot = b
			}
		}
	}
	seen := map[string]bool{}
	for _, b := range matched {
		if b.Action == bots.Score && b.Code != "" && !seen[b.Code] {
			seen[b.Code] = true
			v.scoreCodes = append(v.scoreCodes, b.Code)
		}
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	v.claimed = allowBot != nil || failedAllow
	switch {
	case failedVerified:
		v.add("fake-goodbot")
	case denyBot != nil:
		v.add("ua-bot-deny")
		return v.end(Deny, "bot:"+denyBot.Name)
	case allowBot != nil && safe && !badIP(data, f) && v.s.UnverifiedBotRPM > 0 && e.botLim.Load().Allow("unverified-bots"):
		// Anyone can claim a UA-only identity (link previews, feed readers):
		// admit only reads from clean IPs, within a global budget.
		return v.end(Admit, "bot-allowed:"+allowBot.Name)
	case failedAllow:
		v.add("fake-goodbot")
	}
	return false
}

func (v *evaluation) passive() {
	r, f := v.r, v.f
	if f.tls == nil {
		v.add("no-tls-fp")
	}
	if f.http == nil {
		v.add("no-http-fp")
	} else {
		if f.http.partial {
			v.add("h2-partial")
		}
		if f.tls != nil && ((f.tls.ALPN == "h2") != (f.http.proto == "h2")) {
			v.add("alpn-mismatch")
		}
	}

	automation := false
	for _, m := range v.rules.Automation {
		if _, ok := m.Match(f.uaRaw); ok {
			automation = true
			v.add("ua-automation")
			break
		}
	}
	crawler := false
	if !automation {
		for _, code := range v.scoreCodes {
			v.add(code)
			crawler = crawler || code == "ua-crawler"
		}
	}
	if !crawler && !automation {
		for _, m := range v.rules.Crawler {
			if _, ok := m.Match(f.uaRaw); ok && (f.ua.Family == ua.Unknown || ua.LooksLikeCrawlerUA(f.uaRaw)) {
				crawler = true
				v.add("ua-crawler")
				break
			}
		}
	}
	if f.ua.Family == ua.Unknown && !automation && !crawler {
		v.add("ua-not-browser")
	}
	for _, m := range v.rules.Suspicious {
		if _, ok := m.Match(f.uaRaw); ok {
			v.add("ua-suspicious")
			break
		}
	}
	fired := map[string]bool{}
	for _, hr := range v.rules.Headers {
		if !fired[hr.Code] && hr.Hit(r.Header) {
			fired[hr.Code] = true
			v.add(hr.Code)
		}
	}
	if f.ua.Family != ua.Unknown && f.http != nil && f.http.proto == "h1" {
		v.add("http1")
	}
	// Safari's TLS stack never sends session_ticket (0x0023); impersonation
	// profiles that copy Safari often do. The stable JA4 hides it, JA4_r doesn't.
	if f.ua.Family == ua.WebKit && f.tls != nil && rawHasExt(f.tls.JA4.Raw, "0023") {
		v.add("webkit-session-ticket")
	}
}

func (v *evaluation) fingerprints() {
	e, r, f, data := v.e, v.r, v.f, v.data
	entry, match := e.Allow.Lookup(f.ja4, f.h2)
	v.match, v.trusted = match, match == allowlist.Exact
	netFamily := ua.Unknown
	switch match {
	case allowlist.Exact:
		netFamily = entry.Family
		if f.ua.Family != ua.Unknown && entry.Family != f.ua.Family {
			v.add("allowlist-ua-mismatch")
		}
	case allowlist.JA4Only:
		if f.h2 != "" {
			v.add("h2-mismatch")
		}
	}
	if data != nil && f.tls != nil {
		if fam := v.known(); fam != "" {
			netFamily = fam
		}
	}
	if data != nil && (f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) &&
		!data.Known.VersionFits(f.ja4, f.h2, string(f.ua.Family), engineMajor(f.ua)) {
		v.add("tls-version-mismatch")
		v.trusted = false
	}
	// Key material JA4 never sees. BoringSSL (Chrome) generates a separate X25519
	// key for the hybrid share and a valid GREASE ECH key; NSS (Firefox 132+)
	// reuses the X25519 key. Only for versions that were recorded doing so.
	if f.tls != nil && data != nil && data.Known.Recorded(string(f.ua.Family), engineMajor(f.ua)) {
		k := f.tls.Keys
		for _, c := range []struct {
			code string
			hit  bool
		}{
			{"tls-shared-x25519", f.ua.Family == ua.Chromium && k.SharedX25519},
			{"tls-ech-invalid", f.ua.Family == ua.Chromium && k.ECHEncBad},
			{"tls-split-x25519", f.ua.Family == ua.Gecko && k.SplitX25519},
		} {
			if c.hit {
				v.add(c.code)
				v.trusted = false
			}
		}
	}
	if f.tls != nil && pqEraWrong(f.ua, f.tls.Keys.Hybrid) {
		v.add("tls-pq-era")
		v.trusted = false
	}
	if match == allowlist.None && !v.trusted && f.ja4 != "" {
		v.add("ja4-unknown")
		e.Allow.RecordUnknown(f.ja4, f.h2, f.ua.Family, f.ua.Label())
	}
	if netFamily == ua.Unknown && f.http != nil {
		netFamily = v.rules.H2Families[f.http.pseudo]
	}
	f.family = netFamily
	if netFamily != ua.Unknown && f.ua.Family != ua.Unknown && netFamily != f.ua.Family && match != allowlist.Exact {
		v.add("family-mismatch")
	}
	for _, code := range ua.CheckHeaders(f.ua, r.Header) {
		v.add(code)
	}
	// Only navigations are judged: Chrome orders fetch/XHR headers differently.
	if data != nil && f.http != nil && f.http.proto == "h2" && len(f.http.headerOrder) > 0 &&
		(f.http.fetchMode == "navigate" || f.http.fetchMode == "") &&
		(f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) &&
		!knownfp.OrderConsistent(f.http.headerOrder, data.Known.HeaderOrders(string(f.ua.Family), engineMajor(f.ua))) {
		v.add("hdr-order-mismatch")
	}
	// Only a top-level navigation opening the connection: other request types,
	// prefetches and later streams carry other priorities.
	if data != nil && f.http != nil && f.http.proto == "h2" && !f.http.partial &&
		f.http.fetchMode == "navigate" && f.http.fetchDest == "document" && !f.http.prefetch &&
		(f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) {
		if refs := data.Known.HeadersPrios(string(f.ua.Family), engineMajor(f.ua)); len(refs) > 0 && !slices.Contains(refs, f.http.headersPrio) {
			v.add("h2-prio-mismatch")
		}
	}
	if f.ua.Family != ua.Unknown && rawTarget(r.RequestURI) {
		v.add("raw-target")
	}
}

// The hybrid key share dates a TLS stack, and JA4 hides it: Chrome 127 to 140
// share one JA4 though 131 swapped Kyber (0x6399) for ML-KEM (0x11ec). An
// impersonation profile kept under a newer UA, or a newer browser under an old
// UA, shows. The bounds leave a few releases for staged rollouts.
func pqEraWrong(u ua.Info, hybrid uint16) bool {
	const kyber, mlkem = 0x6399, 0x11ec
	switch major := engineMajor(u); {
	case major <= 0:
		return false
	case u.Family == ua.Chromium:
		return hybrid == kyber && major >= 133 || hybrid == mlkem && major <= 127
	case u.Family == ua.Gecko:
		return hybrid == kyber && major >= 135 || hybrid == mlkem && major <= 127
	}
	return false
}

// Browsers percent-encode these bytes in every path and query (the WHATWG
// query percent-encode set); HTTP libraries often pass them through raw.
func rawTarget(uri string) bool {
	for i := 0; i < len(uri); i++ {
		switch c := uri[i]; {
		case c <= ' ', c == '"', c == '<', c == '>', c >= 0x7f:
			return true
		}
	}
	return false
}

func (v *evaluation) known() ua.Family {
	f, data := v.f, v.data
	browser, tool, malware := false, false, false
	famMatch := f.ua.Family == ua.Unknown
	for _, k := range data.Known.Lookup(f.tls.JA4.Full, f.ja4) {
		switch k.Kind {
		case "browser":
			browser = true
			famMatch = famMatch || k.Family == "" || ua.Family(k.Family) == f.ua.Family
		case "malware":
			malware = true
		case "library", "tool":
			tool = true
		}
	}
	switch {
	case malware && !browser:
		v.add("ja4-known-malware")
	case tool && !browser:
		v.add("ja4-known-tool")
	}
	var j3browser, j3tool, j3malware bool
	for _, k := range data.Known.LookupJA3(f.tls.JA4.JA3) {
		switch k.Kind {
		case "browser":
			j3browser = true
		case "malware":
			j3malware = true
		case "tool", "library":
			j3tool = true
		}
	}
	switch {
	case j3malware && !j3browser:
		v.add("ja3-known-malware")
	case j3tool && !j3browser:
		v.add("ja3-known-tool")
	}
	if browser && !famMatch && v.match != allowlist.Exact {
		v.add("known-browser-mismatch")
	}
	if _, ok := data.Known.ToolTuple(f.ja4, f.h2); ok && v.match != allowlist.Exact {
		v.add("tuple-known-tool")
	}
	if kb, ok := data.Known.ExactBrowser(f.ja4, f.h2); ok && v.match == allowlist.None {
		if v.s.TrustKnownBrowsers && (kb.Family == "" || ua.Family(kb.Family) == f.ua.Family) {
			v.trusted = true
		}
		return ua.Family(kb.Family)
	}
	return ""
}

func (v *evaluation) consistency() {
	e, f, s := v.e, v.f, v.s
	// A SOCKS/CONNECT proxy ends TCP near us; TLS continues to the client.
	if f.tls != nil && f.tls.TCPRTT > 0 {
		if extra := f.tls.Handshake - f.tls.TCPRTT; extra > 80*time.Millisecond && f.tls.Handshake > 3*f.tls.TCPRTT {
			v.add("rtt-proxy")
		}
	}
	if f.ja4 != "" && s.UARotationMax > 0 && s.UARotationWindow > 0 {
		key := clientKey(f.ip) + "|" + f.ja4 + "|" + f.h2
		if f.tcp != nil {
			key += "|" + f.tcp.JA4T
		}
		// Count browser/OS identities, not strings: CGNAT neighbours differ
		// only in version.
		ident := f.uaRaw
		if f.ua.Browser != "" {
			ident = f.ua.Browser + "|" + f.ua.OS + "|" + strconv.FormatBool(f.ua.Mobile)
		}
		n, fams := e.rot.observe(key, ident, f.ua.Family, s.UARotationWindow)
		switch {
		case fams > 1:
			v.add("ua-rotation-family")
		case n > s.UARotationMax:
			v.add("ua-rotation")
		}
	}
	v.versions()
	v.tcp()
}

// Only Chromium and Gecko ship their own TLS; Safari uses the OS's.
func (v *evaluation) versions() {
	e, f, s := v.e, v.f, v.s
	if f.ja4 == "" || f.ua.Browser == "" || f.ua.Major == 0 || (f.ua.Family != ua.Chromium && f.ua.Family != ua.Gecko) {
		return
	}
	vr, ok := e.Allow.VersionRangeFor(f.ja4, f.ua.Browser)
	if !ok || vr.Passes < s.VersionMinPasses {
		return
	}
	if f.ua.Major < vr.Min-s.VersionTolerance {
		v.add("ua-version-mismatch")
	}

	if f.ua.Major > vr.Max+s.VersionTolerance {
		if next, ok := e.Allow.NewerGeneration(f.ua.Browser, vr.Max, s.VersionMinPasses); ok && f.ua.Major >= next {
			v.add("ua-version-stale-tls")
		}
	}
}

func (v *evaluation) tcp() {
	f, data := v.f, v.data
	if f.tcp == nil {
		return
	}
	if f.tcp.Tool {
		v.add("tcp-tool")
	}
	if data != nil {
		tool, other := false, false
		for _, k := range data.Known.LookupJA4T(f.tcp.JA4T) {
			switch k.Kind {
			case "tool", "library", "malware":
				tool = true
			default: // ordinary OS stacks share this JA4T
				other = true
			}
		}
		if tool && !other {
			v.add("ja4t-known-tool")
		}
	}
	if uaOS := tcp.OSFamily(v.f.ua.OS); f.tcp.OS != "" && f.tcp.OS != "other" && uaOS != "" && uaOS != "other" && f.tcp.OS != uaOS {
		v.add("tcp-os-mismatch")
		// Safari uses Apple's own stack. Other stacks in front of an Apple UA
		// are proxies, except iCloud Private Relay and carrier middleboxes.
		if uaOS == "apple" && !f.asn.Mobile && (data == nil || !data.IP.InFeed("icloud-private-relay", f.ip)) {
			v.add("tcp-apple-mismatch")
		}
	}
}

// Non-public addresses are skipped because bogon lists contain them.
func (v *evaluation) reputation() {
	f, data := v.f, v.data
	if data == nil || !publicIP(f.ip) {
		return
	}
	hits := data.IP.Lookup(f.ip)
	if f.asn.Score > 0 {
		hits = append(hits, iprep.Hit{Feed: "asn" + strconv.Itoa(f.asn.ASN), Category: f.asn.Category, Score: f.asn.Score})
	}
	sc, why := iprep.CategoryScore(hits)
	v.d.Score += sc
	v.d.Reasons = append(v.d.Reasons, why...)
}

// A cleared client is admitted even if shared-network signals piled up (hard
// denies have already returned); soft weights alone never deny.
func (v *evaluation) conclude() Decision {
	s := v.s
	switch {
	case v.cleared:
		v.end(Admit, "clearance")
	case v.d.Score >= s.DenyAt && v.d.Score-v.soft >= s.DenyAt:
		v.end(Deny, "")
	case s.AdmitOnFingerprint && v.trusted && !v.forced && v.d.Score < s.AdmitBelow:
		v.end(Admit, "fingerprint")
	default:
		v.end(Challenge, "")
	}
	if v.d.Action == Challenge && s.NoJS && v.trusted && v.d.Score == 0 && v.r.Method == http.MethodGet && !badIP(v.data, v.f) {
		v.d.nojs = true
	}
	// Slack and iMessage previews can't be verified, so whoever claims one
	// gets the page's title and Open Graph tags and nothing more.
	if v.claimed && v.s.PreviewCards && v.d.Action != Admit && (v.r.Method == http.MethodGet || v.r.Method == http.MethodHead) {
		v.d.card = true
		v.d.Reasons = append(v.d.Reasons, "preview-card")
	}
	return v.d
}

func (e *Engine) verifyBot(ctx context.Context, d *dataset.Data, b *bots.Bot, ip netip.Addr, asn int) bool {
	for _, a := range b.VerifyASNs {
		if asn != 0 && asn == a {
			return true
		}
	}
	for _, f := range b.VerifyFeeds {
		if d.IP.InFeed(f, ip) {
			return true
		}
	}
	if len(b.VerifyDNS) > 0 {
		return e.DNS.Verify(ctx, goodbots.Bot{Name: b.Name, Suffixes: b.VerifyDNS}, ip)
	}
	return false
}

func pathExempt(p string, prefixes []string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(p, x) {
			return true
		}
	}
	return false
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func badIP(d *dataset.Data, f *facts) bool {
	if d == nil {
		return false
	}
	for _, h := range d.IP.Lookup(f.ip) {
		switch h.Category {
		case "drop", "malware", "abuse", "scanner", "proxy", "tor", "crowdsec":
			return true
		}
	}
	return f.asn.Category == "drop"
}

func rawHasExt(raw, ext string) bool {
	parts := strings.SplitN(raw, "_", 4)
	if len(parts) < 3 {
		return false
	}
	for _, e := range strings.Split(parts[2], ",") {
		if e == ext {
			return true
		}
	}
	return false
}
