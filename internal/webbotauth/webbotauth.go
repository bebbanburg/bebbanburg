// Package webbotauth verifies Web Bot Auth: HTTP Message Signatures (RFC
// 9421) that AI agents and crawlers add to prove who runs them
// (draft-meunier-web-bot-auth-architecture-05), with keys from the signer's
// directory (draft-meunier-http-message-signatures-directory-05).
//
// A verified signature names the directory's host. Anyone can host a
// directory, so it identifies the operator; it does not make a request good.
package webbotauth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	Tag           = "web-bot-auth"
	wellKnown     = "/.well-known/http-message-signatures-directory"
	maxDirectory  = 256 << 10
	maxSkew       = 60 * time.Second
	minCache      = 5 * time.Minute
	maxCache      = 24 * time.Hour
	failCache     = 10 * time.Minute
	maxCached     = 1024
	fetchesPerMin = 30
)

// Failure reasons. The first four mean the signature itself is wrong; the
// rest that it could not be checked.
const (
	Malformed    = "malformed"
	Expired      = "expired"
	UnknownKey   = "unknown-key"
	BadSignature = "bad-signature"
	Unsupported  = "unsupported"
	NoAgent      = "no-agent"
	Directory    = "directory"
	Busy         = "busy"
)

func Forged(reason string) bool {
	return reason == Malformed || reason == Expired || reason == UnknownKey || reason == BadSignature
}

type Result struct {
	Present bool   // the request carries a web-bot-auth signature
	Agent   string // directory host, when verified
	Err     string
}

type Verifier struct {
	// Fetch returns a directory body and how long it may be cached. Nil means
	// an HTTPS fetch that only connects to public addresses.
	Fetch func(ctx context.Context, url string) ([]byte, time.Duration, error)
	Now   func() time.Time

	mu      sync.Mutex
	cache   map[string]*entry
	fetched []time.Time
}

type entry struct {
	ready chan struct{}
	keys  map[string]ed25519.PublicKey // by JWK thumbprint
	err   error
	until time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) Verify(ctx context.Context, r *http.Request) Result {
	inputs, err := parseDictionary(strings.Join(r.Header.Values("Signature-Input"), ", "))
	if err != nil {
		return Result{}
	}
	var in *member
	for i := range inputs {
		if t, _ := inputs[i].param("tag"); t == Tag && inputs[i].list != nil {
			in = &inputs[i]
			break
		}
	}
	if in == nil {
		return Result{}
	}
	res := Result{Present: true}
	fail := func(why string) Result { res.Err = why; return res }

	sigs, err := parseDictionary(strings.Join(r.Header.Values("Signature"), ", "))
	if err != nil {
		return fail(Malformed)
	}
	var sig []byte
	for _, m := range sigs {
		if m.key == in.key && m.item != nil {
			sig, _ = m.item.val.([]byte)
		}
	}
	created, ok1 := intParam(*in, "created")
	expires, ok2 := intParam(*in, "expires")
	keyid, ok3 := strParam(*in, "keyid")
	if sig == nil || !ok1 || !ok2 || !ok3 {
		return fail(Malformed)
	}
	if alg, ok := strParam(*in, "alg"); ok && alg != "ed25519" {
		return fail(Unsupported)
	}
	now := v.now()
	if now.Add(maxSkew).Unix() < created || now.Add(-maxSkew).Unix() > expires {
		return fail(Expired)
	}

	agents, agentRaw := []member(nil), strings.TrimSpace(strings.Join(r.Header.Values("Signature-Agent"), ", "))
	if agentRaw != "" {
		agents, _ = parseDictionary(agentRaw)
	}
	base, alt, dir, err := signatureBase(r, *in, agents, agentRaw)
	if err != nil {
		return fail(Malformed)
	}
	if dir == "" {
		return fail(NoAgent)
	}
	u, err := url.Parse(dir)
	if err != nil {
		return fail(Malformed)
	}
	if u.Scheme != "https" || u.Host == "" { // data: directories vouch for themselves; http: can be rewritten
		return fail(Unsupported)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = wellKnown
	}
	keys, err := v.directory(ctx, u.String())
	if err != nil {
		if errors.Is(err, errBusy) {
			return fail(Busy)
		}
		return fail(Directory)
	}
	pub, ok := keys[keyid]
	if !ok {
		return fail(UnknownKey)
	}
	if !ed25519.Verify(pub, []byte(base), sig) && (alt == "" || !ed25519.Verify(pub, []byte(alt), sig)) {
		return fail(BadSignature)
	}
	res.Agent = strings.ToLower(u.Hostname())
	return res
}

func intParam(m member, k string) (int64, bool) {
	v, ok := m.param(k)
	n, ok2 := v.(int64)
	return n, ok && ok2
}

func strParam(m member, k string) (string, bool) {
	v, ok := m.param(k)
	s, ok2 := v.(string)
	return s, ok && ok2
}

// signatureBase builds the RFC 9421 signature base for the covered
// components, and returns the directory URL from the signed Signature-Agent.
//
// RFC 9421 2.1.2 signs a dictionary member's serialized value, quotes
// included. The draft's own test vector A.2.2 signs the bare string instead,
// as its reference implementation does, so alt is the base in that form.
func signatureBase(r *http.Request, in member, agents []member, agentRaw string) (base, alt, dir string, err error) {
	var b, a strings.Builder
	authority, keyed := false, false
	for _, c := range in.list {
		name, ok := c.val.(string)
		if !ok {
			return "", "", "", errSF
		}
		var val, bare string
		switch {
		case name == "signature-agent":
			k, hasKey := c.param("key")
			if len(c.params) > 1 || (len(c.params) == 1 && !hasKey) {
				return "", "", "", errSF
			}
			if !hasKey {
				val = agentRaw // legacy: a single sf-string
				if !strings.HasPrefix(agentRaw, `"`) {
					return "", "", "", errSF
				}
				p := &parser{s: agentRaw}
				s, err := p.str()
				if err != nil || !p.eof() {
					return "", "", "", errSF
				}
				dir = s
				break
			}
			for _, m := range agents {
				if m.key == k && m.item != nil {
					s, isStr := m.item.val.(string)
					if !isStr {
						return "", "", "", errSF
					}
					val, bare, dir, keyed = m.raw, s, s, true
				}
			}
			if !keyed {
				return "", "", "", errSF
			}
		case len(c.params) > 0:
			return "", "", "", errSF // sf, bs, req, tr: not used by Web Bot Auth
		case strings.HasPrefix(name, "@"):
			v, err := derived(r, name)
			if err != nil {
				return "", "", "", err
			}
			val, authority = v, authority || name == "@authority"
		default:
			vs := r.Header.Values(name)
			if len(vs) == 0 || name != strings.ToLower(name) {
				return "", "", "", errSF
			}
			for i := range vs {
				vs[i] = strings.TrimSpace(vs[i])
			}
			val = strings.Join(vs, ", ")
		}
		if bare == "" {
			bare = val
		}
		b.WriteString(c.raw + ": " + val + "\n")
		a.WriteString(c.raw + ": " + bare + "\n")
	}
	if !authority {
		return "", "", "", errSF // the draft requires @authority, so a signature can't be moved to another site
	}
	b.WriteString(`"@signature-params": ` + in.raw)
	if keyed {
		a.WriteString(`"@signature-params": ` + in.raw)
		alt = a.String()
	}
	return b.String(), alt, dir, nil
}

func derived(r *http.Request, name string) (string, error) {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := strings.ToLower(r.Host)
	if h, p, err := net.SplitHostPort(host); err == nil && ((scheme == "https" && p == "443") || (scheme == "http" && p == "80")) {
		host = h
	}
	switch name {
	case "@authority":
		return host, nil
	case "@method":
		return r.Method, nil
	case "@scheme":
		return scheme, nil
	case "@path":
		if p := r.URL.EscapedPath(); p != "" {
			return p, nil
		}
		return "/", nil
	case "@query":
		return "?" + r.URL.RawQuery, nil
	case "@request-target":
		return r.RequestURI, nil
	case "@target-uri":
		return scheme + "://" + host + r.URL.RequestURI(), nil
	}
	return "", errSF
}

var errBusy = errors.New("directory fetch budget spent")

func (v *Verifier) directory(ctx context.Context, u string) (map[string]ed25519.PublicKey, error) {
	now := v.now()
	v.mu.Lock()
	if v.cache == nil {
		v.cache = map[string]*entry{}
	}
	if e, ok := v.cache[u]; ok && (e.until.IsZero() || now.Before(e.until)) {
		v.mu.Unlock()
		select {
		case <-e.ready:
			v.mu.Lock()
			defer v.mu.Unlock()
			return e.keys, e.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// Any client can name any directory: bound how often we fetch for them.
	cut := 0
	for cut < len(v.fetched) && now.Sub(v.fetched[cut]) > time.Minute {
		cut++
	}
	v.fetched = v.fetched[cut:]
	if len(v.fetched) >= fetchesPerMin {
		v.mu.Unlock()
		return nil, errBusy
	}
	v.fetched = append(v.fetched, now)
	if len(v.cache) >= maxCached {
		for k, e := range v.cache {
			if !e.until.IsZero() && now.After(e.until) {
				delete(v.cache, k)
			}
		}
		for k := range v.cache {
			if len(v.cache) < maxCached/2 {
				break
			}
			delete(v.cache, k)
		}
	}
	e := &entry{ready: make(chan struct{})}
	v.cache[u] = e
	v.mu.Unlock()

	fetch := v.Fetch
	if fetch == nil {
		fetch = publicFetch
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	body, ttl, err := fetch(fctx, u)
	cancel()
	var keys map[string]ed25519.PublicKey
	if err == nil {
		keys, err = parseDirectory(body, now)
	}
	if err != nil {
		ttl = failCache
	}
	v.mu.Lock()
	e.keys, e.err, e.until = keys, err, now.Add(min(max(ttl, minCache), maxCache))
	v.mu.Unlock()
	close(e.ready)
	return keys, err
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Nbf int64  `json:"nbf"`
	Exp int64  `json:"exp"`
}

func parseDirectory(body []byte, now time.Time) (map[string]ed25519.PublicKey, error) {
	var d struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range d.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || (k.Nbf != 0 && now.Unix() < k.Nbf) || (k.Exp != 0 && now.Unix() > k.Exp) {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[Thumbprint(k.X)] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}
	return keys, nil
}

// Thumbprint is the RFC 7638 / RFC 8037 JWK thumbprint of an Ed25519 key.
func Thumbprint(x string) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var publicClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second, Control: publicOnly}).DialContext,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       time.Minute,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || req.URL.Scheme != "https" {
			return errors.New("redirect refused")
		}
		return nil
	},
}

// publicOnly refuses connections to loopback, private and other internal
// addresses after DNS resolution, so a directory URL can't reach our network.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is4() && ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64) {
		return fmt.Errorf("directory at non-public address %s", ip)
	}
	for _, p := range embedsIPv4 {
		if p.Contains(ip) {
			return fmt.Errorf("directory at an address carrying IPv4 %s", ip)
		}
	}
	return nil
}

// NAT64, 6to4 and Teredo addresses reach an IPv4 host, private ones included.
var embedsIPv4 = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func publicFetch(ctx context.Context, u string) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/http-message-signatures-directory+json")
	resp, err := publicClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("directory status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectory))
	if err != nil {
		return nil, 0, err
	}
	return body, maxAge(resp.Header.Get("Cache-Control")), nil
}

func maxAge(cc string) time.Duration {
	for _, d := range strings.Split(cc, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(d), "="); ok && strings.EqualFold(k, "max-age") {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	return time.Hour
}
