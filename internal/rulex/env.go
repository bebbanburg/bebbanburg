package rulex

import (
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
)

// Env is one request as rules see it. Build it once per request: parsed
// cookies and query arguments are kept for every rule that reads them.
type Env struct {
	Req       *http.Request
	IP        netip.Addr
	ASN       int
	Country   string
	TLS       bool
	JA4       string
	JA3       string
	H2        string
	UAFamily  string
	UABrowser string
	UAOS      string
	Mobile    bool
	TCPOS     string
	Cleared   bool
	// InList says whether ip is in the named list ($name); nil means no lists.
	InList func(name string, ip netip.Addr) bool
	// Bot reports a verified good bot; called only by rules that read it.
	Bot func() bool

	cookies map[string][]string
	args    url.Values
	botDone bool
	bot     bool
}

func (e *Env) cookieMap() map[string][]string {
	if e.cookies == nil {
		e.cookies = map[string][]string{}
		for _, c := range e.Req.Cookies() {
			e.cookies[c.Name] = append(e.cookies[c.Name], c.Value)
		}
	}
	return e.cookies
}

func (e *Env) argMap() url.Values {
	if e.args == nil {
		e.args, _ = url.ParseQuery(e.Req.URL.RawQuery)
		if e.args == nil {
			e.args = url.Values{}
		}
	}
	return e.args
}

func (e *Env) verifiedBot() bool {
	if !e.botDone {
		e.botDone = true
		e.bot = e.Bot != nil && e.Bot()
	}
	return e.bot
}

func (e *Env) inList(name string) bool {
	return e.InList != nil && e.IP.IsValid() && e.InList(name, e.IP)
}

func (e *Env) uriPath() string { return e.Req.URL.Path }

func (e *Env) uri() string {
	if q := e.Req.URL.RawQuery; q != "" {
		return e.Req.URL.Path + "?" + q
	}
	return e.Req.URL.Path
}

func (e *Env) scheme() string {
	if e.TLS || e.Req.TLS != nil {
		return "https"
	}
	return "http"
}

func (e *Env) version() string {
	switch p := e.Req.Proto; p {
	case "HTTP/2.0":
		return "HTTP/2"
	case "HTTP/3.0":
		return "HTTP/3"
	default:
		return p
	}
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func headerNames(e *Env) []string {
	keys := sortedKeys(e.Req.Header)
	for i, k := range keys {
		keys[i] = strings.ToLower(k)
	}
	return keys
}

func headerValues(e *Env) []string {
	var out []string
	for _, k := range sortedKeys(e.Req.Header) {
		out = append(out, e.Req.Header[k]...)
	}
	return out
}

func argNames(e *Env) []string {
	m := e.argMap()
	var out []string
	for _, k := range sortedKeys(m) {
		for range m[k] {
			out = append(out, k)
		}
	}
	return out
}

func argValues(e *Env) []string {
	m := e.argMap()
	var out []string
	for _, k := range sortedKeys(m) {
		out = append(out, m[k]...)
	}
	return out
}

func extension(p string) string {
	ext := path.Ext(p)
	if ext == "" || strings.Contains(ext, "/") {
		return ""
	}
	return strings.ToLower(ext[1:])
}

func str(f func(*Env) string) operand    { return operand{k: kString, s: f} }
func strs(f func(*Env) []string) operand { return operand{k: kStrings, ss: f} }
func boolean(f func(*Env) bool) operand  { return operand{k: kBool, b: f} }

// Field names follow Cloudflare's where one exists; bebbanburg.* are ours.
var fields = map[string]operand{
	"http.request.method":             str(func(e *Env) string { return e.Req.Method }),
	"http.request.uri":                str((*Env).uri),
	"http.request.uri.path":           str((*Env).uriPath),
	"http.request.uri.path.extension": str(func(e *Env) string { return extension(e.Req.URL.Path) }),
	"http.request.uri.query":          str(func(e *Env) string { return e.Req.URL.RawQuery }),
	"http.request.full_uri": str(func(e *Env) string {
		return e.scheme() + "://" + e.Req.Host + e.Req.URL.RequestURI()
	}),
	"http.request.version":       str((*Env).version),
	"http.host":                  str(func(e *Env) string { return hostOnly(e.Req.Host) }),
	"http.user_agent":            str(func(e *Env) string { return e.Req.UserAgent() }),
	"http.referer":               str(func(e *Env) string { return e.Req.Referer() }),
	"http.cookie":                str(func(e *Env) string { return strings.Join(e.Req.Header.Values("Cookie"), "; ") }),
	"http.x_forwarded_for":       str(func(e *Env) string { return strings.Join(e.Req.Header.Values("X-Forwarded-For"), ", ") }),
	"raw.http.request.uri":       str(func(e *Env) string { return e.Req.RequestURI }),
	"raw.http.request.uri.path":  str(func(e *Env) string { return e.Req.URL.EscapedPath() }),
	"raw.http.request.uri.query": str(func(e *Env) string { return e.Req.URL.RawQuery }),
	"http.request.headers": {k: kMap, m: func(e *Env, key string) []string {
		return e.Req.Header.Values(key)
	}},
	"http.request.headers.names":  strs(headerNames),
	"http.request.headers.values": strs(headerValues),
	"http.request.cookies": {k: kMap, m: func(e *Env, key string) []string {
		return e.cookieMap()[key]
	}},
	"http.request.uri.args": {k: kMap, m: func(e *Env, key string) []string {
		return e.argMap()[key]
	}},
	"http.request.uri.args.names":    strs(argNames),
	"http.request.uri.args.values":   strs(argValues),
	"ip.src":                         {k: kIP, ip: func(e *Env) netip.Addr { return e.IP }},
	"ip.src.asnum":                   {k: kInt, i: func(e *Env) int64 { return int64(e.ASN) }},
	"ip.geoip.asnum":                 {k: kInt, i: func(e *Env) int64 { return int64(e.ASN) }},
	"ip.src.country":                 str(func(e *Env) string { return e.Country }),
	"ip.geoip.country":               str(func(e *Env) string { return e.Country }),
	"ssl":                            boolean(func(e *Env) bool { return e.TLS || e.Req.TLS != nil }),
	"cf.bot_management.ja4":          str(func(e *Env) string { return e.JA4 }),
	"cf.bot_management.ja3_hash":     str(func(e *Env) string { return e.JA3 }),
	"cf.bot_management.verified_bot": boolean((*Env).verifiedBot),
	"cf.client.bot":                  boolean((*Env).verifiedBot),
	"bebbanburg.h2":                  str(func(e *Env) string { return e.H2 }),
	"bebbanburg.ua.family":           str(func(e *Env) string { return e.UAFamily }),
	"bebbanburg.ua.browser":          str(func(e *Env) string { return e.UABrowser }),
	"bebbanburg.ua.os":               str(func(e *Env) string { return e.UAOS }),
	"bebbanburg.ua.mobile":           boolean(func(e *Env) bool { return e.Mobile }),
	"bebbanburg.tcp.os":              str(func(e *Env) string { return e.TCPOS }),
	"bebbanburg.cleared":             boolean(func(e *Env) bool { return e.Cleared }),
}

// KnownFields lists the field names an expression may use.
func KnownFields() []string { return sortedKeys(fields) }

func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
		return h
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		return h[:i]
	}
	return h
}
