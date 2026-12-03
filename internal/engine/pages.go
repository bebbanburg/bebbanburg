package engine

import (
	"compress/gzip"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
)

const (
	// Set with the challenge page and required at verify: a browser that
	// drops cookies would otherwise pass, lose the clearance and loop.
	testCookie = challenge.CookieName + "_ck"
	// The Referer the challenge page was reached with, restored to the
	// backend on the first page after the check (the redirect replaces it).
	refCookie = challenge.CookieName + "_ref"
	maxRef    = 2048
)

func setTestCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: testCookie, Value: "1", Path: "/", MaxAge: 3600,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

func rememberReferer(w http.ResponseWriter, r *http.Request) {
	ref := r.Referer()
	if len(ref) > maxRef || !crossSite(ref, r.Host) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: refCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(ref)), Path: "/", MaxAge: 600,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// restoreReferer puts the remembered Referer on the first navigation after
// the check, which arrives with the challenge page (this site) as Referer.
// The cookie is the client's word, like any Referer header.
func restoreReferer(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(refCookie)
	if err != nil {
		return
	}
	stripCookie(r, refCookie)
	if !wantsHTML(r) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: refCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	if crossSite(r.Referer(), r.Host) {
		return // a newer outside link wins
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if ref := string(b); err == nil && len(ref) <= maxRef && crossSite(ref, r.Host) {
		r.Header.Set("Referer", ref)
	}
}

// crossSite: ref is an absolute http(s) URL on another host than host.
func crossSite(ref, host string) bool {
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return false
	}
	return !strings.EqualFold(hostOnly(u.Host), hostOnly(host))
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// compressed returns where to write a page body, gzipped when the client
// accepts it. Call before WriteHeader; close the returned closer after.
func compressed(w http.ResponseWriter, r *http.Request) (io.Writer, func()) {
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Method == http.MethodHead || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		return w, func() {}
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Del("Content-Length")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	return gz, func() { gz.Close() }
}

func acceptsGzip(ae string) bool {
	for _, part := range strings.Split(ae, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		q := strings.ReplaceAll(strings.ToLower(params), " ", "")
		return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
	}
	return false
}
