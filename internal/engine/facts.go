package engine

import (
	"net/http"
	"net/netip"
	"sync/atomic"

	"github.com/bebbanburg/bebbanburg/internal/asn"
	"github.com/bebbanburg/fingerprint/listener"
	"github.com/bebbanburg/fingerprint/tcp"
	"github.com/bebbanburg/ua"
)

type facts struct {
	ip     netip.Addr
	tls    *listener.TLSInfo
	http   *httpFP
	ua     ua.Info
	uaRaw  string
	ja4    string
	h2     string
	asn    asn.Info
	family ua.Family
	st     *listener.State
	tcp    *tcp.Match
	cc     string
}

type httpFP struct {
	proto, akamai, pseudo string
	partial               bool
	headerOrder           []string
	fetchMode, fetchDest  string
	prefetch              bool
	headersPrio           string
}

func (e *Engine) gather(r *http.Request) facts {
	f := facts{uaRaw: r.UserAgent()}
	if len(f.uaRaw) > maxUA { // real UAs are < 512 bytes; bound all UA work
		f.uaRaw = f.uaRaw[:maxUA]
	}
	f.ua = ua.Parse(f.uaRaw)
	if st := listener.FromContext(r.Context()); st != nil {
		f.st = st
		f.ip = st.Remote.Addr()
		f.tls = st.TLS()
		if h := st.HTTP(); h != nil {
			f.http = &httpFP{proto: h.Proto, akamai: h.Akamai, pseudo: h.PseudoOrder, partial: h.Partial,
				headerOrder: h.HeaderOrder, fetchMode: h.FetchMode, fetchDest: h.FetchDest, prefetch: h.Prefetch, headersPrio: h.HeadersPrio}
		}
	}
	if !f.ip.IsValid() {
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			f.ip = ap.Addr().Unmap()
		}
	}
	if f.tls != nil {
		f.ja4 = f.tls.JA4.Stable
	}
	if f.http != nil {
		f.h2 = f.http.akamai
	}
	if d := e.Data(); d != nil && publicIP(f.ip) {
		f.asn = d.ASN.Lookup(f.ip)
		f.cc = d.Geo.Country(f.ip)
		if f.st != nil && f.st.SYN() != nil && e.Store.Rules().Settings.TCPFingerprinting {
			m := f.st.TCPMatch.Load()
			if m == nil {
				mm := d.TCP.Classify(f.st.SYN())
				f.st.TCPMatch.Store(&mm)
				m = &mm
			}
			f.tcp = m
		}
	}
	return f
}

const maxUA = 1024

func ja3Of(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.JA3
}

func ja4rOf(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.Raw
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsUnspecified() && !ip.IsMulticast() && !(ip.Is4() && ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64) // 100.64/10 CGNAT
}

var privateWarned atomic.Bool

// A private source address usually means a proxy in front, hiding client IPs and fingerprints.
func (e *Engine) warnPrivate(ip netip.Addr) {
	if !publicIP(ip) && ip.IsValid() && !ip.IsLoopback() && privateWarned.CompareAndSwap(false, true) {
		e.Log.Warn("requests from a private address: is a proxy/load balancer in front of bebbanburg? It must receive client connections directly", "ip", ip.String())
	}
}

// IPv6 clients are keyed by /64: one subscriber can rotate through a whole /64.
func clientKey(ip netip.Addr) string { return listener.ClientKey(ip) }

// osClass is the TCP stack's OS family, or "" when the SYN was not seen or
// matched no family: a generic label can't bind a cookie.
func (f facts) osClass() string {
	if f.tcp == nil || f.tcp.OS == "other" {
		return ""
	}
	return f.tcp.OS
}
