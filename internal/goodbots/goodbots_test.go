package goodbots

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

type fakeDNS struct {
	ptr     map[string][]string
	ptrErr  error
	fwd     map[string][]netip.Addr
	fwdErr  error
	lookups atomic.Int32
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.lookups.Add(1)
	if f.ptrErr != nil {
		return nil, f.ptrErr
	}
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

func (f *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if f.fwdErr != nil {
		return nil, f.fwdErr
	}
	if a, ok := f.fwd[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func verifier(r resolver) *Verifier {
	c, _ := lru.New[string, verdict](100)
	return &Verifier{resolver: r, ttl: 24 * time.Hour, cache: c, inflight: map[string]*call{}}
}

var googlebot = Bot{Name: "googlebot", Suffixes: []string{".googlebot.com", ".google.com"}}

func TestForwardConfirmed(t *testing.T) {
	ip := netip.MustParseAddr("66.249.66.1")
	dns := &fakeDNS{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}, "203.0.113.9": {"crawl-1.googlebot.com."}},
		fwd: map[string][]netip.Addr{"crawl-66-249-66-1.googlebot.com": {ip}, "crawl-1.googlebot.com": {ip}},
	}
	v := verifier(dns)
	if !v.Verify(context.Background(), googlebot, ip) {
		t.Fatal("real Googlebot rejected")
	}
	// A PTR anyone can set, pointing at a name that resolves elsewhere.
	if v.Verify(context.Background(), googlebot, netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("PTR without forward confirmation accepted")
	}
}

// A DNS outage must not mark a real crawler as fake for a day.
func TestDNSFailureCachedBriefly(t *testing.T) {
	ip := netip.MustParseAddr("66.249.66.1")
	for _, tc := range []struct {
		name string
		dns  *fakeDNS
		long bool
	}{
		{"servfail", &fakeDNS{ptrErr: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}, false},
		{"forward servfail", &fakeDNS{ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}}, fwdErr: &net.DNSError{Err: "server misbehaving"}}, false},
		{"no PTR", &fakeDNS{}, true},
		{"wrong domain", &fakeDNS{ptr: map[string][]string{"66.249.66.1": {"vm.example.net."}}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verifier(tc.dns)
			if v.Verify(context.Background(), googlebot, ip) {
				t.Fatal("verified")
			}
			c, _ := v.cache.Get("googlebot|" + ip.String())
			if long := time.Until(c.exp) > time.Hour; long != tc.long {
				t.Errorf("cached for %v, want long=%v", time.Until(c.exp).Round(time.Minute), tc.long)
			}
		})
	}
}

func TestSuffixWholeLabels(t *testing.T) {
	for _, tc := range []struct {
		host, sfx string
		want      bool
	}{
		{"crawl.pinterest.com", "pinterest.com", true},
		{"pinterest.com", "pinterest.com", true},
		{"evilpinterest.com", "pinterest.com", false},
		{"crawl.pinterest.com", ".pinterest.com", true},
		{"evilpinterest.com", ".pinterest.com", false},
		{"crawl-1.googlebot.com", ".GoogleBot.com", true},
	} {
		if got := hasSuffix(tc.host, []string{tc.sfx}); got != tc.want {
			t.Errorf("hasSuffix(%q, %q) = %v", tc.host, tc.sfx, got)
		}
	}
}
