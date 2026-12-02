package challenge

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClearanceDualStack(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{ClearanceTTL: time.Hour, BindV4Bits: 24, BindV6Bits: 48})
	fp := is.FPBinding("ja4", "h2", "ua")
	v4 := netip.MustParseAddr("203.0.113.7")
	v6 := netip.MustParseAddr("2001:db8:1:2::5")
	c, _ := is.Clearance(fp, "", v4)

	if ok, r, _ := is.CheckClearance(c, fp, "", netip.MustParseAddr("203.0.113.99")); !ok || r != "" {
		t.Fatal("same /24 must pass without refresh")
	}
	if ok, _, _ := is.CheckClearance(c, fp, "", netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatal("other IPv4 prefix must fail")
	}
	ok, refreshed, _ := is.CheckClearance(c, fp, "", v6)
	if !ok || refreshed == "" {
		t.Fatal("first IPv6 use should fill the v6 slot")
	}
	if ok, _, _ := is.CheckClearance(refreshed, fp, "", v6); !ok {
		t.Fatal("refreshed cookie must pass on IPv6")
	}
	if ok, _, _ := is.CheckClearance(refreshed, fp, "", v4); !ok {
		t.Fatal("refreshed cookie must still pass on IPv4")
	}
	if ok, _, _ := is.CheckClearance(refreshed, fp, "", netip.MustParseAddr("2001:db8:9::1")); ok {
		t.Fatal("other IPv6 /48 must fail once the slot is set")
	}
	if ok, _, _ := is.CheckClearance(c, is.FPBinding("ja4", "other-h2", "ua"), "", v4); ok {
		t.Fatal("other client stack must fail")
	}
	if ok, _, _ := is.CheckClearance(c+"x", fp, "", v4); ok {
		t.Fatal("tampered cookie must fail")
	}

	_, h4 := is.prefixHash(v4)
	old := time.Now().Add(-SlotFillWindow - time.Minute)
	stale := is.clearance("id", old.Unix(), time.Now().Add(time.Hour).Unix(), fp, h4, "", "")
	if ok, _, _ := is.CheckClearance(stale, fp, "", v4); !ok {
		t.Fatal("old cookie must still pass on its own network")
	}
	if ok, _, _ := is.CheckClearance(stale, fp, "", v6); ok {
		t.Fatal("empty slot filled after the window")
	}
}

func TestClearanceTCPOS(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{ClearanceTTL: time.Hour, BindOS: true})
	fp := is.FPBinding("ja4", "h2", "ua")
	ip := netip.MustParseAddr("203.0.113.7")
	c, _ := is.Clearance(fp, "apple", ip)
	for os, want := range map[string]bool{"apple": true, "": true, "linux": false, "windows": false} {
		if ok, _, _ := is.CheckClearance(c, fp, os, ip); ok != want {
			t.Errorf("earned on apple, used on %q: %v", os, ok)
		}
	}
	unseen, _ := is.Clearance(fp, "", ip)
	if ok, _, _ := is.CheckClearance(unseen, fp, "linux", ip); !ok {
		t.Error("a cookie earned without a SYN must not bind")
	}

	// A v2 cookie from before the upgrade stays valid.
	v2 := is.sign("clr", "v2~id~"+strconv.FormatInt(time.Now().Unix(), 10)+"~"+strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)+"~"+fp+"~~")
	if ok, _, _ := is.CheckClearance(v2, fp, "linux", ip); !ok {
		t.Error("v2 cookie rejected")
	}

	is.SetConfig(Config{ClearanceTTL: time.Hour})
	if ok, _, _ := is.CheckClearance(c, fp, "linux", ip); !ok {
		t.Error("bind_tcp_os off must not bind")
	}
	if off, _ := is.Clearance(fp, "apple", ip); !strings.HasSuffix(mustOpen(t, is, off), "~") {
		t.Error("bind_tcp_os off must not record the stack")
	}
}

func mustOpen(t *testing.T, is *Issuer, v string) string {
	p, ok := is.open("clr", v)
	if !ok {
		t.Fatal("cookie does not open")
	}
	return p
}
