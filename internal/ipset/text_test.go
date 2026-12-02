package ipset

import (
	"net/netip"
	"testing"
)

func TestRangeText(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.0/24":              "1.2.3.0/24",
		"1.2.3.4":                 "1.2.3.4/32",
		"0.0.0.0/0":               "0.0.0.0/0",
		"1.2.3.5-1.2.3.9":         "1.2.3.5-1.2.3.9",
		"2001:db8::/32":           "2001:db8::/32",
		"::/0":                    "::/0",
		"2001:db8::1-2001:db8::3": "2001:db8::1-2001:db8::3",
		"10.0.0.0-10.0.1.255":     "10.0.0.0/23",
	} {
		var r Range
		if err := r.UnmarshalText([]byte(in)); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got, _ := r.MarshalText()
		if string(got) != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
		var back Range
		back.UnmarshalText(got)
		if back != r {
			t.Errorf("%s: round trip changed the range", in)
		}
	}
	if PrefixRange(netip.MustParsePrefix("1.2.3.0/24")).Lo.Addr() != netip.MustParseAddr("1.2.3.0") {
		t.Fatal("Addr must unmap IPv4")
	}
	for _, bad := range []string{"1.2.3.9-1.2.3.5", "1.2.3.4-::1", "x"} {
		var r Range
		if r.UnmarshalText([]byte(bad)) == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}
