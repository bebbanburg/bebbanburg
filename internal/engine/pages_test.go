package engine

import "testing"

func TestAcceptsGzip(t *testing.T) {
	for ae, want := range map[string]bool{
		"gzip": true, "gzip, deflate, br": true, "br;q=1.0, GZIP;q=0.5": true, "gzip; q=0": false, "gzip;q=0.000": false,
		"identity": false, "": false, "x-gzip": false, "*": false,
	} {
		if acceptsGzip(ae) != want {
			t.Errorf("acceptsGzip(%q) != %v", ae, want)
		}
	}
}

func TestCrossSite(t *testing.T) {
	for _, tc := range []struct {
		ref, host string
		want      bool
	}{
		{"https://www.google.com/search?q=x", "example.com", true},
		{"https://example.com/a", "example.com:443", false},
		{"https://EXAMPLE.com./a", "example.com", false},
		{"https://www.example.com/a", "example.com", true}, // another host on the same site still counts
		{"android-app://com.google.android.gm/", "example.com", false},
		{"/relative", "example.com", false},
		{"", "example.com", false},
		{"https://[2001:db8::1]:8443/", "[2001:db8::1]", false},
	} {
		if got := crossSite(tc.ref, tc.host); got != tc.want {
			t.Errorf("crossSite(%q, %q) = %v", tc.ref, tc.host, got)
		}
	}
}
