package engine

import (
	"testing"

	"github.com/bebbanburg/ua"
)

func TestPQEraWrong(t *testing.T) {
	const kyber, mlkem = 0x6399, 0x11ec
	chrome := func(m int) ua.Info { return ua.Info{Family: ua.Chromium, Major: m, EngineMajor: m} }
	firefox := func(m int) ua.Info { return ua.Info{Family: ua.Gecko, Major: m} }
	for _, c := range []struct {
		name   string
		in     ua.Info
		hybrid uint16
		want   bool
	}{
		{"Chrome 125 Kyber", chrome(125), kyber, false},
		{"Chrome 131 ML-KEM", chrome(131), mlkem, false},
		{"Chrome 132 Kyber, staged rollout", chrome(132), kyber, false},
		{"old profile under Chrome 156", chrome(156), kyber, true},
		{"new stack under Chrome 120", chrome(120), mlkem, true},
		{"Chrome 127 ML-KEM", chrome(127), mlkem, true},
		{"Chrome 156 without a hybrid", chrome(156), 0, false},
		{"Firefox 140 ML-KEM", firefox(140), mlkem, false},
		{"Firefox 140 Kyber", firefox(140), kyber, true},
		{"Firefox 115 ESR ML-KEM", firefox(115), mlkem, true},
		{"Safari", ua.Info{Family: ua.WebKit, Major: 18}, kyber, false},
		{"no version", chrome(0), kyber, false},
	} {
		if got := pqEraWrong(c.in, c.hybrid); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
