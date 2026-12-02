package engine

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/asn"
	"github.com/bebbanburg/bebbanburg/internal/dataset"
	"github.com/bebbanburg/bebbanburg/internal/iprep"
	"github.com/bebbanburg/bebbanburg/internal/ipset"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/fingerprint/tcp"
	"github.com/bebbanburg/ua"
)

func TestAppleUAOnOtherStack(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	relay := ipset.PrefixRange(netip.MustParsePrefix("172.224.226.0/27"))
	if _, err := st.DB.Exec("INSERT INTO ip_ranges (feed, lo, hi) VALUES ('icloud-private-relay', ?, ?)", relay.Lo.Bytes(), relay.Hi.Bytes()); err != nil {
		t.Fatal(err)
	}
	ix, err := iprep.Load(ctx, st.DB)
	if err != nil {
		t.Fatal(err)
	}
	rules := st.Rules()
	if !rules.Shadow["tcp-apple-mismatch"] {
		t.Fatal("tcp-apple-mismatch must ship in shadow")
	}
	safari := ua.Parse("Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1")

	run := func(ip, stack string, mobile bool) []string {
		f := &facts{ip: netip.MustParseAddr(ip), ua: safari, tcp: &tcp.Match{OS: stack}, asn: asn.Info{Mobile: mobile}}
		v := &evaluation{rules: rules, s: rules.Settings, f: f, data: &dataset.Data{IP: ix}}
		v.tcp()
		return v.d.Reasons
	}
	if r := run("203.0.113.9", "linux", false); !slices.Contains(r, "shadow:tcp-apple-mismatch") || !slices.Contains(r, "tcp-os-mismatch") {
		t.Fatalf("Safari on a Linux stack: %v", r)
	}
	for name, r := range map[string][]string{
		"Apple stack":   run("203.0.113.9", "apple", false),
		"Private Relay": run("172.224.226.5", "linux", false),
		"carrier":       run("203.0.113.9", "linux", true),
	} {
		if slices.Contains(r, "shadow:tcp-apple-mismatch") {
			t.Errorf("%s: %v", name, r)
		}
	}
}

// A stack matched to no family can't bind a cookie: the next SYN may well
// match one.
func TestOSClassOther(t *testing.T) {
	for os, want := range map[string]string{"other": "", "linux": "linux", "apple": "apple"} {
		if got := (facts{tcp: &tcp.Match{OS: os}}).osClass(); got != want {
			t.Errorf("%s: %q", os, got)
		}
	}
	if (facts{}).osClass() != "" {
		t.Error("no SYN")
	}
}
