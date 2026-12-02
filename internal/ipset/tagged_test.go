package ipset

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func perSet(sets []*Set, u U128) []uint16 {
	var out []uint16
	for i, s := range sets {
		if s.ContainsU(u) {
			out = append(out, uint16(i))
		}
	}
	return out
}

func randSets(rng *rand.Rand, n int) []*Set {
	sets := make([]*Set, n)
	for i := range sets {
		var b Builder
		for range rng.IntN(300) {
			if rng.IntN(8) == 0 {
				var a [16]byte
				for k := range a {
					a[k] = byte(rng.IntN(256))
				}
				if rng.IntN(2) == 0 {
					a[0], a[1] = 0x20, 0x01
				}
				b.Add(PrefixRange(netip.PrefixFrom(netip.AddrFrom16(a), 16+rng.IntN(112)).Masked()))
				continue
			}
			// a small corner of IPv4 space so lists overlap a lot
			a := netip.AddrFrom4([4]byte{10, byte(rng.IntN(4)), byte(rng.IntN(256)), byte(rng.IntN(256))})
			b.Add(PrefixRange(netip.PrefixFrom(a, 20+rng.IntN(13)).Masked()))
		}
		sets[i] = b.Build()
	}
	return sets
}

func TestTaggedMatchesPerSet(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	sets := randSets(rng, 40)
	edge := func(s string) *Set {
		var b Builder
		r, ok := Parse(s)
		if !ok {
			t.Fatalf("bad edge case %q", s)
		}
		b.Add(r)
		return b.Build()
	}
	sets = append(sets,
		edge("::/0"),
		edge("::ffff:10.1.0.0/112"), // IPv4-mapped written as IPv6
		edge("::/1"),
		edge("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120"),
		edge("255.255.255.0/24"),
		edge("0.0.0.0/8"),
		edge("10.5.255.200-10.7.0.10"),      // crosses /16 blocks, unaligned
		edge("172.16.0.0-172.16.255.255"),   // exactly one /16
		edge("192.168.255.255-192.169.0.0"), // two addresses either side of a /16 edge
		nil,
		&Set{},
	)
	tg := NewTagged(sets)
	narrowTags = 0
	wide := NewTagged(sets)
	narrowTags = 1<<16 - 1
	if wide.tag32 == nil || tg.tag16 == nil {
		t.Fatal("expected one narrow and one wide index")
	}

	var probes []U128
	for _, s := range sets {
		for _, r := range s.Ranges() {
			probes = append(probes, r.Lo, r.Hi)
			if x, ok := r.Lo.dec(); ok {
				probes = append(probes, x)
			}
			if x, ok := r.Hi.inc(); ok {
				probes = append(probes, x)
			}
		}
	}
	probes = append(probes, U128{}, U128{^uint64(0), ^uint64(0)}, v4Lo, v4Up)
	for h := range 1 << 16 {
		// first and last address of every /16, where the jump table splits the search
		probes = append(probes, U128{0, v4Mark | uint64(h)<<16}, U128{0, v4Mark | uint64(h)<<16 | 0xffff})
	}
	for range 200000 {
		v := rng.Uint32()
		probes = append(probes, FromAddr(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})))
		probes = append(probes, FromAddr(netip.AddrFrom4([4]byte{10, byte(rng.IntN(5)), byte(rng.IntN(256)), byte(rng.IntN(256))})))
		probes = append(probes, U128{rng.Uint64(), rng.Uint64()})
	}
	for _, u := range probes {
		got, want := tg.Lookup(u), perSet(sets, u)
		if !slices.Equal(got, want) || !slices.Equal(wide.Lookup(u), want) {
			t.Fatalf("%v: tagged %v, wide %v, per set %v", u.Addr(), got, wide.Lookup(u), want)
		}
	}
	t.Logf("%d probes, %d segments, %d distinct tag sets", len(probes), tg.Segments(), len(tg.tags))
}

func TestTaggedEmpty(t *testing.T) {
	if NewTagged(nil).Lookup(FromAddr(netip.MustParseAddr("1.2.3.4"))) != nil {
		t.Fatal("empty index must hold nothing")
	}
	var nilT *Tagged
	if nilT.Lookup(U128{}) != nil {
		t.Fatal("nil index must hold nothing")
	}
}
