package ipset

import (
	"errors"
	"math/bits"
	"net/netip"
	"strings"
)

func (a U128) Addr() netip.Addr { return netip.AddrFrom16([16]byte(a.Bytes())).Unmap() }

// MarshalText writes a CIDR when the range is one ("1.2.3.0/24"), else "lo-hi".
func (r Range) MarshalText() ([]byte, error) {
	lo, hi := r.Lo.Addr(), r.Hi.Addr()
	x := U128{r.Lo.Hi ^ r.Hi.Hi, r.Lo.Lo ^ r.Hi.Lo}
	if x.Hi&(x.Hi+1) == 0 && (x.Hi == 0 || x.Lo == ^uint64(0)) && x.Lo&(x.Lo+1) == 0 &&
		r.Lo.Hi&x.Hi == 0 && r.Lo.Lo&x.Lo == 0 {
		host := bits.OnesCount64(x.Hi) + bits.OnesCount64(x.Lo)
		width := 128
		if lo.Is4() {
			width = 32
		}
		if host <= width {
			return []byte(netip.PrefixFrom(lo, width-host).String()), nil
		}
	}
	return []byte(lo.String() + "-" + hi.String()), nil
}

func (r *Range) UnmarshalText(b []byte) error {
	s := string(b)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		*r = PrefixRange(p)
		return nil
	}
	l, h, ok := strings.Cut(s, "-")
	if !ok {
		h = l
	}
	lo, err := netip.ParseAddr(l)
	if err != nil {
		return err
	}
	hi, err := netip.ParseAddr(h)
	if err != nil {
		return err
	}
	if lo.Is4() != hi.Is4() || hi.Less(lo) {
		return errors.New("ipset: bad range " + s)
	}
	*r = Range{FromAddr(lo), FromAddr(hi)}
	return nil
}
