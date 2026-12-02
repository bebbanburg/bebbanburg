package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html/template"
	"math/bits"
	"strconv"
	"strings"
)

// A per-token program the client must run. Two op kinds read CSS layout
// (sizes chosen at run time from the state), so solving it needs a real layout
// engine: regexes and DOM emulators like jsdom get every size as 0. The code's
// wording also varies per token. Ops are uint32 so JS and Go agree.

type probeOp struct {
	kind byte // 0 add, 1 xor, 2 mul, 3 rotl, 4 box size, 5 flex offset
	c    uint32
}

func (is *Issuer) probeProgram(nonce string) (uint32, []probeOp) {
	seed := is.probeStream("probe", nonce, 96)
	x0 := binary.BigEndian.Uint32(seed[0:4])
	n := 8 + int(seed[4]%5)
	ops := make([]probeOp, n)
	for i := range ops {
		b := seed[5+i*5:]
		ops[i] = probeOp{kind: b[0] % 6, c: binary.BigEndian.Uint32(b[1:5])}
	}
	ops[2].kind, ops[n-2].kind = 4, 5
	for i := range ops {
		switch ops[i].kind {
		case 2:
			ops[i].c |= 1
		case 3:
			ops[i].c = ops[i].c%31 + 1
		}
	}
	return x0, ops
}

func (is *Issuer) probeStream(label, nonce string, n int) []byte {
	m := hmac.New(sha256.New, is.key)
	m.Write([]byte(label + "\x00"))
	m.Write([]byte(nonce))
	out := m.Sum(nil)
	for len(out) < n {
		h := sha256.Sum256(out)
		out = append(out, h[:]...)
	}
	return out
}

// Content-box sizes in whole CSS pixels: every engine and zoom level agrees.
func boxSize(x uint32) (w, h uint32) {
	w = 8 + x&31 + (x>>10)&15 + (x>>14)&15
	h = 8 + (x>>5)&31 + (x>>18)&15 + (x>>22)&15
	return
}

func flexGap(x uint32) uint32 { return 4 + x&63 + (x>>6)&31 }

// With layout false the sizes read as 0, as in a DOM emulator.
func (is *Issuer) probeAnswer(nonce string, layout bool) uint32 {
	x, ops := is.probeProgram(nonce)
	for _, op := range ops {
		switch op.kind {
		case 0:
			x += op.c
		case 1:
			x ^= op.c
		case 2:
			x *= op.c
		case 3:
			x = bits.RotateLeft32(x, int(op.c))
		case 4:
			if layout {
				w, h := boxSize(x)
				x += op.c * (w<<8 | h)
			}
		case 5:
			if layout {
				x ^= op.c * flexGap(x)
			}
		}
	}
	return x
}

type styler struct {
	b []byte
	i int
}

func (s *styler) next(n int) int {
	if s.i >= len(s.b) {
		h := sha256.Sum256(s.b)
		s.b, s.i = h[:], 0
	}
	v := int(s.b[s.i]) % n
	s.i++
	return v
}

func (s *styler) u32() uint32 {
	var v uint32
	for range 4 {
		v = v<<8 | uint32(s.next(256))
	}
	return v
}

func (s *styler) name(used map[string]bool) string {
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	for {
		b := []byte{'_', 0, 0, 0, 0}
		for i := 1; i < len(b); i++ {
			b[i] = alnum[s.next(len(alnum))]
		}
		if n := string(b); !used[n] {
			used[n] = true
			return n
		}
	}
}

// lit writes c as hex, decimal or an XOR of two numbers.
func (s *styler) lit(c uint32) string {
	switch s.next(3) {
	case 0:
		return fmt.Sprintf("0x%x", c)
	case 1:
		return strconv.FormatUint(uint64(c), 10)
	default:
		a := s.u32()
		return fmt.Sprintf("(0x%x^%d)", a, a^c)
	}
}

func (is *Issuer) probeJS(nonce string) string {
	x, ops := is.probeProgram(nonce)
	s := &styler{b: is.probeStream("probe-style", nonce, 32)}
	used := map[string]bool{}
	v, d, host, root, mk, a, b2, t := s.name(used), s.name(used), s.name(used), s.name(used), s.name(used), s.name(used), s.name(used), s.name(used)

	var js strings.Builder
	fmt.Fprintf(&js, "var __abp=function(){var %s=%s,%s=%s,%s,%s,%s,%s=document.createElement(\"div\"),%s;", v, s.lit(x), d, s.lit(s.u32()), a, b2, t, host, root)
	fmt.Fprintf(&js, "%s.style.cssText=\"position:absolute;left:0;top:0;visibility:hidden;pointer-events:none\";", host)
	fmt.Fprintf(&js, "%s=%s.attachShadow?%s.attachShadow({mode:\"closed\"}):%s;", root, host, host, host)
	fmt.Fprintf(&js, "(document.body||document.documentElement).appendChild(%s);", host)
	fmt.Fprintf(&js, "function %s(c){var e=document.createElement(\"div\");e.style.cssText=\"display:block;box-sizing:content-box;margin:0;border:0;padding:0;\"+c;return e}", mk)
	for _, op := range ops {
		switch op.kind {
		case 0:
			k := s.lit(op.c)
			switch s.next(3) {
			case 0:
				fmt.Fprintf(&js, "%s=(%s+%s)>>>0;", v, v, k)
			case 1:
				fmt.Fprintf(&js, "%s=(%s+%s)>>>0;", v, k, v)
			default:
				fmt.Fprintf(&js, "%s=%s-(-%s)>>>0;", v, v, k)
			}
		case 1:
			k := s.lit(op.c)
			switch s.next(3) {
			case 0:
				fmt.Fprintf(&js, "%s=(%s^%s)>>>0;", v, v, k)
			case 1:
				fmt.Fprintf(&js, "%s=(%s^%s)>>>0;", v, k, v)
			default:
				fmt.Fprintf(&js, "%s^=%s;%s>>>=0;", v, k, v)
			}
		case 2:
			k := s.lit(op.c)
			if s.next(2) == 0 {
				fmt.Fprintf(&js, "%s=Math.imul(%s,%s)>>>0;", v, v, k)
			} else {
				fmt.Fprintf(&js, "%s=Math.imul(%s,%s)>>>0;", v, k, v)
			}
		case 3:
			if s.next(2) == 0 {
				fmt.Fprintf(&js, "%s=(%s<<%d|%s>>>%d)>>>0;", v, v, op.c, v, 32-op.c)
			} else {
				fmt.Fprintf(&js, "%s=(%s>>>%d|%s<<%d)>>>0;", v, v, 32-op.c, v, op.c)
			}
		case 4:
			// padding shorthand: top right bottom left
			fmt.Fprintf(&js, "%s=%s(\"position:absolute;width:\"+(8+(%s&31))+\"px;height:\"+(8+(%s>>>5&31))+\"px;padding:\"+(%s>>>18&15)+\"px \"+(%s>>>14&15)+\"px \"+(%s>>>22&15)+\"px \"+(%s>>>10&15)+\"px\");%s.appendChild(%s);",
				a, mk, v, v, v, v, v, v, root, a)
			fmt.Fprintf(&js, "%s=(%s+Math.imul(%s,%s.offsetWidth<<8|%s.offsetHeight))>>>0;%s.removeChild(%s);", v, v, s.lit(op.c), a, a, root, a)
		case 5:
			fmt.Fprintf(&js, "%s=%s(\"position:absolute;display:flex\");%s=%s(\"flex:none;height:1px;width:\"+(4+(%s&63))+\"px\");%s=%s(\"flex:none;height:1px;width:1px;margin-left:\"+(%s>>>6&31)+\"px\");",
				a, mk, b2, mk, v, t, mk, v)
			fmt.Fprintf(&js, "%s.appendChild(%s);%s.appendChild(%s);%s.appendChild(%s);", a, b2, a, t, root, a)
			fmt.Fprintf(&js, "%s=(%s^Math.imul(%s,%s.offsetLeft-%s.offsetLeft))>>>0;%s.removeChild(%s);", v, v, s.lit(op.c), t, b2, root, a)
		}
		if s.next(4) == 0 {
			fmt.Fprintf(&js, "%s=Math.imul(%s^%s,%s)>>>0;", d, d, v, s.lit(s.u32()|1))
		}
	}
	fmt.Fprintf(&js, "%s.parentNode.removeChild(%s);return %s;};", host, host, v)
	return js.String()
}

func (is *Issuer) tokenNonce(tok string) (string, bool) {
	payload, ok := is.open("tok", tok)
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", false
	}
	var t token
	if json.Unmarshal(raw, &t) != nil || t.Nonce == "" {
		return "", false
	}
	return t.Nonce, true
}

func (is *Issuer) ProbeJS(tok string) template.JS {
	n, ok := is.tokenNonce(tok)
	if !ok {
		return ""
	}
	return template.JS(is.probeJS(n))
}

func (is *Issuer) ProbeAnswer(tok string) string {
	n, ok := is.tokenNonce(tok)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(is.probeAnswer(n, true)), 10)
}
