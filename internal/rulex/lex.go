// Package rulex compiles rule expressions written in the Cloudflare Rules
// language, so an expression copied from a Cloudflare custom or rate
// limiting rule works here unchanged.
//
// @see https://developers.cloudflare.com/ruleset-engine/rules-language/
package rulex

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tString
	tInt
	tIP
	tRange
	tList
	tPunct
)

type token struct {
	kind tokKind
	pos  int
	text string // identifier, punctuation or list name
	str  string
	num  int64
	lo   int64 // tRange
	pfx  netip.Prefix
	cidr bool // the IP literal carried a /n
}

type Error struct {
	Pos int
	Msg string
}

func (e *Error) Error() string { return fmt.Sprintf("at %d: %s", e.Pos, e.Msg) }

func errAt(pos int, format string, a ...any) *Error {
	return &Error{Pos: pos, Msg: fmt.Sprintf(format, a...)}
}

type lexer struct {
	src string
	i   int
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c == '.' || (c >= '0' && c <= '9') }

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (l *lexer) next() (token, error) {
	for l.i < len(l.src) {
		switch l.src[l.i] {
		case ' ', '\t', '\n', '\r':
			l.i++
			continue
		}
		break
	}
	start := l.i
	if l.i >= len(l.src) {
		return token{kind: tEOF, pos: start}, nil
	}
	c := l.src[l.i]
	switch {
	case c == '"':
		return l.quoted(start)
	case c == 'r' && l.i+1 < len(l.src) && (l.src[l.i+1] == '"' || l.src[l.i+1] == '#'):
		return l.raw(start)
	case c == '$':
		l.i++
		j := l.i
		for l.i < len(l.src) && ((isIdentPart(l.src[l.i]) && l.src[l.i] != '.') || l.src[l.i] == '-') { // feed names use hyphens
			l.i++
		}
		if l.i == j {
			return token{}, errAt(start, "a list name must follow $")
		}
		return token{kind: tList, pos: start, text: l.src[j:l.i]}, nil
	case isIdentStart(c):
		for l.i < len(l.src) && isIdentPart(l.src[l.i]) {
			l.i++
		}
		word := l.src[start:l.i]
		// An IPv6 literal such as fe80::/10 starts like a name.
		if l.i < len(l.src) && l.src[l.i] == ':' && allHex(word) {
			l.i = start
			return l.number(start)
		}
		return token{kind: tIdent, pos: start, text: word}, nil
	case c >= '0' && c <= '9':
		return l.number(start)
	case c == ':' && l.i+1 < len(l.src) && l.src[l.i+1] == ':':
		return l.number(start)
	}
	for _, p := range []string{"==", "!=", "<=", ">=", "&&", "||", "^^"} {
		if strings.HasPrefix(l.src[l.i:], p) {
			l.i += 2
			return token{kind: tPunct, pos: start, text: p}, nil
		}
	}
	if strings.IndexByte("(){}[],*<>~!", c) >= 0 {
		l.i++
		return token{kind: tPunct, pos: start, text: string(c)}, nil
	}
	return token{}, errAt(start, "unexpected %q", c)
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return s != ""
}

func (l *lexer) quoted(start int) (token, error) {
	l.i++
	var b strings.Builder
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch c {
		case '"':
			l.i++
			return token{kind: tString, pos: start, str: b.String()}, nil
		case '\\':
			if l.i+1 >= len(l.src) {
				return token{}, errAt(l.i, "unfinished escape")
			}
			e := l.src[l.i+1]
			switch {
			case e == '"' || e == '\\':
				b.WriteByte(e)
				l.i += 2
			case e == 'x' && l.i+3 < len(l.src) && isHex(l.src[l.i+2]) && isHex(l.src[l.i+3]):
				n, _ := strconv.ParseUint(l.src[l.i+2:l.i+4], 16, 8)
				b.WriteByte(byte(n))
				l.i += 4
			default:
				// Kept as written, so "\d" reaches a regex as \d.
				b.WriteByte('\\')
				l.i++
			}
		default:
			b.WriteByte(c)
			l.i++
		}
	}
	return token{}, errAt(start, "unterminated string")
}

// r"..." or r#"..."# with any number of #, no escapes.
func (l *lexer) raw(start int) (token, error) {
	l.i++
	hashes := 0
	for l.i < len(l.src) && l.src[l.i] == '#' {
		hashes++
		l.i++
	}
	if l.i >= len(l.src) || l.src[l.i] != '"' {
		return token{}, errAt(start, `a raw string starts with r" or r#"`)
	}
	l.i++
	end := `"` + strings.Repeat("#", hashes)
	k := strings.Index(l.src[l.i:], end)
	if k < 0 {
		return token{}, errAt(start, "unterminated raw string")
	}
	s := l.src[l.i : l.i+k]
	l.i += k + len(end)
	return token{kind: tString, pos: start, str: s}, nil
}

func (l *lexer) number(start int) (token, error) {
	for l.i < len(l.src) && (isHex(l.src[l.i]) || l.src[l.i] == '.' || l.src[l.i] == ':') {
		l.i++
	}
	word := l.src[start:l.i]
	if lo, hi, ok := strings.Cut(word, ".."); ok {
		a, err1 := strconv.ParseInt(lo, 10, 64)
		b, err2 := strconv.ParseInt(hi, 10, 64)
		if err1 != nil || err2 != nil || a > b {
			return token{}, errAt(start, "bad range %q", word)
		}
		return token{kind: tRange, pos: start, lo: a, num: b}, nil
	}
	if !strings.ContainsAny(word, ".:") {
		n, err := strconv.ParseInt(word, 10, 64)
		if err != nil {
			return token{}, errAt(start, "bad number %q", word)
		}
		return token{kind: tInt, pos: start, num: n}, nil
	}
	cidr := false
	if l.i < len(l.src) && l.src[l.i] == '/' {
		cidr = true
		l.i++
		for l.i < len(l.src) && l.src[l.i] >= '0' && l.src[l.i] <= '9' {
			l.i++
		}
		word = l.src[start:l.i]
	}
	var p netip.Prefix
	if cidr {
		pp, err := netip.ParsePrefix(word)
		if err != nil {
			return token{}, errAt(start, "bad network %q", word)
		}
		p = pp.Masked()
	} else {
		a, err := netip.ParseAddr(word)
		if err != nil {
			return token{}, errAt(start, "bad IP address %q", word)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
	}
	return token{kind: tIP, pos: start, pfx: p, cidr: cidr}, nil
}
