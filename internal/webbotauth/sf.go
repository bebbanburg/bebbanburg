package webbotauth

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// A minimal Structured Field Values parser (RFC 9651): dictionaries of items
// and inner lists, which is all Signature-Input, Signature and
// Signature-Agent use. Raw keeps each value's text as sent, because the
// signature base repeats it.

type token string

type param struct {
	key string
	val any
}

type item struct {
	val    any // string, token, int64, float64, []byte, bool
	params []param
	raw    string
}

type member struct {
	key    string
	item   *item
	list   []item
	params []param
	raw    string
}

func (m member) param(k string) (any, bool) {
	for _, p := range m.params {
		if p.key == k {
			return p.val, true
		}
	}
	return nil, false
}

func (it item) param(k string) (any, bool) {
	for _, p := range it.params {
		if p.key == k {
			return p.val, true
		}
	}
	return nil, false
}

var errSF = errors.New("malformed structured field")

type parser struct {
	s string
	i int
}

func (p *parser) eof() bool  { return p.i >= len(p.s) }
func (p *parser) peek() byte { return p.s[p.i] }
func (p *parser) sp() {
	for !p.eof() && p.peek() == ' ' {
		p.i++
	}
}
func (p *parser) ows() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.i++
	}
}

func parseDictionary(s string) ([]member, error) {
	p := &parser{s: strings.Trim(s, " \t")}
	var out []member
	for !p.eof() {
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		m := member{key: k}
		if !p.eof() && p.peek() == '=' {
			p.i++
			start := p.i
			if !p.eof() && p.peek() == '(' {
				m.list, m.params, err = p.innerList()
			} else {
				var it item
				it, err = p.item()
				m.item = &it
			}
			if err != nil {
				return nil, err
			}
			m.raw = p.s[start:p.i]
		} else {
			start := p.i
			ps, err := p.parameters()
			if err != nil {
				return nil, err
			}
			m.item = &item{val: true, params: ps, raw: p.s[start:p.i]}
		}
		out = append(out, m)
		p.ows()
		if p.eof() {
			break
		}
		if p.peek() != ',' {
			return nil, errSF
		}
		p.i++
		p.ows()
		if p.eof() {
			return nil, errSF
		}
	}
	return out, nil
}

func (p *parser) key() (string, error) {
	if p.eof() {
		return "", errSF
	}
	c := p.peek()
	if !(c >= 'a' && c <= 'z') && c != '*' {
		return "", errSF
	}
	start := p.i
	for !p.eof() {
		c = p.peek()
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			p.i++
			continue
		}
		break
	}
	return p.s[start:p.i], nil
}

func (p *parser) innerList() ([]item, []param, error) {
	p.i++ // (
	var items []item
	for {
		p.sp()
		if p.eof() {
			return nil, nil, errSF
		}
		if p.peek() == ')' {
			p.i++
			ps, err := p.parameters()
			return items, ps, err
		}
		it, err := p.item()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, it)
		if p.eof() || (p.peek() != ' ' && p.peek() != ')') {
			return nil, nil, errSF
		}
	}
}

func (p *parser) item() (item, error) {
	start := p.i
	v, err := p.bare()
	if err != nil {
		return item{}, err
	}
	ps, err := p.parameters()
	if err != nil {
		return item{}, err
	}
	return item{val: v, params: ps, raw: p.s[start:p.i]}, nil
}

func (p *parser) parameters() ([]param, error) {
	var out []param
	for !p.eof() && p.peek() == ';' {
		p.i++
		p.sp()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		var v any = true
		if !p.eof() && p.peek() == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		out = append(out, param{k, v})
	}
	return out, nil
}

func (p *parser) bare() (any, error) {
	if p.eof() {
		return nil, errSF
	}
	switch c := p.peek(); {
	case c == '"':
		return p.str()
	case c == ':':
		end := strings.IndexByte(p.s[p.i+1:], ':')
		if end < 0 {
			return nil, errSF
		}
		b, err := base64.StdEncoding.DecodeString(p.s[p.i+1 : p.i+1+end])
		if err != nil {
			return nil, errSF
		}
		p.i += end + 2
		return b, nil
	case c == '?':
		if p.i+1 >= len(p.s) || (p.s[p.i+1] != '0' && p.s[p.i+1] != '1') {
			return nil, errSF
		}
		p.i += 2
		return p.s[p.i-1] == '1', nil
	case c == '-' || (c >= '0' && c <= '9'):
		start := p.i
		p.i++
		for !p.eof() && (p.peek() >= '0' && p.peek() <= '9' || p.peek() == '.') {
			p.i++
		}
		num := p.s[start:p.i]
		if strings.Contains(num, ".") {
			f, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return nil, errSF
			}
			return f, nil
		}
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil || len(strings.TrimPrefix(num, "-")) > 15 {
			return nil, errSF
		}
		return n, nil
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*':
		start := p.i
		for !p.eof() && strings.IndexByte(":/!#$%&'*+-.^_`|~", p.peek()) >= 0 || !p.eof() && isAlnum(p.peek()) {
			p.i++
		}
		return token(p.s[start:p.i]), nil
	}
	return nil, errSF
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func (p *parser) str() (string, error) {
	p.i++ // "
	var b strings.Builder
	for !p.eof() {
		c := p.peek()
		p.i++
		switch {
		case c == '\\':
			if p.eof() || (p.peek() != '"' && p.peek() != '\\') {
				return "", errSF
			}
			b.WriteByte(p.peek())
			p.i++
		case c == '"':
			return b.String(), nil
		case c < 0x20 || c > 0x7e:
			return "", errSF
		default:
			b.WriteByte(c)
		}
	}
	return "", errSF
}
