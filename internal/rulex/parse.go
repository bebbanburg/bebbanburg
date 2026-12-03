package rulex

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

type kind uint8

const (
	kBool kind = iota
	kBools
	kString
	kStrings
	kInt
	kIP
	kMap
)

var kindName = [...]string{"bool", "array of bool", "string", "array of string", "integer", "IP address", "map"}

type operand struct {
	k  kind
	b  func(*Env) bool
	bs func(*Env) []bool
	s  func(*Env) string
	ss func(*Env) []string
	i  func(*Env) int64
	ip func(*Env) netip.Addr
	m  func(*Env, string) []string
}

// MaxLen matches Cloudflare's limit on a rule expression.
const MaxLen = 4096

const maxDepth = 32

type Expr struct {
	src    string
	eval   func(*Env) bool
	fields []string
	lists  []string
}

func (x *Expr) Match(e *Env) bool { return x.eval(e) }
func (x *Expr) String() string    { return x.src }

// Uses reports whether the expression reads a field.
func (x *Expr) Uses(field string) bool { return slices.Contains(x.fields, field) }

// Fields names the fields the expression reads.
func (x *Expr) Fields() []string { return x.fields }

// Lists names the $lists the expression reads.
func (x *Expr) Lists() []string { return x.lists }

func Compile(src string) (*Expr, error) {
	if len(src) > MaxLen {
		return nil, errAt(MaxLen, "expression longer than %d bytes", MaxLen)
	}
	p := &parser{lx: lexer{src: src}}
	if err := p.advance(); err != nil {
		return nil, err
	}
	if p.tok.kind == tEOF {
		return nil, errAt(0, "empty expression")
	}
	op, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tEOF {
		return nil, errAt(p.tok.pos, "unexpected %s", p.describe())
	}
	b, err := asBool(op, 0)
	if err != nil {
		return nil, err
	}
	return &Expr{src: src, eval: b, fields: p.fields, lists: p.lists}, nil
}

type parser struct {
	lx     lexer
	tok    token
	depth  int
	fields []string
	lists  []string
}

func (p *parser) advance() error {
	t, err := p.lx.next()
	if err != nil {
		return err
	}
	p.tok = t
	return nil
}

func (p *parser) describe() string {
	switch p.tok.kind {
	case tEOF:
		return "end of expression"
	case tString:
		return "string"
	case tInt, tRange:
		return "number"
	case tIP:
		return "IP address"
	case tList:
		return "$" + p.tok.text
	}
	return `"` + p.tok.text + `"`
}

func (p *parser) is(words ...string) bool {
	if p.tok.kind != tIdent && p.tok.kind != tPunct {
		return false
	}
	return slices.Contains(words, p.tok.text)
}

func (p *parser) expect(punct string) error {
	if p.tok.kind != tPunct || p.tok.text != punct {
		return errAt(p.tok.pos, "expected %q, found %s", punct, p.describe())
	}
	return p.advance()
}

func asBool(op operand, pos int) (func(*Env) bool, error) {
	switch op.k {
	case kBool:
		return op.b, nil
	case kBools:
		return anyOf(op.bs), nil
	}
	return nil, errAt(pos, "a %s is not a condition: compare it with an operator", kindName[op.k])
}

func anyOf(bs func(*Env) []bool) func(*Env) bool {
	return func(e *Env) bool { return slices.Contains(bs(e), true) }
}

func allOf(bs func(*Env) []bool) func(*Env) bool {
	return func(e *Env) bool {
		v := bs(e)
		return len(v) > 0 && !slices.Contains(v, false)
	}
}

// Precedence, loosest first: or, xor, and, not.
func (p *parser) or() (operand, error) {
	return p.binary(p.xor, func(a, b func(*Env) bool) func(*Env) bool {
		return func(e *Env) bool { return a(e) || b(e) }
	}, "or", "||")
}

func (p *parser) xor() (operand, error) {
	return p.binary(p.and, func(a, b func(*Env) bool) func(*Env) bool {
		return func(e *Env) bool { return a(e) != b(e) }
	}, "xor", "^^")
}

func (p *parser) and() (operand, error) {
	return p.binary(p.not, func(a, b func(*Env) bool) func(*Env) bool {
		return func(e *Env) bool { return a(e) && b(e) }
	}, "and", "&&")
}

func (p *parser) binary(sub func() (operand, error), join func(a, b func(*Env) bool) func(*Env) bool, words ...string) (operand, error) {
	pos := p.tok.pos
	left, err := sub()
	if err != nil {
		return operand{}, err
	}
	if !p.is(words...) {
		return left, nil
	}
	acc, err := asBool(left, pos)
	if err != nil {
		return operand{}, err
	}
	for p.is(words...) {
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		pos := p.tok.pos
		right, err := sub()
		if err != nil {
			return operand{}, err
		}
		rb, err := asBool(right, pos)
		if err != nil {
			return operand{}, err
		}
		acc = join(acc, rb)
	}
	return boolean(acc), nil
}

func (p *parser) not() (operand, error) {
	if !p.is("not", "!") {
		return p.comparison()
	}
	if p.depth++; p.depth > maxDepth {
		return operand{}, errAt(p.tok.pos, "nested too deeply")
	}
	defer func() { p.depth-- }()
	if err := p.advance(); err != nil {
		return operand{}, err
	}
	pos := p.tok.pos
	op, err := p.not()
	if err != nil {
		return operand{}, err
	}
	b, err := asBool(op, pos)
	if err != nil {
		return operand{}, err
	}
	return boolean(func(e *Env) bool { return !b(e) }), nil
}

func (p *parser) comparison() (operand, error) {
	if p.is("(") {
		if p.depth++; p.depth > maxDepth {
			return operand{}, errAt(p.tok.pos, "nested too deeply")
		}
		defer func() { p.depth-- }()
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		op, err := p.or()
		if err != nil {
			return operand{}, err
		}
		return op, p.expect(")")
	}
	pos := p.tok.pos
	lhs, err := p.value()
	if err != nil {
		return operand{}, err
	}
	if p.tok.kind != tIdent && p.tok.kind != tPunct {
		return lhs, nil
	}
	opPos, op := p.tok.pos, p.tok.text
	switch op {
	case "eq", "==", "ne", "!=", "lt", "<", "le", "<=", "gt", ">", "ge", ">=",
		"contains", "matches", "~", "wildcard", "in":
	case "strict":
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		if !p.is("wildcard") {
			return operand{}, errAt(p.tok.pos, `expected "wildcard" after "strict"`)
		}
		op = "strict wildcard"
	default:
		return lhs, nil
	}
	if err := p.advance(); err != nil {
		return operand{}, err
	}
	if lhs.k == kMap {
		return operand{}, errAt(pos, `a map needs a key, as in http.request.headers["user-agent"]`)
	}
	if op == "in" {
		return p.in(lhs, opPos)
	}
	return p.compare(lhs, op, opPos)
}

func (p *parser) literal(want kind, op string) (token, error) {
	t := p.tok
	ok := false
	switch want {
	case kString, kStrings:
		ok = t.kind == tString
	case kInt:
		ok = t.kind == tInt
	case kIP:
		ok = t.kind == tIP && !t.cidr
	}
	if !ok {
		hint := ""
		if want == kIP && t.kind == tIP {
			hint = `: use "in {...}" for a network`
		}
		return t, errAt(t.pos, "%s needs %s, found %s%s", op, article(kindName[elem(want)]), p.describe(), hint)
	}
	return t, p.advance()
}

func article(s string) string {
	if strings.IndexByte("aeiouAEIOU", s[0]) >= 0 {
		return "an " + s
	}
	return "a " + s
}

func elem(k kind) kind {
	if k == kStrings {
		return kString
	}
	return k
}

func (p *parser) compare(lhs operand, op string, pos int) (operand, error) {
	switch lhs.k {
	case kBool, kBools:
		return operand{}, errAt(pos, "%s cannot compare a %s", op, kindName[lhs.k])
	case kIP:
		if op != "eq" && op != "==" && op != "ne" && op != "!=" {
			return operand{}, errAt(pos, "%s does not apply to an IP address", op)
		}
	case kInt:
		if !slices.Contains([]string{"eq", "==", "ne", "!=", "lt", "<", "le", "<=", "gt", ">", "ge", ">="}, op) {
			return operand{}, errAt(pos, "%s does not apply to an integer", op)
		}
	}
	t, err := p.literal(lhs.k, op)
	if err != nil {
		return operand{}, err
	}
	var test func(string) bool
	switch lhs.k {
	case kInt:
		n := t.num
		var f func(int64) bool
		switch op {
		case "eq", "==":
			f = func(v int64) bool { return v == n }
		case "ne", "!=":
			f = func(v int64) bool { return v != n }
		case "lt", "<":
			f = func(v int64) bool { return v < n }
		case "le", "<=":
			f = func(v int64) bool { return v <= n }
		case "gt", ">":
			f = func(v int64) bool { return v > n }
		default:
			f = func(v int64) bool { return v >= n }
		}
		get := lhs.i
		return boolean(func(e *Env) bool { return f(get(e)) }), nil
	case kIP:
		a := t.pfx.Addr()
		get := lhs.ip
		if op == "eq" || op == "==" {
			return boolean(func(e *Env) bool { return get(e).Unmap() == a }), nil
		}
		return boolean(func(e *Env) bool { return get(e).Unmap() != a }), nil
	}
	s := t.str
	switch op {
	case "eq", "==":
		test = func(v string) bool { return v == s }
	case "ne", "!=":
		test = func(v string) bool { return v != s }
	case "lt", "<":
		test = func(v string) bool { return v < s }
	case "le", "<=":
		test = func(v string) bool { return v <= s }
	case "gt", ">":
		test = func(v string) bool { return v > s }
	case "ge", ">=":
		test = func(v string) bool { return v >= s }
	case "contains":
		test = func(v string) bool { return strings.Contains(v, s) }
	case "matches", "~":
		re, err := regexp.Compile(s)
		if err != nil {
			return operand{}, errAt(t.pos, "bad regular expression: %v", err)
		}
		test = re.MatchString
	case "wildcard":
		g := compileGlob(s, true)
		test = g.match
	case "strict wildcard":
		g := compileGlob(s, false)
		test = g.match
	}
	return mapTest(lhs, test), nil
}

// mapTest applies a string test to a string, or to each element of an array.
func mapTest(lhs operand, test func(string) bool) operand {
	if lhs.k == kStrings {
		get := lhs.ss
		return operand{k: kBools, bs: func(e *Env) []bool {
			vs := get(e)
			out := make([]bool, len(vs))
			for i, v := range vs {
				out[i] = test(v)
			}
			return out
		}}
	}
	get := lhs.s
	return boolean(func(e *Env) bool { return test(get(e)) })
}

func (p *parser) in(lhs operand, pos int) (operand, error) {
	if lhs.k == kBool || lhs.k == kBools {
		return operand{}, errAt(pos, "in cannot test a %s", kindName[lhs.k])
	}
	if p.tok.kind == tList {
		if lhs.k != kIP {
			return operand{}, errAt(p.tok.pos, "lists hold IP addresses: use them with ip.src")
		}
		name := p.tok.text
		if !slices.Contains(p.lists, name) {
			p.lists = append(p.lists, name)
		}
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		return boolean(func(e *Env) bool { return e.inList(name) }), nil
	}
	if err := p.expect("{"); err != nil {
		return operand{}, err
	}
	var (
		strSet = map[string]struct{}{}
		ranges [][2]int64
		nets   []netip.Prefix
	)
	for !p.is("}") {
		t := p.tok
		switch {
		case t.kind == tEOF:
			return operand{}, errAt(t.pos, "unterminated set")
		case (lhs.k == kString || lhs.k == kStrings) && t.kind == tString:
			strSet[t.str] = struct{}{}
		case lhs.k == kInt && t.kind == tInt:
			ranges = append(ranges, [2]int64{t.num, t.num})
		case lhs.k == kInt && t.kind == tRange:
			ranges = append(ranges, [2]int64{t.lo, t.num})
		case lhs.k == kIP && t.kind == tIP:
			nets = append(nets, t.pfx)
		default:
			return operand{}, errAt(t.pos, "a set for a %s cannot hold %s", kindName[lhs.k], p.describe())
		}
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		if p.is(",") { // Cloudflare separates with spaces; commas are forgiven
			if err := p.advance(); err != nil {
				return operand{}, err
			}
		}
	}
	if err := p.advance(); err != nil {
		return operand{}, err
	}
	switch lhs.k {
	case kInt:
		get := lhs.i
		return boolean(func(e *Env) bool {
			v := get(e)
			for _, r := range ranges {
				if v >= r[0] && v <= r[1] {
					return true
				}
			}
			return false
		}), nil
	case kIP:
		get := lhs.ip
		return boolean(func(e *Env) bool {
			a := get(e).Unmap()
			for _, n := range nets {
				if n.Contains(a) {
					return true
				}
			}
			return false
		}), nil
	}
	return mapTest(lhs, func(v string) bool { _, ok := strSet[v]; return ok }), nil
}

func (p *parser) value() (operand, error) {
	t := p.tok
	if t.kind != tIdent {
		return operand{}, errAt(t.pos, "expected a field or function, found %s", p.describe())
	}
	if err := p.advance(); err != nil {
		return operand{}, err
	}
	var op operand
	if p.is("(") {
		var err error
		if op, err = p.call(t); err != nil {
			return operand{}, err
		}
	} else {
		f, ok := fields[t.text]
		if !ok {
			return operand{}, errAt(t.pos, "unknown field %q", t.text)
		}
		if !slices.Contains(p.fields, t.text) {
			p.fields = append(p.fields, t.text)
		}
		op = f
	}
	for p.is("[") {
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		k := p.tok
		switch {
		case op.k == kMap && k.kind == tString:
			get, key := op.m, k.str
			op = strs(func(e *Env) []string { return get(e, key) })
		case op.k == kStrings && k.kind == tInt && k.num >= 0:
			get, i := op.ss, int(k.num)
			op = str(func(e *Env) string {
				if v := get(e); i < len(v) {
					return v[i]
				}
				return ""
			})
		case op.k == kStrings && k.kind == tPunct && k.text == "*":
		default:
			return operand{}, errAt(k.pos, "cannot index a %s with %s", kindName[op.k], p.describe())
		}
		if err := p.advance(); err != nil {
			return operand{}, err
		}
		if err := p.expect("]"); err != nil {
			return operand{}, err
		}
	}
	return op, nil
}

func (p *parser) call(name token) (operand, error) {
	if p.depth++; p.depth > maxDepth {
		return operand{}, errAt(name.pos, "nested too deeply")
	}
	defer func() { p.depth-- }()
	if err := p.advance(); err != nil { // (
		return operand{}, err
	}
	pos := p.tok.pos
	arg, err := p.or()
	if err != nil {
		return operand{}, err
	}
	var lit string
	if name.text == "starts_with" || name.text == "ends_with" {
		if err := p.expect(","); err != nil {
			return operand{}, err
		}
		t, err := p.literal(kString, name.text)
		if err != nil {
			return operand{}, err
		}
		lit = t.str
	}
	if err := p.expect(")"); err != nil {
		return operand{}, err
	}
	str1 := func(f func(string) string) (operand, error) {
		switch arg.k {
		case kString:
			get := arg.s
			return str(func(e *Env) string { return f(get(e)) }), nil
		case kStrings:
			get := arg.ss
			return strs(func(e *Env) []string {
				vs := get(e)
				out := make([]string, len(vs))
				for i, v := range vs {
					out[i] = f(v)
				}
				return out
			}), nil
		}
		return operand{}, errAt(pos, "%s takes a string, not a %s", name.text, kindName[arg.k])
	}
	switch name.text {
	case "lower":
		return str1(strings.ToLower)
	case "upper":
		return str1(strings.ToUpper)
	case "url_decode":
		return str1(func(s string) string {
			if d, err := url.QueryUnescape(s); err == nil {
				return d
			}
			return s
		})
	case "len":
		switch arg.k {
		case kString:
			get := arg.s
			return operand{k: kInt, i: func(e *Env) int64 { return int64(len(get(e))) }}, nil
		case kStrings:
			get := arg.ss
			return operand{k: kInt, i: func(e *Env) int64 { return int64(len(get(e))) }}, nil
		}
		return operand{}, errAt(pos, "len takes a string or an array, not a %s", kindName[arg.k])
	case "starts_with", "ends_with":
		test := func(v string) bool { return strings.HasPrefix(v, lit) }
		if name.text == "ends_with" {
			test = func(v string) bool { return strings.HasSuffix(v, lit) }
		}
		if arg.k != kString && arg.k != kStrings {
			return operand{}, errAt(pos, "%s takes a string, not a %s", name.text, kindName[arg.k])
		}
		return mapTest(arg, test), nil
	case "any", "all":
		switch arg.k {
		case kBool:
			return arg, nil
		case kBools:
			if name.text == "any" {
				return boolean(anyOf(arg.bs)), nil
			}
			return boolean(allOf(arg.bs)), nil
		}
		return operand{}, errAt(pos, "%s takes a comparison on an array, as in %s(http.request.headers.names[*] == \"x\")", name.text, name.text)
	}
	return operand{}, errAt(name.pos, "unknown function %q", name.text)
}
