package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bebbanburg/bebbanburg/internal/rulex"
)

type PolicyRule struct {
	Name      string
	Action    string // admit, challenge, deny or score
	Weight    int
	Methods   []string
	Path      *regexp.Regexp
	Query     *regexp.Regexp
	UA        *regexp.Regexp
	Header    string
	HeaderRe  *regexp.Regexp // nil with Header set: the header must be present
	NoHeader  bool           // "!Name": the header must be absent
	ASNs      []int
	Countries []string
	IPFeed    string
	Expr      *rulex.Expr
}

// Match reports whether every condition the rule sets holds.
func (p *PolicyRule) Match(e *rulex.Env) bool {
	r := e.Req
	if len(p.Methods) > 0 && !slices.Contains(p.Methods, r.Method) {
		return false
	}
	if p.Path != nil && !p.Path.MatchString(r.URL.Path) {
		return false
	}
	if p.Query != nil && !p.Query.MatchString(r.URL.RawQuery) {
		return false
	}
	if p.UA != nil && !p.UA.MatchString(r.UserAgent()) {
		return false
	}
	if p.Header != "" {
		vals := r.Header.Values(p.Header)
		switch {
		case p.NoHeader:
			if len(vals) > 0 {
				return false
			}
		case p.HeaderRe == nil:
			if len(vals) == 0 {
				return false
			}
		default:
			if !slices.ContainsFunc(vals, p.HeaderRe.MatchString) {
				return false
			}
		}
	}
	if len(p.ASNs) > 0 && !slices.Contains(p.ASNs, e.ASN) {
		return false
	}
	if len(p.Countries) > 0 && !slices.Contains(p.Countries, strings.ToUpper(e.Country)) {
		return false
	}
	if p.IPFeed != "" && (e.InList == nil || !e.InList(p.IPFeed, e.IP)) {
		return false
	}
	return p.Expr == nil || p.Expr.Match(e)
}

func compileExpr(table, name, src string) (*rulex.Expr, error) {
	if strings.TrimSpace(src) == "" {
		return nil, nil
	}
	x, err := rulex.Compile(src)
	if err != nil {
		return nil, fmt.Errorf("%s %q expr: %w", table, name, err)
	}
	return x, nil
}

func loadPolicy(ctx context.Context, q queryer) ([]PolicyRule, error) {
	var out []PolicyRule
	err := each(ctx, q, `SELECT name, action, weight, methods, path, query, ua, header, asns, countries, ip_feed, expr
		FROM policy_rules WHERE enabled = 1 ORDER BY priority, name`, func(rs *sql.Rows) error {
		var p PolicyRule
		var methods, path, query, uaRe, header, asns, ccs, expr string
		if err := rs.Scan(&p.Name, &p.Action, &p.Weight, &methods, &path, &query, &uaRe, &header, &asns, &ccs, &p.IPFeed, &expr); err != nil {
			return err
		}
		x, err := compileExpr("policy_rules", p.Name, expr)
		if err != nil {
			return err
		}
		p.Expr = x
		compile := func(field, expr string) *regexp.Regexp {
			if expr == "" || err != nil {
				return nil
			}
			re, e := regexp.Compile(expr)
			if e != nil {
				err = fmt.Errorf("policy_rules %q %s: %w", p.Name, field, e)
			}
			return re
		}
		p.Path, p.Query, p.UA = compile("path", path), compile("query", query), compile("ua", uaRe)
		if header = strings.TrimSpace(header); header != "" {
			name, expr, hasExpr := strings.Cut(header, ":")
			name = strings.TrimSpace(name)
			if n, ok := strings.CutPrefix(name, "!"); ok {
				name, p.NoHeader = strings.TrimSpace(n), true
			}
			p.Header = http.CanonicalHeaderKey(name)
			if hasExpr && !p.NoHeader {
				p.HeaderRe = compile("header", strings.TrimSpace(expr))
			}
		}
		if err != nil {
			return err
		}
		for _, m := range split(methods) {
			p.Methods = append(p.Methods, strings.ToUpper(m))
		}
		for _, a := range split(asns) {
			n, err := strconv.Atoi(a)
			if err != nil {
				return fmt.Errorf("policy_rules %q asns: %w", p.Name, err)
			}
			p.ASNs = append(p.ASNs, n)
		}
		for _, c := range split(ccs) {
			p.Countries = append(p.Countries, strings.ToUpper(c))
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

func split(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
