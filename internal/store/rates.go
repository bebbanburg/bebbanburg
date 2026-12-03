package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/rulex"
)

type RateRule struct {
	Name     string
	Expr     *rulex.Expr // nil counts every request
	Keys     []RateKey
	Requests int
	Period   time.Duration
	Action   string // ratelimit, deny, challenge or log
	Timeout  time.Duration
}

// RateKey is one characteristic requests are counted by: ip, asn, country,
// host, path, ja4, h2 or ua, or header, cookie or query with a Name.
type RateKey struct {
	Kind, Name string
}

var rateKeyKinds = map[string]bool{"ip": true, "asn": true, "country": true, "host": true, "path": true,
	"ja4": true, "h2": true, "ua": true, "header": false, "cookie": false, "query": false}

func ParseRateKeys(s string) ([]RateKey, error) {
	var out []RateKey
	for _, f := range split(s) {
		kind, name, named := strings.Cut(f, ":")
		kind = strings.ToLower(strings.TrimSpace(kind))
		name = strings.TrimSpace(name)
		bare, ok := rateKeyKinds[kind]
		switch {
		case !ok:
			return nil, fmt.Errorf("unknown key %q", f)
		case bare && named:
			return nil, fmt.Errorf("key %q takes no name", kind)
		case !bare && name == "":
			return nil, fmt.Errorf("key %q needs a name, as in %s:X-Api-Key", kind, kind)
		}
		if kind == "header" {
			name = http.CanonicalHeaderKey(name)
		}
		out = append(out, RateKey{Kind: kind, Name: name})
	}
	if len(out) == 0 {
		out = []RateKey{{Kind: "ip"}}
	}
	return out, nil
}

func loadRates(ctx context.Context, q queryer) ([]RateRule, error) {
	var out []RateRule
	err := each(ctx, q, `SELECT name, expr, keys, requests, period_seconds, action, timeout_seconds
		FROM rate_rules WHERE enabled = 1 ORDER BY priority, name`, func(rs *sql.Rows) error {
		var rr RateRule
		var expr, keys string
		var period, timeout int
		if err := rs.Scan(&rr.Name, &expr, &keys, &rr.Requests, &period, &rr.Action, &timeout); err != nil {
			return err
		}
		x, err := compileExpr("rate_rules", rr.Name, expr)
		if err != nil {
			return err
		}
		rr.Expr = x
		if rr.Keys, err = ParseRateKeys(keys); err != nil {
			return fmt.Errorf("rate_rules %q keys: %w", rr.Name, err)
		}
		rr.Period, rr.Timeout = time.Duration(period)*time.Second, time.Duration(timeout)*time.Second
		out = append(out, rr)
		return nil
	})
	return out, err
}
