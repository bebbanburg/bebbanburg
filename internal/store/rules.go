package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bebbanburg/bebbanburg/internal/ipset"
	"github.com/bebbanburg/ua"
)

type Matcher struct {
	ID      int64
	Pattern string
	Note    string
	low     string
	re      *regexp.Regexp
}

func (m Matcher) Match(s string) (string, bool) {
	if m.re != nil {
		if f := m.re.FindString(s); f != "" {
			return f, true
		}
		return "", false
	}
	if strings.Contains(strings.ToLower(s), m.low) {
		return m.Pattern, true
	}
	return "", false
}

type CountryRule struct {
	Action string
	Score  int
}

type HeaderRule struct {
	Header, Match, Pattern, Code string
	re                           *regexp.Regexp
}

func (hr HeaderRule) Hit(h http.Header) bool {
	vals, present := h[http.CanonicalHeaderKey(hr.Header)]
	switch hr.Match {
	case "present":
		return present
	case "absent":
		return !present
	case "contains":
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), strings.ToLower(hr.Pattern)) {
				return true
			}
		}
	case "regex":
		for _, v := range vals {
			if hr.re != nil && hr.re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

type Rules struct {
	Settings   Settings
	Weights    map[string]int
	Soft       map[string]bool // weights that alone may challenge but never deny
	Shadow     map[string]bool // logged as "shadow:<code>", never scored
	Deny       []Matcher
	Automation []Matcher
	Crawler    []Matcher
	Suspicious []Matcher
	Headers    []HeaderRule
	IPAllow    *ipset.Set
	IPDeny     *ipset.Set
	H2Families map[string]ua.Family
	Exempt     []string
	Traps      []Trap
	Countries  map[string]CountryRule
	Policy     []PolicyRule
	Rates      []RateRule

	RenderHashes map[string]string
	Loaded       time.Time
}

// W is the weight a code adds to a score: 0 while the code is in shadow.
func (r *Rules) W(code string) int {
	if r.Shadow[code] {
		return 0
	}
	return r.Weights[code]
}

// Judge is W for scorers that also log shadow codes: -1 marks one.
func (r *Rules) Judge(code string) int {
	if r.Shadow[code] {
		return -1
	}
	return r.Weights[code]
}

func (s *Store) Rules() *Rules { return s.rules.Load() }

func (s *Store) Reload(ctx context.Context) (*Rules, error) {
	r, err := load(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	s.rules.Store(r)
	if _, err := s.recordVersion(ctx, "change", r.Settings.ConfigVersionsKeep); err != nil && s.Warn != nil {
		s.Warn(fmt.Errorf("config version: %w", err))
	}
	return r, nil
}

// load reads and checks every rule table, inside a transaction when q is one.
func load(ctx context.Context, q queryer) (*Rules, error) {
	r := &Rules{Weights: map[string]int{}, Soft: map[string]bool{}, Shadow: map[string]bool{}, H2Families: map[string]ua.Family{}, Loaded: time.Now()}

	kv := map[string]string{}
	if err := each(ctx, q, "SELECT key, value FROM settings", func(rs *sql.Rows) error {
		var k, v string
		if err := rs.Scan(&k, &v); err != nil {
			return err
		}
		kv[k] = v
		return nil
	}); err != nil {
		return nil, err
	}
	st, err := parseSettings(kv)
	if err != nil {
		return nil, err
	}
	r.Settings = st

	if err := each(ctx, q, "SELECT code, weight, soft, shadow FROM weights", func(rs *sql.Rows) error {
		var k string
		var w int
		var soft, shadow bool
		if err := rs.Scan(&k, &w, &soft, &shadow); err != nil {
			return err
		}
		r.Weights[k] = w
		r.Soft[k] = soft
		r.Shadow[k] = shadow
		return nil
	}); err != nil {
		return nil, err
	}

	if err := each(ctx, q, "SELECT id, kind, match, pattern, note FROM ua_rules WHERE enabled = 1 ORDER BY id", func(rs *sql.Rows) error {
		var m Matcher
		var kind, match string
		if err := rs.Scan(&m.ID, &kind, &match, &m.Pattern, &m.Note); err != nil {
			return err
		}
		if match == "regex" {
			re, err := regexp.Compile(m.Pattern)
			if err != nil {
				return fmt.Errorf("ua_rules id %d: %w", m.ID, err)
			}
			m.re = re
		} else {
			m.low = strings.ToLower(m.Pattern)
		}
		switch kind {
		case "deny":
			r.Deny = append(r.Deny, m)
		case "automation":
			r.Automation = append(r.Automation, m)
		case "crawler":
			r.Crawler = append(r.Crawler, m)
		case "suspicious":
			r.Suspicious = append(r.Suspicious, m)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	now := time.Now()
	var allowB, denyB ipset.Builder
	if err := each(ctx, q, "SELECT cidr, action, expires FROM ip_rules", func(rs *sql.Rows) error {
		var cidr, action string
		var exp sql.NullString
		if err := rs.Scan(&cidr, &action, &exp); err != nil {
			return err
		}
		if exp.Valid && exp.String != "" {
			if t, err := time.Parse(time.RFC3339, exp.String); err == nil && now.After(t) {
				return nil
			}
		}
		rg, ok := ipset.Parse(cidr)
		if !ok {
			return fmt.Errorf("ip_rules: %q is not an IP, CIDR or range", cidr)
		}
		if action == "allow" {
			allowB.Add(rg)
		} else {
			denyB.Add(rg)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	r.IPAllow, r.IPDeny = allowB.Build(), denyB.Build()

	if err := each(ctx, q, "SELECT prefix, match FROM trap_paths", func(rs *sql.Rows) error {
		var t Trap
		if err := rs.Scan(&t.Pattern, &t.Match); err != nil {
			return err
		}
		t.Pattern = strings.ToLower(t.Pattern)
		r.Traps = append(r.Traps, t)
		return nil
	}); err != nil {
		return nil, err
	}

	r.RenderHashes = map[string]string{}
	if err := each(ctx, q, "SELECT hash, kind FROM render_hashes", func(rs *sql.Rows) error {
		var h, k string
		if err := rs.Scan(&h, &k); err != nil {
			return err
		}
		r.RenderHashes[strings.ToLower(h)] = k
		return nil
	}); err != nil {
		return nil, err
	}

	r.Countries = map[string]CountryRule{}
	if err := each(ctx, q, "SELECT cc, action, score FROM country_rules", func(rs *sql.Rows) error {
		var cc string
		var cr CountryRule
		if err := rs.Scan(&cc, &cr.Action, &cr.Score); err != nil {
			return err
		}
		r.Countries[strings.ToUpper(cc)] = cr
		return nil
	}); err != nil {
		return nil, err
	}

	if err := each(ctx, q, "SELECT id, header, match, pattern, code FROM header_rules WHERE enabled = 1 ORDER BY id", func(rs *sql.Rows) error {
		var id int64
		var hr HeaderRule
		if err := rs.Scan(&id, &hr.Header, &hr.Match, &hr.Pattern, &hr.Code); err != nil {
			return err
		}
		if hr.Match == "regex" {
			re, err := regexp.Compile("(?i)" + hr.Pattern)
			if err != nil {
				return fmt.Errorf("header_rules id %d: %w", id, err)
			}
			hr.re = re
		}
		r.Headers = append(r.Headers, hr)
		return nil
	}); err != nil {
		return nil, err
	}

	if err := each(ctx, q, "SELECT pseudo_order, family FROM h2_families", func(rs *sql.Rows) error {
		var o, f string
		if err := rs.Scan(&o, &f); err != nil {
			return err
		}
		r.H2Families[o] = ua.Family(f)
		return nil
	}); err != nil {
		return nil, err
	}

	if err := each(ctx, q, "SELECT prefix FROM exempt_paths", func(rs *sql.Rows) error {
		var p string
		if err := rs.Scan(&p); err != nil {
			return err
		}
		r.Exempt = append(r.Exempt, p)
		return nil
	}); err != nil {
		return nil, err
	}
	if r.Policy, err = loadPolicy(ctx, q); err != nil {
		return nil, err
	}
	if r.Rates, err = loadRates(ctx, q); err != nil {
		return nil, err
	}
	return r, nil
}

// Polled so edits made with any SQLite tool take effect.
func (s *Store) WatchRules(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Reload(ctx); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}
