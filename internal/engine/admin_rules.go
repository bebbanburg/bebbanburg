package engine

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/bebbanburg/bebbanburg/internal/rulex"
	"github.com/bebbanburg/bebbanburg/internal/store"
)

var ruleTables = map[string][]string{
	"policy_rules": {"enabled", "priority", "methods", "path", "query", "ua", "header", "asns", "countries", "ip_feed", "expr", "action", "weight", "note"},
	"rate_rules":   {"enabled", "priority", "expr", "keys", "requests", "period_seconds", "action", "timeout_seconds", "note"},
}

var errNotFound = errors.New("not found")

func (e *Engine) ruleRoutes(mux *http.ServeMux, j func(http.ResponseWriter, int, any), fail func(http.ResponseWriter, int, error)) {
	mux.HandleFunc("GET /rules/fields", func(w http.ResponseWriter, r *http.Request) {
		j(w, 200, rulex.KnownFields())
	})
	mux.HandleFunc("POST /rules/check", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Expr    string `json:"expr"`
			Request *struct {
				Method  string            `json:"method"`
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
				IP      string            `json:"ip"`
				ASN     int               `json:"asn"`
				Country string            `json:"country"`
			} `json:"request"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
			fail(w, 400, err)
			return
		}
		x, err := rulex.Compile(in.Expr)
		if err != nil {
			out := map[string]any{"ok": false, "error": err.Error()}
			var re *rulex.Error
			if errors.As(err, &re) {
				out["pos"] = re.Pos
			}
			j(w, 400, out)
			return
		}
		out := map[string]any{"ok": true, "fields": x.Fields(), "lists": x.Lists()}
		if t := in.Request; t != nil {
			method := cmp.Or(t.Method, http.MethodGet)
			req, err := http.NewRequestWithContext(r.Context(), method, cmp.Or(t.URL, "https://example.com/"), nil)
			if err != nil {
				fail(w, 400, err)
				return
			}
			for k, v := range t.Headers {
				req.Header.Set(k, v)
			}
			req.RequestURI = req.URL.RequestURI()
			env := &rulex.Env{Req: req, ASN: t.ASN, Country: strings.ToUpper(t.Country), TLS: req.URL.Scheme == "https"}
			if t.IP != "" {
				if env.IP, err = netip.ParseAddr(t.IP); err != nil {
					fail(w, 400, err)
					return
				}
			}
			if d := e.Data(); d != nil {
				env.InList = func(name string, ip netip.Addr) bool { return d.IP.InFeed(name, ip) }
			}
			out["match"] = x.Match(env)
		}
		j(w, 200, out)
	})
	for path, table := range map[string]string{"policy-rules": "policy_rules", "rate-rules": "rate_rules"} {
		mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, r *http.Request) {
			rows, err := listRows(r.Context(), e.Store.DB, table)
			if err != nil {
				fail(w, 500, err)
				return
			}
			j(w, 200, rows)
		})
		mux.HandleFunc("PUT /"+path+"/{name}", func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			d := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
			d.UseNumber()
			if err := d.Decode(&body); err != nil {
				fail(w, 400, err)
				return
			}
			rules, err := upsertRule(r.Context(), e.Store, table, r.PathValue("name"), body)
			if err != nil {
				fail(w, 400, err)
				return
			}
			e.Apply(rules)
			j(w, 200, map[string]bool{"ok": true})
		})
		mux.HandleFunc("DELETE /"+path+"/{name}", func(w http.ResponseWriter, r *http.Request) {
			rules, err := e.Store.Edit(r.Context(), func(tx *sql.Tx) error {
				res, err := tx.ExecContext(r.Context(), "DELETE FROM "+table+" WHERE name = ?", r.PathValue("name"))
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					return errNotFound
				}
				return nil
			})
			switch {
			case errors.Is(err, errNotFound):
				fail(w, 404, fmt.Errorf("no rule %q", r.PathValue("name")))
			case err != nil:
				fail(w, 400, err)
			default:
				e.Apply(rules)
				j(w, 200, map[string]bool{"ok": true})
			}
		})
	}

	mux.HandleFunc("GET /config/versions", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 50
		}
		vs, err := e.Store.Versions(r.Context(), limit)
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, vs)
	})
	mux.HandleFunc("GET /config/versions/{id}/diff", func(w http.ResponseWriter, r *http.Request) {
		id, err1 := strconv.ParseInt(r.PathValue("id"), 10, 64)
		against, err2 := int64(0), error(nil)
		if a := r.URL.Query().Get("against"); a != "" {
			against, err2 = strconv.ParseInt(a, 10, 64)
		}
		if err := errors.Join(err1, err2); err != nil {
			fail(w, 400, err)
			return
		}
		d, err := e.Store.VersionDiff(r.Context(), id, against)
		if errors.Is(err, store.ErrNoVersion) {
			fail(w, 404, err)
			return
		}
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, d)
	})
	mux.HandleFunc("POST /config/versions/{id}/restore", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			fail(w, 400, err)
			return
		}
		rules, err := e.Store.RestoreVersion(r.Context(), id)
		if errors.Is(err, store.ErrNoVersion) {
			fail(w, 404, err)
			return
		}
		if err != nil {
			fail(w, 409, err)
			return
		}
		e.Apply(rules)
		j(w, 200, map[string]any{"ok": true, "loaded": rules.Loaded})
	})
}

func listRows(ctx context.Context, db *sql.DB, table string) ([]map[string]any, error) {
	cols := append([]string{"name"}, ruleTables[table]...)
	rs, err := db.QueryContext(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM "+table+" ORDER BY priority, name")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []map[string]any{}
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := map[string]any{}
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				vals[i] = string(b)
			}
			row[c] = vals[i]
		}
		row["enabled"] = row["enabled"] == int64(1)
		out = append(out, row)
	}
	return out, rs.Err()
}

// upsertRule creates the rule or changes the columns the body names; the
// edit only commits if every rule still loads.
func upsertRule(ctx context.Context, st *store.Store, table, name string, body map[string]any) (*store.Rules, error) {
	allowed := ruleTables[table]
	cols := []string{"name"}
	args := []any{name}
	var sets []string
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			return nil, fmt.Errorf("unknown field %q (fields: %s)", k, strings.Join(allowed, ", "))
		}
		var v any
		switch x := body[k].(type) {
		case bool:
			v = 0
			if x {
				v = 1
			}
		case json.Number:
			n, err := x.Float64()
			if err != nil || n != math.Trunc(n) {
				return nil, fmt.Errorf("%s: %q is not an integer", k, x)
			}
			v = int64(n)
		case string:
			v = x
		default:
			return nil, fmt.Errorf("%s: unsupported value %v", k, x)
		}
		cols = append(cols, k)
		args = append(args, v)
		sets = append(sets, k+" = ?")
	}
	return st.Edit(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE name = ?", name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			_, err := tx.ExecContext(ctx, "INSERT INTO "+table+" ("+strings.Join(cols, ", ")+") VALUES ("+
				strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ")+")", args...)
			return err
		}
		if len(sets) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE "+table+" SET "+strings.Join(sets, ", ")+" WHERE name = ?", append(args[1:], name)...)
		return err
	})
}
