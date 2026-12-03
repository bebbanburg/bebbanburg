package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// cfgTable is an operator-edited table, or the operator-edited rows of one.
// Merge tables hold rows that migrations own (every setting, every weight):
// a restore updates their values and never removes a row.
type cfgTable struct {
	name  string
	key   []string
	cols  []string
	where string
	merge bool
}

var configTables = []cfgTable{
	{name: "settings", key: []string{"key"}, cols: []string{"key", "value"}, merge: true},
	{name: "weights", key: []string{"code"}, cols: []string{"code", "weight", "soft", "shadow"}, merge: true},
	{name: "policy_rules", key: []string{"name"}, cols: []string{"name", "enabled", "priority", "methods", "path", "query", "ua",
		"header", "asns", "countries", "ip_feed", "expr", "action", "weight", "note"}},
	{name: "rate_rules", key: []string{"name"}, cols: []string{"name", "enabled", "priority", "expr", "keys", "requests",
		"period_seconds", "action", "timeout_seconds", "note"}},
	{name: "ip_rules", key: []string{"cidr"}, cols: []string{"cidr", "action", "note", "expires"}, where: "source = 'manual'"},
	{name: "country_rules", key: []string{"cc"}, cols: []string{"cc", "action", "score", "note"}},
	{name: "ua_rules", key: []string{"id"}, cols: []string{"id", "kind", "match", "pattern", "enabled", "note", "source"}},
	{name: "header_rules", key: []string{"id"}, cols: []string{"id", "header", "match", "pattern", "code", "enabled", "note"}},
	{name: "exempt_paths", key: []string{"prefix"}, cols: []string{"prefix", "note"}},
	{name: "trap_paths", key: []string{"prefix"}, cols: []string{"prefix", "match", "note"}, where: "feed = 'manual'"},
	{name: "bot_policy", key: []string{"category"}, cols: []string{"category", "action", "code", "note"}},
	{name: "bot_overrides", key: []string{"feed", "ext_id"}, cols: []string{"feed", "ext_id", "action", "note"}},
	{name: "bot_verify", key: []string{"pattern"}, cols: []string{"pattern", "asns", "dns", "note"}},
	{name: "asn_name_rules", key: []string{"pattern"}, cols: []string{"pattern", "category", "score", "note"}},
	{name: "h2_families", key: []string{"pseudo_order"}, cols: []string{"pseudo_order", "family"}},
	// Feeds the intel bundle discovers come and go on their own.
	{name: "feeds", key: []string{"name"}, cols: []string{"name", "kind", "format", "url", "enabled", "refresh_hours",
		"category", "score", "param", "note"}, where: "origin = 'seed'", merge: true},
}

type snapshot map[string][]map[string]any

func takeSnapshot(ctx context.Context, q queryer) ([]byte, error) {
	snap := snapshot{}
	for _, t := range configTables {
		query := "SELECT " + strings.Join(t.cols, ", ") + " FROM " + t.name
		if t.where != "" {
			query += " WHERE " + t.where
		}
		query += " ORDER BY " + strings.Join(t.key, ", ")
		rows := []map[string]any{}
		err := each(ctx, q, query, func(rs *sql.Rows) error {
			vals := make([]any, len(t.cols))
			ptrs := make([]any, len(t.cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rs.Scan(ptrs...); err != nil {
				return err
			}
			row := make(map[string]any, len(t.cols))
			for i, c := range t.cols {
				if b, ok := vals[i].([]byte); ok {
					vals[i] = string(b)
				}
				row[c] = vals[i]
			}
			rows = append(rows, row)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.name, err)
		}
		snap[t.name] = rows
	}
	return json.Marshal(snap) // map keys sort, so equal configs encode equally
}

func decodeSnapshot(raw []byte) (snapshot, error) {
	var s snapshot
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return s, d.Decode(&s)
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func gunzip(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, 256<<20))
}

func hashOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// recordVersion stores the configuration as a new version when it differs
// from the latest one, and returns its id (0 when unchanged).
func (s *Store) recordVersion(ctx context.Context, source string, keep int) (int64, error) {
	return s.recordVersionNote(ctx, source, "", keep)
}

func (s *Store) recordVersionNote(ctx context.Context, source, note string, keep int) (int64, error) {
	s.verMu.Lock()
	defer s.verMu.Unlock()
	raw, err := takeSnapshot(ctx, s.DB)
	if err != nil {
		return 0, err
	}
	h := hashOf(raw)
	if h == s.verHash && note == "" {
		return 0, nil
	}
	var prevHash string
	var prevData []byte
	err = s.DB.QueryRowContext(ctx, "SELECT hash, data FROM config_versions ORDER BY id DESC LIMIT 1").Scan(&prevHash, &prevData)
	first := errors.Is(err, sql.ErrNoRows)
	if err != nil && !first {
		return 0, err
	}
	if prevHash == h && note == "" {
		s.verHash = h
		return 0, nil
	}
	summary := "first recorded configuration"
	if first {
		source = "initial"
	} else {
		prev, err := gunzip(prevData)
		if err != nil {
			return 0, err
		}
		a, err1 := decodeSnapshot(prev)
		b, err2 := decodeSnapshot(raw)
		if err := errors.Join(err1, err2); err != nil {
			return 0, err
		}
		summary = summarize(diffSnapshots(a, b))
	}
	if note != "" {
		summary = strings.TrimSuffix(note+": "+summary, ": ")
	}
	res, err := s.DB.ExecContext(ctx, "INSERT INTO config_versions (created, hash, source, summary, data) VALUES (?,?,?,?,?)",
		time.Now().UTC().Format(time.RFC3339), h, source, summary, gz(raw))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if keep > 0 {
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM config_versions WHERE id <= (SELECT id FROM config_versions ORDER BY id DESC LIMIT 1 OFFSET ?)`, keep); err != nil {
			return id, err
		}
	}
	s.verHash = h
	return id, nil
}

type Version struct {
	ID      int64     `json:"id"`
	Created time.Time `json:"created"`
	Source  string    `json:"source"`
	Summary string    `json:"summary"`
}

func (s *Store) Versions(ctx context.Context, limit int) ([]Version, error) {
	rs, err := s.DB.QueryContext(ctx, "SELECT id, created, source, summary FROM config_versions ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Version
	for rs.Next() {
		var v Version
		var created string
		if err := rs.Scan(&v.ID, &created, &v.Source, &v.Summary); err != nil {
			return nil, err
		}
		v.Created, _ = time.Parse(time.RFC3339, created)
		out = append(out, v)
	}
	return out, rs.Err()
}

var ErrNoVersion = errors.New("no such configuration version")

func (s *Store) version(ctx context.Context, id int64) (snapshot, error) {
	var data []byte
	err := s.DB.QueryRowContext(ctx, "SELECT data FROM config_versions WHERE id = ?", id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoVersion
	}
	if err != nil {
		return nil, err
	}
	raw, err := gunzip(data)
	if err != nil {
		return nil, err
	}
	return decodeSnapshot(raw)
}

type RowChange struct {
	Key    string            `json:"key"`
	Fields map[string][2]any `json:"fields"` // column: [before, after]
}

type TableDiff struct {
	Table   string           `json:"table"`
	Added   []map[string]any `json:"added,omitempty"`
	Removed []map[string]any `json:"removed,omitempty"`
	Changed []RowChange      `json:"changed,omitempty"`
}

// VersionDiff compares version id with against, or with the version before
// it when against is 0.
func (s *Store) VersionDiff(ctx context.Context, id, against int64) ([]TableDiff, error) {
	b, err := s.version(ctx, id)
	if err != nil {
		return nil, err
	}
	if against == 0 {
		err := s.DB.QueryRowContext(ctx, "SELECT id FROM config_versions WHERE id < ? ORDER BY id DESC LIMIT 1", id).Scan(&against)
		if errors.Is(err, sql.ErrNoRows) {
			return diffSnapshots(snapshot{}, b), nil
		}
		if err != nil {
			return nil, err
		}
	}
	a, err := s.version(ctx, against)
	if err != nil {
		return nil, err
	}
	return diffSnapshots(a, b), nil
}

func rowKey(t cfgTable, row map[string]any) string {
	parts := make([]string, len(t.key))
	for i, k := range t.key {
		parts[i] = fmt.Sprint(row[k])
	}
	return strings.Join(parts, " / ")
}

func diffSnapshots(a, b snapshot) []TableDiff {
	var out []TableDiff
	for _, t := range configTables {
		ra, okA := a[t.name]
		rb, okB := b[t.name]
		if !okA && !okB {
			continue
		}
		before := map[string]map[string]any{}
		for _, r := range ra {
			before[rowKey(t, r)] = r
		}
		d := TableDiff{Table: t.name}
		seen := map[string]bool{}
		for _, r := range rb {
			k := rowKey(t, r)
			seen[k] = true
			old, ok := before[k]
			if !ok {
				d.Added = append(d.Added, r)
				continue
			}
			ch := RowChange{Key: k, Fields: map[string][2]any{}}
			for _, c := range t.cols {
				if fmt.Sprint(old[c]) != fmt.Sprint(r[c]) {
					ch.Fields[c] = [2]any{old[c], r[c]}
				}
			}
			if len(ch.Fields) > 0 {
				d.Changed = append(d.Changed, ch)
			}
		}
		for _, r := range ra {
			if !seen[rowKey(t, r)] {
				d.Removed = append(d.Removed, r)
			}
		}
		if len(d.Added)+len(d.Removed)+len(d.Changed) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func summarize(ds []TableDiff) string {
	var parts []string
	for _, d := range ds {
		t := configTables[slices.IndexFunc(configTables, func(c cfgTable) bool { return c.name == d.Table })]
		n := len(d.Added) + len(d.Removed) + len(d.Changed)
		if n > 3 {
			parts = append(parts, fmt.Sprintf("%s +%d -%d ~%d", d.Table, len(d.Added), len(d.Removed), len(d.Changed)))
			continue
		}
		var items []string
		for _, r := range d.Added {
			items = append(items, "+"+rowKey(t, r))
		}
		for _, r := range d.Removed {
			items = append(items, "-"+rowKey(t, r))
		}
		for _, c := range d.Changed {
			items = append(items, "~"+c.Key)
		}
		parts = append(parts, d.Table+" "+strings.Join(items, ", "))
	}
	if len(parts) == 0 {
		return "no changes"
	}
	out := strings.Join(parts, "; ")
	if len(out) > 400 {
		out = out[:397] + "..."
	}
	return out
}

func sqlValue(v any) any {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i
		}
		f, _ := n.Float64()
		return f
	}
	return v
}

// RestoreVersion makes the configuration equal to version id again, as a
// new version. It only commits when the result loads, so a version that no
// longer fits the schema changes nothing.
func (s *Store) RestoreVersion(ctx context.Context, id int64) (*Rules, error) {
	snap, err := s.version(ctx, id)
	if err != nil {
		return nil, err
	}
	r, err := s.edit(ctx, "restore", fmt.Sprintf("restore of #%d", id), func(tx *sql.Tx) error {
		for _, t := range configTables {
			rows, ok := snap[t.name]
			if !ok {
				continue // taken before the table existed
			}
			if err := restoreTable(ctx, tx, t, rows); err != nil {
				return fmt.Errorf("%s: %w", t.name, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("version %d: %w", id, err)
	}
	return r, nil
}

func restoreTable(ctx context.Context, tx *sql.Tx, t cfgTable, rows []map[string]any) error {
	have := map[string]bool{}
	if err := each(ctx, tx, "SELECT name FROM pragma_table_info('"+t.name+"')", func(rs *sql.Rows) error {
		var c string
		if err := rs.Scan(&c); err != nil {
			return err
		}
		have[c] = true
		return nil
	}); err != nil {
		return err
	}
	if !t.merge {
		q := "DELETE FROM " + t.name
		if t.where != "" {
			q += " WHERE " + t.where
		}
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	for _, row := range rows {
		var cols, marks, sets []string
		var args []any
		for _, c := range t.cols {
			v, ok := row[c]
			if !ok || !have[c] {
				continue
			}
			cols = append(cols, c)
			marks = append(marks, "?")
			args = append(args, sqlValue(v))
			if !slices.Contains(t.key, c) {
				sets = append(sets, c+" = excluded."+c)
			}
		}
		q := "INSERT OR REPLACE INTO " + t.name + " (" + strings.Join(cols, ", ") + ") VALUES (" + strings.Join(marks, ", ") + ")"
		if t.merge && len(sets) > 0 {
			q = "INSERT INTO " + t.name + " (" + strings.Join(cols, ", ") + ") VALUES (" + strings.Join(marks, ", ") +
				") ON CONFLICT (" + strings.Join(t.key, ", ") + ") DO UPDATE SET " + strings.Join(sets, ", ")
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// Edit runs fn in a transaction and commits only when every rule table
// still loads; the new rules are live and recorded as a version on return.
func (s *Store) Edit(ctx context.Context, fn func(*sql.Tx) error) (*Rules, error) {
	return s.edit(ctx, "edit", "", fn)
}

func (s *Store) edit(ctx context.Context, source, note string, fn func(*sql.Tx) error) (*Rules, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return nil, err
	}
	r, err := load(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.rules.Store(r)
	if _, err := s.recordVersionNote(ctx, source, note, r.Settings.ConfigVersionsKeep); err != nil && s.Warn != nil {
		s.Warn(fmt.Errorf("config version: %w", err))
	}
	return r, nil
}
