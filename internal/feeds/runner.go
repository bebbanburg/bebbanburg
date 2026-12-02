package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Runner struct {
	DB    *sql.DB
	Fetch *Fetcher
	Log   *slog.Logger

	// Set by feeds export: Export receives every feed's records, and Carry
	// (the previous bundle) supplies feeds that are not due or whose source failed.
	Export func(f Feed, res Result, fetched time.Time) error
	Carry  *Bundle

	mu       sync.Mutex
	remote   *Bundle
	opened   bool
	forced   bool
	only     []string
	canaries []string
}

type Status struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Enabled      bool   `json:"enabled"`
	Category     string `json:"category"`
	Score        int    `json:"score"`
	Origin       string `json:"origin"`
	RefreshHours int    `json:"refresh_hours"`
	LastSuccess  string `json:"last_success"`
	LastCount    int    `json:"last_count"`
	LastError    string `json:"last_error"`
	URL          string `json:"url"`
}

func (r *Runner) List(ctx context.Context) ([]Status, error) {
	rs, err := r.DB.QueryContext(ctx, `SELECT name, kind, enabled, category, score, origin, refresh_hours,
		COALESCE(last_success,''), last_count, last_error, url FROM feeds ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Status
	for rs.Next() {
		var s Status
		if err := rs.Scan(&s.Name, &s.Kind, &s.Enabled, &s.Category, &s.Score, &s.Origin, &s.RefreshHours,
			&s.LastSuccess, &s.LastCount, &s.LastError, &s.URL); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rs.Err()
}

func (r *Runner) load(ctx context.Context, names []string, force bool) ([]Feed, error) {
	rs, err := r.DB.QueryContext(ctx, `SELECT name, kind, format, url, category, param, origin, license, score, refresh_hours,
		enabled, COALESCE(last_success,''), etag, last_modified FROM feeds ORDER BY kind = 'bots' DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	now := time.Now()
	var out []Feed
	for rs.Next() {
		var f Feed
		if err := rs.Scan(&f.Name, &f.Kind, &f.Format, &f.URL, &f.Category, &f.Param, &f.Origin, &f.License, &f.Score,
			&f.RefreshHours, &f.Enabled, &f.LastSuccess, &f.ETag, &f.LastModified); err != nil {
			return nil, err
		}
		if len(names) > 0 {
			if want[f.Name] {
				out = append(out, f)
			}
			continue
		}
		if !f.Enabled || f.Format == "child" {
			continue
		}
		if !force && f.LastSuccess != "" {
			if t, err := time.Parse(time.RFC3339, f.LastSuccess); err == nil &&
				now.Sub(t) < time.Duration(max(f.RefreshHours, 1))*time.Hour {
				continue
			}
		}
		out = append(out, f)
	}
	return out, rs.Err()
}

func (r *Runner) setting(ctx context.Context, key string) string {
	var v string
	_ = r.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	return v
}

func (r *Runner) Update(ctx context.Context, names []string, force bool) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remote, r.opened, r.forced, r.only, r.canaries = nil, false, force, names, nil
	env := Env{Ctx: ctx, Fetch: r.Fetch}
	for _, s := range strings.Split(r.setting(ctx, "bot_verify_exclude"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			env.VerifyExclude = append(env.VerifyExclude, s)
		}
	}
	changed := 0
	var errs []string
	done := map[string]bool{}
	// Two passes: bot catalogues can create new verification feeds.
	for pass := 0; pass < 2; pass++ {
		list, err := r.load(ctx, names, force)
		if err != nil {
			return changed, err
		}
		for _, f := range list {
			if done[f.Name] || ctx.Err() != nil {
				continue
			}
			done[f.Name] = true
			n, ch, err := r.one(ctx, env, f, force)
			if err != nil {
				errs = append(errs, f.Name+": "+err.Error())
				r.Log.Warn("feed failed", "feed", f.Name, "err", err)
				continue
			}
			if ch {
				changed++
				r.Log.Info("feed updated", "feed", f.Name, "records", n)
			}
		}
		if len(names) > 0 {
			break
		}
	}
	if len(names) == 0 && len(errs) == 0 {
		// Only a full, clean run may drop data of feeds no longer listed.
		n, err := r.PruneOrphans(ctx)
		if err != nil {
			return changed, err
		}
		if n > 0 {
			r.Log.Info("pruned data of removed feeds", "rows", n)
			changed++
		}
	}
	debug.FreeOSMemory() // large downloads/parses are garbage now
	if changed > 0 {
		if _, err := r.DB.ExecContext(ctx, "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'data_version'"); err != nil {
			return changed, err
		}
	}
	if len(errs) > 0 {
		return changed, errors.New(strings.Join(errs, "; "))
	}
	return changed, ctx.Err()
}

func (r *Runner) one(ctx context.Context, env Env, f Feed, force bool) (int, bool, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET last_attempt = ? WHERE name = ?", now, f.Name)
	fail := func(err error) (int, bool, error) {
		_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET last_error = ? WHERE name = ?", err.Error(), f.Name)
		return 0, false, err
	}
	got, err := r.records(ctx, env, f, force)
	if err != nil {
		return fail(err)
	}
	if got.notModified {
		_, err := r.DB.ExecContext(ctx, "UPDATE feeds SET last_success = ?, last_error = '' WHERE name = ?", now, f.Name)
		return 0, false, err
	}
	res := got.res
	if f.Kind == "bots" {
		res = r.dropBrowserMatches(ctx, f, res)
	}
	if res.Count() == 0 {
		if f.Origin != "seed" && f.Origin != "manual" {
			// Auto-discovered source that isn't a list we can read: switched off,
			// not a failed run (a fresh install's first update must not exit with an error).
			fail(errors.New("no records parsed; auto-discovered feed disabled"))
			_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET enabled = 0 WHERE name = ?", f.Name)
			r.Log.Warn("auto-discovered feed disabled: no records parsed", "feed", f.Name)
			return 0, false, nil
		}
		return fail(errors.New("no records parsed; keeping previous data"))
	}
	var prev int
	_ = r.DB.QueryRowContext(ctx, "SELECT last_count FROM feeds WHERE name = ?", f.Name).Scan(&prev)
	if !force && prev >= 1000 && res.Count() < prev/10 {
		// A truncated download or a broken mirror must not wipe good data.
		return fail(fmt.Errorf("only %d records (previously %d); keeping previous data, run with -force to accept", res.Count(), prev))
	}
	n, err := r.write(ctx, f, res)
	if err != nil {
		return fail(fmt.Errorf("write: %w", err))
	}
	if _, err := r.DB.ExecContext(ctx, `UPDATE feeds SET last_success = ?, last_error = '', last_count = ?,
		etag = ?, last_modified = ? WHERE name = ?`, now, n, got.etag, got.lastMod, f.Name); err != nil {
		return n, true, err
	}
	if r.Export != nil {
		return n, true, r.Export(f, res, got.fetched)
	}
	return n, true, nil
}

// A source down this long is dropped from the bundle rather than republished stale.
const carryMaxAge = 7 * 24 * time.Hour

type records struct {
	res           Result
	etag, lastMod string
	fetched       time.Time
	notModified   bool
}

func (r *Runner) records(ctx context.Context, env Env, f Feed, force bool) (records, error) {
	carry, hasCarry := r.carried(f)
	if hasCarry && time.Since(carry.Fetched) < time.Duration(max(f.RefreshHours, 1))*time.Hour {
		return r.fromBundle(ctx, r.Carry, carry, "")
	}
	if b := r.bundle(ctx); b != nil {
		if e, ok := b.Feeds[f.Name]; ok && e.URL == f.URL && e.Format == f.Format {
			marker := "intel:" + e.SHA256
			if !force && f.ETag == marker {
				return records{notModified: true}, nil
			}
			got, err := r.fromBundle(ctx, b, e, marker)
			if err == nil {
				return got, nil
			}
			r.Log.Warn("bundle file failed; fetching the source", "feed", f.Name, "err", err)
		}
	}
	got, err := r.direct(ctx, env, f, force)
	if hasCarry && time.Since(carry.Fetched) < carryMaxAge &&
		(err != nil || got.res.Count() == 0 && !got.notModified || carry.Records >= 1000 && got.res.Count() < carry.Records/10) {
		r.Log.Warn("source failed or shrank; keeping the previous bundle's copy", "feed", f.Name, "err", err, "records", got.res.Count(), "previous", carry.Records)
		return r.fromBundle(ctx, r.Carry, carry, "")
	}
	return got, err
}

func (r *Runner) carried(f Feed) (BundleFeed, bool) {
	if r.Carry == nil {
		return BundleFeed{}, false
	}
	e, ok := r.Carry.Feeds[f.Name]
	return e, ok && e.URL == f.URL && e.Format == f.Format
}

func (r *Runner) fromBundle(ctx context.Context, b *Bundle, e BundleFeed, marker string) (records, error) {
	res, err := b.Result(ctx, e)
	return records{res: res, etag: marker, fetched: e.Fetched}, err
}

// bundle opens the configured intel bundle once per Update; nil means fetch every source directly.
func (r *Runner) bundle(ctx context.Context) *Bundle {
	if r.opened || r.Carry != nil {
		return r.remote
	}
	r.opened = true
	src := strings.TrimSpace(r.setting(ctx, "feeds_source"))
	if src == "" || src == "direct" {
		return nil
	}
	key, err := ParseBundleKey(r.setting(ctx, "feeds_source_key"))
	if err != nil {
		r.Log.Warn("feeds_source_key", "err", err)
		return nil
	}
	b, err := OpenBundle(ctx, r.Fetch, src, key)
	if err != nil {
		r.Log.Warn("feed bundle unavailable; fetching sources directly", "source", src, "err", err)
		return nil
	}
	if age := time.Since(b.Built); age > bundleMaxAge {
		r.Log.Warn("feed bundle is stale; fetching sources directly", "source", src, "built", b.Built)
		return nil
	}
	var need []BundleFeed
	have := map[string]string{}
	if rs, err := r.DB.QueryContext(ctx, "SELECT name, etag FROM feeds WHERE enabled = 1"); err == nil {
		for rs.Next() {
			var n, e string
			if rs.Scan(&n, &e) == nil {
				have[n] = e
			}
		}
		rs.Close()
	}
	for n, e := range b.Feeds {
		// Feeds a bot catalogue has yet to create are fetched too: a fresh install has none of them.
		if len(r.only) > 0 && !slices.Contains(r.only, n) {
			continue
		}
		if etag, ok := have[n]; r.forced || !ok || etag != "intel:"+e.SHA256 {
			need = append(need, e)
		}
	}
	b.Prefetch(ctx, need)
	r.remote = b
	return b
}

func (r *Runner) direct(ctx context.Context, env Env, f Feed, force bool) (records, error) {
	etag, lm := f.ETag, f.LastModified
	if force || strings.HasPrefix(etag, "intel:") {
		etag, lm = "", ""
	}
	hk, hv := "", ""
	if p, ok := strings.CutPrefix(f.Param, "header:"); ok {
		name, src, _ := strings.Cut(p, "=")
		if v, ok := strings.CutPrefix(src, "env:"); ok {
			src = os.Getenv(v)
		}
		hk, hv = name, src
		if hv == "" {
			return records{}, fmt.Errorf("feed param %q: value is empty", f.Param)
		}
	}
	got, err := r.Fetch.GetWithHeader(ctx, f.URL, etag, lm, hk, hv)
	if err != nil {
		return records{}, err
	}
	if got.NotModified {
		return records{notModified: true}, nil
	}
	res, err := Parse(env, f, got.Body)
	if err != nil {
		return records{}, fmt.Errorf("parse: %w", err)
	}
	return records{res: res, etag: got.ETag, lastMod: got.LastModified, fetched: time.Now()}, nil
}

func DataVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var v string
	if err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'data_version'").Scan(&v); err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

func (r *Runner) Run(ctx context.Context, every time.Duration, enabled func() bool) {
	tick := func() {
		if enabled != nil && !enabled() {
			return
		}
		if _, err := r.Update(ctx, nil, false); err != nil && ctx.Err() == nil {
			r.Log.Warn("feed update finished with errors", "err", err)
		}
	}
	tick()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
