package feeds

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/store"
)

// TestBundleQuality is the gate bebbanburg/intel runs on a bundle before
// publishing it: BUNDLE_DIR=out go test ./internal/feeds -run BundleQuality
func TestBundleQuality(t *testing.T) {
	dir := os.Getenv("BUNDLE_DIR")
	if dir == "" {
		t.Skip("BUNDLE_DIR not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := &Runner{DB: st.DB, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	key, err := ParseBundleKey(r.setting(ctx, "feeds_source_key"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenBundle(ctx, NewFetcher(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	b.Base = dir

	urls := map[string]string{}
	for _, n := range slices.Sorted(maps.Keys(b.Feeds)) {
		e := b.Feeds[n]
		if e.Records == 0 {
			t.Errorf("%s: no records", n)
		}
		if other, dup := urls[e.URL]; dup {
			t.Errorf("%s and %s download the same URL", other, n)
		}
		urls[e.URL] = n
	}
	for n, why := range b.Failed {
		t.Logf("not in this build: %s: %s", n, why)
	}

	browsers := r.canaryUAs(ctx)
	var pats []*regexp.Regexp
	for _, n := range slices.Sorted(maps.Keys(b.Feeds)) {
		if b.Feeds[n].Kind != "bots" {
			continue
		}
		res, err := b.Result(ctx, b.Feeds[n])
		if err != nil {
			t.Fatal(err)
		}
		for _, bot := range res.Bots {
			for _, p := range bot.Patterns {
				re, err := regexp.Compile(p)
				if err != nil {
					continue
				}
				pats = append(pats, re)
				for _, ua := range browsers {
					if re.MatchString(ua) {
						t.Errorf("%s: bot %q pattern %q matches the real browser %q", n, bot.Name, p, ua)
						break
					}
				}
			}
		}
	}
	rs, err := st.DB.Query("SELECT p.pattern FROM bot_patterns p JOIN bots b ON b.id = p.bot_id WHERE b.feed = 'manual' AND p.negate = 0")
	if err != nil {
		t.Fatal(err)
	}
	for rs.Next() {
		var p string
		rs.Scan(&p)
		if re, err := regexp.Compile(p); err == nil {
			pats = append(pats, re)
		}
	}
	rs.Close()
	f, err := os.Open("testdata/bot-uas.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	known := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		ua := strings.TrimSpace(sc.Text())
		if ua == "" {
			continue
		}
		known++
		if !slices.ContainsFunc(pats, func(re *regexp.Regexp) bool { return re.MatchString(ua) }) {
			t.Errorf("known bot not recognised by any list: %s", ua)
		}
	}
	t.Logf("%d feeds, %d bot patterns checked against %d real browsers, %d known bots", len(b.Feeds), len(pats), len(browsers), known)
}
