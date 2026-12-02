package feeds

import (
	"context"
	"regexp"
	"slices"

	"github.com/bebbanburg/bebbanburg/seeds"
)

// Bot patterns that match a real browser's UA are dropped before they are
// stored or published: one over-broad upstream entry must not block a browser.
func (r *Runner) dropBrowserMatches(ctx context.Context, f Feed, res Result) Result {
	uas := r.canaryUAs(ctx)
	var dropped []string
	kept := res.Bots[:0:0]
	for _, b := range res.Bots {
		pats := b.Patterns[:0:0]
		for _, p := range b.Patterns {
			if re, err := regexp.Compile(p); err == nil && slices.ContainsFunc(uas, re.MatchString) {
				dropped = append(dropped, p)
				continue
			}
			pats = append(pats, p)
		}
		if len(pats) > 0 {
			b.Patterns = pats
			kept = append(kept, b)
		}
	}
	res.Bots = kept
	if len(dropped) > 0 {
		r.Log.Info("dropped bot patterns that match real browsers", "feed", f.Name, "patterns", dropped)
	}
	return res
}

func (r *Runner) canaryUAs(ctx context.Context) []string {
	if r.canaries != nil {
		return r.canaries
	}
	uas := []string{}
	if rs, err := r.DB.QueryContext(ctx, "SELECT ua FROM ua_canaries"); err == nil {
		for rs.Next() {
			var u string
			if rs.Scan(&u) == nil {
				uas = append(uas, u)
			}
		}
		rs.Close()
	}
	if b, err := seeds.FS.ReadFile("recordings.jsonl"); err == nil {
		if rec, err := parseRecordings(Env{}, Feed{}, b); err == nil {
			for _, x := range rec.Fingerprints {
				if x.Kind == "browser" && x.UserAgent != "" {
					uas = append(uas, x.UserAgent)
				}
			}
		}
	}
	r.canaries = uas
	return uas
}
