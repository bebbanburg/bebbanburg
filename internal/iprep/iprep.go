package iprep

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"

	"github.com/bebbanburg/bebbanburg/internal/ipset"
)

type Hit struct {
	Feed     string `json:"feed"`
	Category string `json:"category"`
	Score    int    `json:"score"`
}

type list struct {
	name, category string
	score, n       int
}

// Index answers which lists hold an address with one search over all of them
// merged; bot verification lists stay separate, they are only asked by name.
type Index struct {
	lists  []list
	merged *ipset.Tagged
	byName map[string]int
	verify map[string]*ipset.Set
	total  int
}

func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	rs, err := db.QueryContext(ctx, "SELECT name, kind, category, score FROM feeds WHERE kind IN ('ip','bot_ip') AND enabled = 1 ORDER BY rowid")
	if err != nil {
		return nil, err
	}
	type row struct {
		list
		kind string
	}
	var rows []row
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.name, &r.kind, &r.category, &r.score); err != nil {
			rs.Close()
			return nil, err
		}
		rows = append(rows, r)
	}
	rs.Close()
	idx := &Index{byName: map[string]int{}, verify: map[string]*ipset.Set{}}
	var sets []*ipset.Set
	for _, r := range rows {
		set, err := loadSet(ctx, db, r.name)
		if err != nil {
			return nil, err
		}
		if set.Len() == 0 {
			continue
		}
		idx.total += set.Len()
		if r.kind == "bot_ip" {
			idx.verify[r.name] = set
			continue
		}
		r.n = set.Len()
		idx.byName[r.name] = len(idx.lists)
		idx.lists = append(idx.lists, r.list)
		sets = append(sets, set)
	}
	idx.merged = ipset.NewTagged(sets)
	return idx, nil
}

func loadSet(ctx context.Context, db *sql.DB, feed string) (*ipset.Set, error) {
	rs, err := db.QueryContext(ctx, "SELECT lo, hi FROM ip_ranges WHERE feed = ?", feed)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var b ipset.Builder
	var lo, hi []byte
	for rs.Next() {
		if err := rs.Scan(&lo, &hi); err != nil {
			return nil, err
		}
		l, err1 := ipset.FromBytes(lo)
		h, err2 := ipset.FromBytes(hi)
		if err1 == nil && err2 == nil {
			b.Add(ipset.Range{Lo: l, Hi: h})
		}
	}
	return b.Build(), rs.Err()
}

func (x *Index) Lookup(a netip.Addr) []Hit {
	if x == nil || !a.IsValid() {
		return nil
	}
	tags := x.merged.Lookup(ipset.FromAddr(a))
	if len(tags) == 0 {
		return nil
	}
	out := make([]Hit, 0, len(tags))
	for _, i := range tags {
		l := x.lists[i]
		out = append(out, Hit{l.name, l.category, l.score})
	}
	return out
}

func (x *Index) InFeed(name string, a netip.Addr) bool {
	if x == nil || !a.IsValid() {
		return false
	}
	if s, ok := x.verify[name]; ok {
		return s.Contains(a)
	}
	i, ok := x.byName[name]
	if !ok {
		return false
	}
	_, found := slices.BinarySearch(x.merged.Lookup(ipset.FromAddr(a)), uint16(i))
	return found
}

func (x *Index) Sizes() map[string]int {
	out := map[string]int{}
	if x == nil {
		return out
	}
	for _, l := range x.lists {
		out[l.name] = l.n
	}
	for n, s := range x.verify {
		out[n] = s.Len()
	}
	return out
}

func (x *Index) Total() int {
	if x == nil {
		return 0
	}
	return x.total
}

// Max per category, summed over categories, so overlapping lists of one kind don't double count.
func CategoryScore(hits []Hit) (int, []string) {
	best := map[string]Hit{}
	var order []string
	for _, h := range hits {
		b, ok := best[h.Category]
		if !ok {
			order = append(order, h.Category)
		}
		if !ok || h.Score > b.Score {
			best[h.Category] = h
		}
	}
	total := 0
	var why []string
	for _, c := range order {
		total += best[c].Score
		why = append(why, "ip:"+best[c].Feed)
	}
	return total, why
}
