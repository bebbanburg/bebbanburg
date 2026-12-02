package iprep

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/ipset"
	"github.com/bebbanburg/bebbanburg/internal/store"
)

func testDB(t testing.TB, lists int) *sql.DB {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	db := st.DB
	db.Exec("DELETE FROM feeds")
	rng := rand.New(rand.NewPCG(3, 4))
	tx, _ := db.Begin()
	for i := range lists {
		kind := "ip"
		if i%10 == 9 {
			kind = "bot_ip"
		}
		name := fmt.Sprintf("l%02d", i)
		tx.Exec("INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, category, score) VALUES (?,?,?,?,1,24,?,?)",
			name, kind, "auto", "x://"+name, []string{"abuse", "vpn", "datacenter"}[i%3], 10+i)
		for range 2000 {
			a := netip.AddrFrom4([4]byte{byte(1 + rng.IntN(3)), byte(rng.IntN(256)), byte(rng.IntN(256)), 0})
			r := ipset.PrefixRange(netip.PrefixFrom(a, 16+rng.IntN(9)).Masked())
			tx.Exec("INSERT INTO ip_ranges (feed, lo, hi) VALUES (?,?,?)", name, r.Lo.Bytes(), r.Hi.Bytes())
		}
	}
	tx.Exec("UPDATE feeds SET enabled = 0 WHERE name = 'l03'")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return db
}

// The merged index must answer exactly what asking every list in turn did.
func TestMergedMatchesEveryList(t *testing.T) {
	ctx := context.Background()
	db := testDB(t, 40)
	idx, err := Load(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	type ref struct {
		name, kind, cat string
		score           int
		set             *ipset.Set
	}
	var refs []ref
	rs, _ := db.Query("SELECT name, kind, category, score FROM feeds WHERE kind IN ('ip','bot_ip') AND enabled = 1 ORDER BY rowid")
	for rs.Next() {
		var r ref
		rs.Scan(&r.name, &r.kind, &r.cat, &r.score)
		refs = append(refs, r)
	}
	rs.Close()
	for i := range refs {
		refs[i].set, _ = loadSet(ctx, db, refs[i].name)
	}
	rng := rand.New(rand.NewPCG(5, 6))
	for range 300000 {
		a := netip.AddrFrom4([4]byte{byte(rng.IntN(5)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		var want []Hit
		for _, r := range refs {
			if r.kind == "ip" && r.set.Contains(a) {
				want = append(want, Hit{r.name, r.cat, r.score})
			}
		}
		if got := idx.Lookup(a); !slices.Equal(got, want) {
			t.Fatalf("%s: merged %v, per list %v", a, got, want)
		}
		for _, r := range refs {
			if idx.InFeed(r.name, a) != r.set.Contains(a) {
				t.Fatalf("InFeed(%s, %s) disagrees", r.name, a)
			}
		}
	}
	if idx.InFeed("l03", netip.MustParseAddr("1.0.0.1")) || idx.Sizes()["l03"] != 0 {
		t.Fatal("a disabled list must not be loaded")
	}
	if len(idx.Sizes()) != 39 {
		t.Fatalf("%d lists sized, want 39", len(idx.Sizes()))
	}
}

func BenchmarkLookup(b *testing.B) {
	idx, err := Load(context.Background(), testDB(b, 80))
	if err != nil {
		b.Fatal(err)
	}
	a := netip.MustParseAddr("2.100.50.1")
	b.ResetTimer()
	for b.Loop() {
		idx.Lookup(a)
	}
}
