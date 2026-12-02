package feeds

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/store"
)

func testStore(t *testing.T, upstream string) *sql.DB {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.DB.Exec(`INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, license)
		VALUES ('test_ips', 'ip', 'auto', ?, 1, 24, 'CC0-1.0')`, upstream+"/list.txt"); err != nil {
		t.Fatal(err)
	}
	return st.DB
}

func setSource(t *testing.T, db *sql.DB, src string, pub ed25519.PublicKey) {
	t.Helper()
	db.Exec("UPDATE settings SET value = ? WHERE key = 'feeds_source'", src)
	db.Exec("UPDATE settings SET value = ? WHERE key = 'feeds_source_key'", base64.StdEncoding.EncodeToString(pub))
}

func TestBundleRoundTrip(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var upHits atomic.Int32
	var upDown atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upHits.Add(1)
		if upDown.Load() {
			http.Error(w, "down", 500)
			return
		}
		io.WriteString(w, "1.2.3.0/24\n5.6.7.8\n2001:db8::/32\n")
	}))
	defer up.Close()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	// intel side
	dir := t.TempDir()
	src := testStore(t, up.URL)
	setSource(t, src, "direct", pub)
	x := &Exporter{Dir: dir, Key: priv}
	exp := &Runner{DB: src, Fetch: NewFetcher(), Log: log, Export: x.Add}
	if _, err := exp.Update(ctx, []string{"test_ips"}, true); err != nil {
		t.Fatal(err)
	}
	if err := x.Finish(nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "SOURCES.md")); !strings.Contains(string(b), "| test_ips | ip | 3 | CC0-1.0 |") {
		t.Fatalf("SOURCES.md:\n%s", b)
	}

	// install side: the bundle is used and the upstream is never asked
	bundleSrv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer bundleSrv.Close()
	upDown.Store(true)
	before := upHits.Load()
	dst := testStore(t, up.URL)
	setSource(t, dst, bundleSrv.URL, pub)
	r := &Runner{DB: dst, Fetch: NewFetcher(), Log: log}
	if _, err := r.Update(ctx, []string{"test_ips"}, false); err != nil {
		t.Fatal(err)
	}
	var n int
	var etag string
	dst.QueryRow("SELECT last_count, etag FROM feeds WHERE name = 'test_ips'").Scan(&n, &etag)
	if n != 3 || !strings.HasPrefix(etag, "intel:") || upHits.Load() != before {
		t.Fatalf("count %d, etag %q, upstream hits %d", n, etag, upHits.Load()-before)
	}
	var rows int
	dst.QueryRow("SELECT COUNT(*) FROM ip_ranges WHERE feed = 'test_ips'").Scan(&rows)
	if rows != 3 {
		t.Fatalf("%d ranges written", rows)
	}
	if ch, err := r.Update(ctx, []string{"test_ips"}, false); err != nil || ch != 0 {
		t.Fatalf("unchanged bundle must be a no-op: changed %d, %v", ch, err)
	}

	// a tampered manifest is refused, so the install falls back to the (down) source
	m, _ := os.ReadFile(filepath.Join(dir, manifestName))
	os.WriteFile(filepath.Join(dir, manifestName), []byte(strings.Replace(string(m), `"records": 3`, `"records": 4`, 1)), 0o644)
	if _, err := r.Update(ctx, []string{"test_ips"}, true); err == nil || upHits.Load() == before {
		t.Fatal("a tampered manifest must not be used")
	}
	os.WriteFile(filepath.Join(dir, manifestName), m, 0o644)

	// next intel run with the source down: the previous copy is carried over
	prev, err := OpenBundle(ctx, NewFetcher(), dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	dir2 := t.TempDir()
	x2 := &Exporter{Dir: dir2, Key: priv}
	src2 := testStore(t, up.URL)
	setSource(t, src2, "direct", pub)
	exp2 := &Runner{DB: src2, Fetch: NewFetcher(), Log: log, Export: x2.Add, Carry: prev}
	prev.Feeds["test_ips"] = func(e BundleFeed) BundleFeed { e.Fetched = e.Fetched.AddDate(0, 0, -2); return e }(prev.Feeds["test_ips"])
	if _, err := exp2.Update(ctx, []string{"test_ips"}, false); err != nil {
		t.Fatal(err)
	}
	if !x2.Has("test_ips") || x2.m.Feeds["test_ips"].SHA256 != prev.Feeds["test_ips"].SHA256 {
		t.Fatal("a failed source must keep the previous bundle's copy")
	}
}
