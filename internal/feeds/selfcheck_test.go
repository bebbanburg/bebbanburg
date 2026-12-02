package feeds

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bebbanburg/bebbanburg/internal/knownfp"
	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/bebbanburg/internal/ua"
)

// Every recorded browser has to pass the checks built from the recordings
// when it claims its own version.
func TestRecordedBrowsersPassOwnVersion(t *testing.T) {
	var f Fetcher
	got, err := f.Get(context.Background(), "embed://recordings.jsonl", "", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := parseRecordings(Env{}, Feed{}, got.Body)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, x := range res.Fingerprints {
		if _, err := st.DB.Exec(`INSERT INTO known_fingerprints
			(ja4, ja4_stable, ja3, ja4t, h2, client, family, kind, user_agent, feed, note, header_order, fetch_order, headers_prio) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			x.JA4, x.JA4Stable, x.JA3, x.JA4T, x.H2, x.Client, x.Family, x.Kind, x.UserAgent, "recorded", x.Note, x.HeaderOrder, x.FetchOrder, x.HeadersPrio); err != nil {
			t.Fatal(err)
		}
	}
	idx, err := knownfp.Load(context.Background(), st.DB)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range res.Fingerprints {
		if x.Kind != "browser" || (x.Family != "chromium" && x.Family != "gecko") {
			continue
		}
		n++
		in := ua.Parse(x.UserAgent)
		major := in.Major
		if in.Family == ua.Chromium {
			major = in.EngineMajor
		}
		if !idx.VersionFits(x.JA4Stable, x.H2, x.Family, major) {
			t.Errorf("%s: tls-version-mismatch", x.Client)
		}
		if x.HeaderOrder != "" && !knownfp.OrderConsistent(strings.Split(x.HeaderOrder, ","), idx.HeaderOrders(x.Family, major)) {
			t.Errorf("%s: hdr-order-mismatch", x.Client)
		}
		if x.FetchOrder != "" && !knownfp.OrderConsistent(strings.Split(x.FetchOrder, ","), idx.FetchOrders(x.Family, major)) {
			t.Errorf("%s: verify-hdr-order", x.Client)
		}
		if x.HeadersPrio != "" && !slices.Contains(idx.HeadersPrios(x.Family, major), x.HeadersPrio) {
			t.Errorf("%s: h2-prio-mismatch", x.Client)
		}
	}
	if n < 200 {
		t.Fatalf("only %d browsers checked", n)
	}
}
