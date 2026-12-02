package seeds

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/bebbanburg/ua"
)

func TestSeedRecordings(t *testing.T) {
	n := 0
	for _, name := range []string{"recordings.jsonl", "published.jsonl"} {
		b, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(b) {
			var r struct{ Label, Kind, Family, UA string }
			if err := json.Unmarshal(line, &r); err != nil {
				t.Fatal(err)
			}
			if r.Kind != "browser" || r.UA == "" {
				continue
			}
			n++
			browser, version, _ := strings.Cut(strings.TrimPrefix(r.Label, "browser-"), "-")
			want := ua.Info{Family: ua.Family(r.Family), Browser: browser, Major: major(version)}
			got := ua.Parse(r.UA)
			if browser == "brave" || browser == "vivaldi" { // they send Chrome's UA unchanged
				want.Browser, want.Major = "chrome", got.EngineMajor
			}
			if got.Family != want.Family || got.Browser != want.Browser || got.Major != want.Major {
				t.Errorf("%s: got %s %s %d\n  %s", r.Label, got.Family, got.Browser, got.Major, r.UA)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d browser recordings read", n)
	}
}

func major(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	return n
}
