package challenge

import (
	"bytes"
	"slices"
	"testing"

	"github.com/bebbanburg/ua"
)

func verifyClean(t *testing.T, is *Issuer, w Weights) Result {
	t.Helper()
	tok, _ := is.Issue("b", "/")
	plain, uaRaw, err := is.CleanSubmission(tok)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := ParseSubmission(plain)
	if err != nil || len(sub.Missing) > 0 {
		t.Fatalf("fixture lacks %v (%v): re-record it, see selfcheck.go", sub.Missing, err)
	}
	u := ua.Parse(uaRaw)
	return is.Verify(sub, "b", uaRaw, UAView{Family: string(u.Family), EngineMajor: u.EngineMajor, Mobile: u.Mobile, OS: u.OS}, w)
}

// The recorded Chrome raises nothing even with every check weighted, for a
// hashcash token and a PBKDF2 one. Timing is left to the engine's self check,
// which waits as long as the recording took.
func TestCleanSubmissionRaisesNothing(t *testing.T) {
	every := func(c string) int {
		if c == "js-timing-impossible" {
			return 0
		}
		return 1
	}
	for _, cost := range []int{0, 100} {
		is := powIssuer(t, cost, 8)
		cfg := is.Config()
		cfg.SignalFailAt = 60
		is.SetConfig(cfg)
		if r := verifyClean(t, is, every); r.Fatal != "" || !r.OK || len(r.Reasons) > 0 {
			t.Errorf("pow_cost %d: %+v", cost, r)
		}
	}
}

// What a check sees in the recording is what the self check reports.
func TestCleanSubmissionCarriesSignals(t *testing.T) {
	saved := cleanSignals
	t.Cleanup(func() { cleanSignals = saved })
	cleanSignals = bytes.Replace(saved, []byte(`"wd": false`), []byte(`"wd": true`), 1)
	if bytes.Equal(cleanSignals, saved) {
		t.Fatal("fixture has no webdriver flag to flip")
	}
	is := powIssuer(t, 100, 8)
	if r := verifyClean(t, is, func(string) int { return 1 }); !slices.Contains(r.Reasons, "js-iframe-mismatch") {
		t.Fatalf("the iframe's flipped flag not seen: %+v", r)
	}
}
