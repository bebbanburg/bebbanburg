package challenge

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	script "github.com/bebbanburg/challenge"
)

// Every key we require must be one the script can send, or every real
// visitor would be marked incomplete.
func TestRequiredKeysExistInScript(t *testing.T) {
	keys, err := script.Keys()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range requiredSignals {
		if !slices.Contains(keys, k) {
			t.Errorf("required key %q is not in the script", k)
		}
	}
}

func TestIncompleteSubmission(t *testing.T) {
	full, _ := json.Marshal(Submission{Token: "x", Counter: "1"})
	sub, err := ParseSubmission(full)
	if err != nil || len(sub.Missing) != 0 {
		t.Fatalf("a full payload: %v %v", sub.Missing, err)
	}
	sub, _ = ParseSubmission([]byte(`{"t":"x","c":"1","s":{"ua":"x","wd":false}}`))
	if len(sub.Missing) != len(requiredSignals)-2 || slices.Contains(sub.Missing, "ua") {
		t.Fatalf("missing: %v", sub.Missing)
	}

	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	tok, _ := is.Issue("b", "/")
	sub.Token, sub.Counter, sub.Probe = tok, solveTok(t, is, tok), is.ProbeAnswer(tok, sub.Signals)
	w := func(c string) int {
		if c == "js-incomplete" {
			return 60
		}
		return 0
	}
	if r := is.Verify(sub, "b", "x", UAView{}, w); r.OK || !contains(r.Reasons, "js-incomplete") {
		t.Fatalf("incomplete payload passed: %+v", r)
	}
}
