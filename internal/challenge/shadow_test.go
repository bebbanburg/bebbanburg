package challenge

import "testing"

func TestShadowCodeLoggedNotScored(t *testing.T) {
	w := func(c string) int {
		if c == "js-webdriver" {
			return -1
		}
		return 0
	}
	score, why := Score(Signals{Webdriver: true}, "", UAView{}, w)
	if score != 0 || !contains(why, "shadow:js-webdriver") || contains(why, "js-webdriver") {
		t.Fatalf("score %d, reasons %v", score, why)
	}

	var r Result
	r.Add("js-probe", w, 60)
	r.Add("js-webdriver", w, 60)
	if r.Score != 0 || len(r.Reasons) != 1 || r.Reasons[0] != "shadow:js-webdriver" {
		t.Fatalf("Add: %+v", r)
	}
	r.Add("js-x", func(string) int { return 70 }, 60)
	if r.Score != 70 || r.OK {
		t.Fatalf("Add of a scored code: %+v", r)
	}
}
