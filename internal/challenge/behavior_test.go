package challenge

import (
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// HumanTrace is a mouse press after a curved, uneven approach, on a 120x40
// button whose centre is (400, 300).
func HumanTrace(seed uint64) *Behavior {
	rng := rand.New(rand.NewPCG(seed, 7))
	b := &Behavior{V: 1, Res: .1, Now: 5200, Vis: 2000, Last: 4300, US: -1,
		Env: []float64{1280, 800, 1, 1, 0, 85, 0, 0}, N: make([]float64, 11), K: [][]float64{}}
	tx, ty := 392.4, 306.1
	t := 4000.0
	for i := 1; i <= 30; i++ {
		f := 1 - math.Pow(1-float64(i)/30, 2.2)
		x := (1-f)*(1-f)*(tx-330) + 2*(1-f)*f*(tx-200) + f*f*tx + rng.NormFloat64()*.7
		y := (1-f)*(1-f)*(ty+240) + 2*(1-f)*f*(ty+50) + f*f*ty + rng.NormFloat64()*.7
		t += 8 + float64(rng.IntN(12)) + rng.Float64()
		b.M = append(b.M, []float64{math.Round(t*10) / 10, math.Round(x*100) / 100, math.Round(y*100) / 100, float64(1 + rng.IntN(3)), ptMouse})
	}
	b.N[nMove] = 30
	b.N[nDown] = 1
	b.A = &Activation{K: actPointer, Tr: 1, PT: ptMouse, T: t + 160, U: t + 260, X: tx, Y: ty, CX: tx - 400, CY: ty - 300,
		W: 120, H: 40, SOX: 0, SOY: 85, CW: 1, CH: 1, Pr: .5}
	return b
}

func TestHumanPressPasses(t *testing.T) {
	for seed := range uint64(20) {
		v := HumanTrace(seed).Judge(false)
		if v.Score >= behaviorSuspicious || v.Malformed != "" || len(v.Agents) > 0 {
			t.Fatalf("seed %d: %+v", seed, v)
		}
	}
}

func TestBehaviorFlags(t *testing.T) {
	cases := []struct {
		name      string
		edit      func(b *Behavior)
		flag      string
		automated bool
	}{
		{"untrusted click", func(b *Behavior) { b.A = &Activation{K: actClick, Tr: 0, T: 5000, U: -1} }, "untrusted_activation", true},
		{"hidden tab", func(b *Behavior) { b.A.Hid = 1 }, "hidden_activation", true},
		{"never visible", func(b *Behavior) { b.Vis = -1 }, "activation_unseen", false},
		{"pressed as it appeared", func(b *Behavior) { b.Vis = b.A.T - 50 }, "too_fast", false},
		{"screen equals client", func(b *Behavior) { b.A.SOY = 0 }, "screen_coords_leak", false},
		{"dead centre", func(b *Behavior) { b.A.CX, b.A.CY = .2, -.3 }, "center_hit", false},
		{"zero-length press", func(b *Behavior) { b.A.U = b.A.T + 2 }, "instant_press", false},
		{"teleport", func(b *Behavior) { b.M = b.M[:3]; b.M[2][1], b.M[2][2] = 10, 10 }, "warp_click", false},
		{"no moves at all", func(b *Behavior) { b.M = nil }, "warp_click", false},
		{"Playwright steps", func(b *Behavior) {
			b.M = nil
			for i := range 12 {
				b.M = append(b.M, []float64{b.A.T - 200 + float64(i)*10, 100 + float64(i)*25, 500 - float64(i)*16, 1, ptMouse})
			}
		}, "linear_path", true},
		{"smooth curve", func(b *Behavior) {
			b.M = nil
			for i := range 12 {
				x := float64(i)
				b.M = append(b.M, []float64{b.A.T - 200 + x*10, 100.13 + 10*x + .5*x*x, 500.37 - 8*x - .3*x*x, 1, ptMouse})
			}
		}, "polynomial_path", true},
		{"script scroll", func(b *Behavior) { b.US = b.A.T - 500 }, "unexplained_scroll", false},
		{"one-pixel touch", func(b *Behavior) { b.A.PT, b.A.CW, b.A.CH, b.A.Pr = ptTouch, 1, 1, 1 }, "touch_geometry", false},
		{"robot typing", func(b *Behavior) {
			for i := range 10 {
				b.K = append(b.K, []float64{1000 + float64(i)*50, 20})
			}
		}, "uniform_typing", true},
		{"instant key", func(b *Behavior) { b.A = &Activation{K: actKey, Tr: 1, T: 5000, U: 5001} }, "instant_key", false},
		{"Enter with nothing before it", func(b *Behavior) { b.M, b.Last = nil, -1; b.A = &Activation{K: actKey, Tr: 1, T: 5000, U: 5090} }, "cold_key", false},
		{"Enter on a button never shown", func(b *Behavior) { b.Vis = -1; b.A = &Activation{K: actKey, Tr: 1, T: 5000, U: 5090} }, "activation_unseen", false},
		{"Enter as the button appeared", func(b *Behavior) { b.Vis = 4950; b.A = &Activation{K: actKey, Tr: 1, T: 5000, U: 5090} }, "too_fast", false},
	}
	for _, c := range cases {
		b := HumanTrace(1)
		c.edit(b)
		v := b.Judge(false)
		if !slices.Contains(v.Flags, c.flag) {
			t.Errorf("%s: %s not raised: %+v", c.name, c.flag, v)
		}
		if got := v.Score >= behaviorAutomated; got != c.automated {
			t.Errorf("%s: automated %v, score %.3f (%v)", c.name, got, v.Score, v.Flags)
		}
	}
}

// Weak flags together stay below automated, as in Cap: they also fit people.
func TestWeakFlagsCapped(t *testing.T) {
	b := HumanTrace(1)
	b.M = nil
	b.A.CX, b.A.CY, b.A.U = 0, 0, b.A.T+3
	v := b.Judge(false)
	if v.Score != weakCap || len(v.Flags) < 3 {
		t.Fatalf("%+v", v)
	}
}

func TestMalformedTrace(t *testing.T) {
	for name, edit := range map[string]func(*Behavior){
		"version":    func(b *Behavior) { b.V = 2 },
		"env":        func(b *Behavior) { b.Env = b.Env[:3] },
		"counter":    func(b *Behavior) { b.N[2] = 1.5 },
		"move":       func(b *Behavior) { b.M[0] = []float64{1, 2} },
		"order":      func(b *Behavior) { b.M[5][0] = -5000 },
		"activation": func(b *Behavior) { b.A.Pr = 2 },
		"too many":   func(b *Behavior) { b.M = append(b.M, make([][]float64, 300)...) },
	} {
		b := HumanTrace(1)
		edit(b)
		if v := b.Judge(false); v.Malformed == "" || v.Score < behaviorAutomated {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestReplayedTrace(t *testing.T) {
	a, b := HumanTrace(3), HumanTrace(3)
	b.Now, b.Vis = 9999, 1234 // fields outside the digest
	if a.Digest() == "" || a.Digest() != b.Digest() {
		t.Fatal("a copy of the trace must share the digest")
	}
	if HumanTrace(4).Digest() == a.Digest() {
		t.Fatal("different traces share a digest")
	}
	if v := a.Judge(true); v.Score < behaviorAutomated {
		t.Fatalf("replay not automated: %+v", v)
	}

	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	w := func(c string) int { return map[string]int{"bh-automated": 100}[c] }
	verify := func(tr *Behavior) Result {
		tok := is.IssueButton("b", "/")
		s := Signals{Behavior: tr}
		return is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Signals: s, Probe: is.ProbeAnswer(tok, s)}, "b", "", UAView{}, w)
	}
	if r := verify(HumanTrace(9)); !r.OK {
		t.Fatalf("first use: %+v", r)
	}
	if r := verify(HumanTrace(9)); r.OK || !contains(r.Reasons, "bh:replayed") {
		t.Fatalf("second use: %+v", r)
	}
}

func TestContinueRoundNeedsAPress(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	w := func(c string) int { return map[string]int{"bh-no-activation": 100, "js-probe": 100}[c] }
	tok := is.IssueButton("b", "/")
	s := Signals{Behavior: &Behavior{V: 1, Env: make([]float64, 8), N: make([]float64, 11), Vis: -1, Last: -1, US: -1}}
	r := is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Signals: s, Probe: is.ProbeAnswer(tok, s)}, "b", "", UAView{}, w)
	if r.OK || !contains(r.Reasons, "bh-no-activation") {
		t.Fatalf("no press: %+v", r)
	}
	tok = is.IssueButton("b", "/")
	s = Signals{Behavior: HumanTrace(2)}
	r = is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Signals: s}, "b", "", UAView{}, w)
	if r.OK || !contains(r.Reasons, "js-probe") {
		t.Fatalf("Continue round without the probe: %+v", r)
	}
}

func TestAgentClickFingerprints(t *testing.T) {
	press := func(x, y, cx, cy, gap, dwell float64) *Behavior {
		b := HumanTrace(1)
		b.M = [][]float64{{4000, 10, 10, 1, ptMouse}, {b.A.T - gap, x, y, 1, ptMouse}}
		b.A.X, b.A.Y, b.A.CX, b.A.CY, b.A.U = x, y, cx, cy, b.A.T+dwell
		return b
	}
	for want, b := range map[string]*Behavior{
		"cdp-automation":     press(392.4, 306.1, -7.6, 6.1, 2, 1),
		"browser-use":        press(400, 300, 0, 0, 50, 90),
		"claude-in-chrome":   press(391, 307, -9, 7, 200, 20),
		"gemini-in-chrome":   press(400, 301, 0, 1, 10, 10),
		"click:exact_center": press(400, 300, 0, 0, 300, 300),
	} {
		if v := b.Judge(false); !slices.Contains(v.Agents, want) {
			t.Errorf("%s not matched: %v", want, v.Agents)
		}
	}
}

func TestBehaviorCounters(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	tok, _ := is.Issue("b", "/")
	b := HumanTrace(1)
	b.A = nil
	b.N[nUntrustedClick], b.N[nUntrustedInput] = 4, 1
	s := Signals{Behavior: b}
	r := is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Signals: s, Probe: is.ProbeAnswer(tok, s)}, "b", "", UAView{}, func(string) int { return -1 })
	if !contains(r.Reasons, "shadow:bh-synthetic-clicks") || !contains(r.Reasons, "shadow:bh-untrusted-input") || contains(r.Reasons, "shadow:bh-no-activation") {
		t.Fatalf("counters on the first round: %v", r.Reasons)
	}
}

func TestTimingCodes(t *testing.T) {
	s := Signals{TimerStep: .1, Timing: []float64{120.3, 840.7, 1.2, 1400.5}}
	if c := timingCodes(s, 1500, false); len(c) != 0 {
		t.Fatalf("real timings flagged: %v", c)
	}
	if c := timingCodes(s, 200, false); !slices.Contains(c, "js-timing-impossible") {
		t.Fatalf("script outran its token: %v", c)
	}
	// The Continue token is issued after the page's clock started.
	if c := timingCodes(s, 200, true); len(c) != 0 {
		t.Fatalf("Continue round flagged: %v", c)
	}
	if s.TimingKey() == "" {
		t.Fatal("fine clock timings must be keyed")
	}
	s.Timing = []float64{120, 840, 1, 1400}
	if c := timingCodes(s, 1500, false); !slices.Contains(c, "js-timing-flat") {
		t.Fatalf("whole timings under a fine clock: %v", c)
	}
	s.TimerStep = 1
	if c := timingCodes(s, 1500, false); len(c) != 0 {
		t.Fatalf("a 1 ms clock gives whole timings: %v", c)
	}
	// Coarse clocks give people the same timings; they can't count as reuse.
	if k := s.TimingKey(); k != "" {
		t.Fatalf("coarse clock keyed: %s", k)
	}
}

// A keyboard user who tabs to the button, or one Enter on the focused button
// a while after it showed, is not suspicious.
func TestKeyboardPressPasses(t *testing.T) {
	for name, edit := range map[string]func(b *Behavior){
		"tabbed first": func(b *Behavior) { b.M = nil; b.Last = 4800 },
		"one Enter":    func(b *Behavior) { b.M, b.Last = nil, -1 },
	} {
		b := HumanTrace(1)
		b.A = &Activation{K: actKey, Tr: 1, T: 5000, U: 5090}
		edit(b)
		if v := b.Judge(false); v.Score >= behaviorSuspicious {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

// A generated approach steps one fixed interval (native-payload's step_ms).
// The flag is logged and weighs nothing until real traces are measured.
func TestUniformCadence(t *testing.T) {
	for seed := range uint64(20) {
		if v := HumanTrace(seed).Judge(false); slices.Contains(v.Flags, "uniform_cadence") {
			t.Fatalf("seed %d: %v", seed, v.Flags)
		}
	}
	steady := func(edit func(b *Behavior)) []string {
		b := HumanTrace(1)
		last := b.M[len(b.M)-1][0]
		for i := range b.M {
			b.M[i][0] = last - float64(len(b.M)-1-i)*16
		}
		edit(b)
		v := b.Judge(false)
		if v.Score >= behaviorSuspicious {
			t.Errorf("weighed: %.3f %v", v.Score, v.Flags)
		}
		return v.Flags
	}
	if f := steady(func(*Behavior) {}); !slices.Contains(f, "uniform_cadence") {
		t.Errorf("16 ms steps not flagged: %v", f)
	}
	for name, edit := range map[string]func(b *Behavior){
		"coarse clock": func(b *Behavior) { b.Res = 1 },
		"a step every tenth differs": func(b *Behavior) {
			for i := 10; i < len(b.M); i += 10 {
				for j := i; j < len(b.M); j++ {
					b.M[j][0] += .3
				}
			}
		},
		"touch":       func(b *Behavior) { setType(b, ptTouch) },
		"short trace": func(b *Behavior) { b.M = b.M[len(b.M)-15:] },
	} {
		if f := steady(edit); slices.Contains(f, "uniform_cadence") {
			t.Errorf("%s: flagged", name)
		}
	}
	if behaviorWeights["uniform_cadence"] != 0 {
		t.Error("uniform_cadence weighs before a soak")
	}
}

func setType(b *Behavior, pt float64) {
	for _, p := range b.M {
		p[4] = pt
	}
}
