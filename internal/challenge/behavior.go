package challenge

// Pointer and key evidence from the page, judged when a visitor presses
// Continue. Ported from Cap (github.com/tiagozip/cap, core/src/behavior.js and
// core/src/agents.js at a2ce595, Apache License 2.0; see third_party/cap).

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
)

type Behavior struct {
	V    int         `json:"v"`
	Res  float64     `json:"res"`  // timer resolution, ms
	Now  float64     `json:"now"`  // times are ms since the script started
	Vis  float64     `json:"vis"`  // the button first showed, -1 never
	Last float64     `json:"last"` // last trusted input >100 ms before the press, -1 none
	US   float64     `json:"us"`   // last scroll with no input to explain it, -1 none
	Env  []float64   `json:"env"`  // innerW, innerH, dpr, pointer fine, fullscreen, outerH-innerH, screenX, screenY
	N    []float64   `json:"n"`    // counters, indexed by the n* constants
	M    [][]float64 `json:"m"`    // pointer moves: t, x, y, coalesced, type
	K    [][]float64 `json:"k"`    // keys: t, held ms (-1 still down)
	A    *Activation `json:"a"`
}

const (
	nUntrustedClick = iota
	nUntrustedKey
	nWheel
	nPaste
	nMove
	nKey
	nDown
	nScroll
	nKeylessInsert
	nUntrustedInput
	nPhantomShift
)

const (
	ptMouse = 0
	ptPen   = 1
	ptTouch = 2

	actPointer = 0
	actKey     = 1
	actClick   = 2 // a click with no pointerdown before it
)

// Activation is the press on the Continue button. cx and cy are CSS pixels
// from the button's centre.
type Activation struct {
	K   int     `json:"k"`
	Tr  int     `json:"tr"`
	Hid int     `json:"hid"`
	PT  int     `json:"pt"`
	T   float64 `json:"t"`
	U   float64 `json:"u"` // release, -1 unseen
	X   float64 `json:"x"`
	Y   float64 `json:"y"`
	CX  float64 `json:"cx"`
	CY  float64 `json:"cy"`
	W   float64 `json:"w"`
	H   float64 `json:"h"`
	SOX float64 `json:"sox"` // screenX - clientX
	SOY float64 `json:"soy"`
	CW  float64 `json:"cw"` // contact size
	CH  float64 `json:"ch"`
	Pr  float64 `json:"pr"`
}

var behaviorWeights = map[string]float64{
	"replayed": .95, "malformed": .9, "untrusted_activation": .9, "linear_path": .85, "polynomial_path": .85,
	"hidden_activation": .85, "uniform_typing": .75, "activation_unseen": .7, "too_fast": .6, "superhuman_typing": .5,
	"screen_coords_leak": .5, "warp_click": .35, "instant_press": .3, "center_hit": .3, "unexplained_scroll": .3,
	"instant_key": .2, "idle_then_act": .15, "touch_geometry": .15, "cold_key": .3,
	"uniform_cadence": 0, // logged only, see cadence
}

const (
	behaviorAutomated  = .75
	behaviorSuspicious = .4
	weakCap            = .6 // the most weak flags alone can score
	fineClockMs        = 2
	maxTraceTime       = 6 * 60 * 60 * 1000
	maxCoord           = 100000
)

type BehaviorVerdict struct {
	Score     float64
	Flags     []string
	Malformed string
	Agents    []string // click and typing fingerprints: "claude-in-chrome", "click:exact_center", ...
}

func isTime(x float64) bool               { return x >= -10000 && x <= maxTraceTime }
func isCoord(x float64) bool              { return math.Abs(x) <= maxCoord }
func whole(x float64) bool                { return x == math.Trunc(x) }
func dist(ax, ay, bx, by float64) float64 { return math.Hypot(ax-bx, ay-by) }

func (t *Behavior) validate() string {
	switch {
	case t.V != 1:
		return "version"
	case t.Res < 0 || t.Res > 1000:
		return "res"
	case !isTime(t.Now) || !isTime(t.Vis) || !isTime(t.Last) || !isTime(t.US):
		return "times"
	case len(t.Env) != 8:
		return "env"
	case len(t.N) != 10 && len(t.N) != 11:
		return "counters"
	case len(t.M) > 320:
		return "moves"
	case len(t.K) > 64:
		return "keys"
	}
	for _, x := range t.Env {
		if !isCoord(x) {
			return "env"
		}
	}
	for _, x := range t.N {
		if !whole(x) || x < 0 || x > 1e7 {
			return "counters"
		}
	}
	prev := math.Inf(-1)
	for _, p := range t.M {
		if len(p) != 5 || !isTime(p[0]) || !isCoord(p[1]) || !isCoord(p[2]) || !whole(p[3]) || p[3] < 0 || p[3] > 1000 {
			return "move"
		}
		if p[4] != ptMouse && p[4] != ptPen && p[4] != ptTouch {
			return "move"
		}
		if p[0] < prev-1000 {
			return "move_order"
		}
		prev = max(prev, p[0])
	}
	for _, k := range t.K {
		if len(k) != 2 || !isTime(k[0]) || k[1] < -1 || k[1] > 60000 {
			return "key"
		}
	}
	if a := t.A; a != nil {
		if a.K < actPointer || a.K > actClick || a.Tr < 0 || a.Tr > 1 || a.Hid < 0 || a.Hid > 1 || !isTime(a.T) || !isTime(a.U) {
			return "activation"
		}
		if a.K == actPointer {
			if a.PT < ptMouse || a.PT > ptTouch || a.CW < 0 || a.CW > 10000 || a.CH < 0 || a.CH > 10000 || a.Pr < 0 || a.Pr > 1 {
				return "activation"
			}
			for _, x := range []float64{a.X, a.Y, a.CX, a.CY, a.W, a.H, a.SOX, a.SOY} {
				if !isCoord(x) {
					return "activation"
				}
			}
		}
	}
	return ""
}

func (t *Behavior) count(i int) float64 {
	if i < len(t.N) {
		return t.N[i]
	}
	return 0
}

// Digest identifies a trace up to small jitter, so one recording replayed
// through many sessions is seen. Short traces are too common to key on.
func (t *Behavior) Digest() string {
	if t == nil || t.validate() != "" || len(t.M)+len(t.K) < 8 {
		return ""
	}
	q := func(x, s float64) string { return strconv.FormatFloat(math.Round(x/s), 'f', 0, 64) }
	var parts []string
	for _, p := range t.M {
		parts = append(parts, q(p[0], 4), q(p[1], 2), q(p[2], 2))
	}
	parts = append(parts, "|")
	for _, k := range t.K {
		parts = append(parts, q(k[1], 4))
	}
	if a := t.A; a != nil {
		parts = append(parts, "|", strconv.Itoa(a.K), q(a.CX, 2), q(a.CY, 2))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:16])
}

// Judge scores the trace: 1 - prod(1 - w) over the flags raised, held to
// weakCap unless a strong flag (w >= .5) is among them.
func (t *Behavior) Judge(replayed bool) BehaviorVerdict {
	var v BehaviorVerdict
	if v.Malformed = t.validate(); v.Malformed != "" {
		v.Flags = []string{"malformed"}
	} else {
		if replayed {
			v.Flags = append(v.Flags, "replayed")
		}
		v.Flags = append(v.Flags, t.flags()...)
		v.Agents = t.agents()
	}
	keep, strong := 1.0, false
	for _, f := range v.Flags {
		keep *= 1 - behaviorWeights[f]
		strong = strong || behaviorWeights[f] >= .5
	}
	v.Score = 1 - keep
	if !strong {
		v.Score = min(v.Score, weakCap)
	}
	v.Score = math.Round(v.Score*1000) / 1000
	return v
}

func (t *Behavior) flags() []string {
	var out []string
	fine := t.Res <= fineClockMs
	fullscreen, chromeH := t.Env[4], t.Env[5]

	if iv, held := keyRhythm(t.K); len(t.K) >= 7 {
		if fine && len(iv) >= 7 && nearMedian(iv, .08) >= .75 && (len(held) < 7 || nearMedian(held, .12) >= .6) {
			out = append(out, "uniform_typing")
		}
		if fine && len(iv) >= 6 && median(iv) < 25 {
			out = append(out, "superhuman_typing")
		}
	}

	if t.Res <= .2 && t.cadence() >= 15 {
		out = append(out, "uniform_cadence")
	}

	a := t.A
	if a == nil {
		return out
	}
	if a.Tr == 0 {
		out = append(out, "untrusted_activation")
	}
	if a.Hid == 1 {
		out = append(out, "hidden_activation")
	}
	press := -1.0
	if a.U >= 0 {
		press = a.U - a.T
	}
	if a.K == actKey || a.K == actPointer {
		if t.Vis < 0 {
			out = append(out, "activation_unseen")
		} else if fine && a.T-t.Vis < 120 {
			out = append(out, "too_fast")
		}
	}
	switch a.K {
	case actKey:
		if fine && press >= 0 && press < 8 {
			out = append(out, "instant_key")
		}
		// The button has focus from the start, so one Enter is enough for
		// a person too: weak alone.
		if t.Last < 0 && len(t.M) == 0 {
			out = append(out, "cold_key")
		}
	case actPointer:
		if a.PT != ptTouch && a.SOX == 0 && a.SOY == 0 && fullscreen == 0 && chromeH >= 40 {
			out = append(out, "screen_coords_leak")
		}
		if a.W >= 16 && a.H >= 16 && math.Abs(a.CX) < .75 && math.Abs(a.CY) < .75 {
			out = append(out, "center_hit")
		}
		if t.US >= 0 && a.T >= t.US && a.T-t.US < 2000 {
			out = append(out, "unexplained_scroll")
		}
		if fine && press >= 0 && press < 8 {
			out = append(out, "instant_press")
		}
		if a.PT == ptMouse {
			if t.warped(a) {
				out = append(out, "warp_click")
				if t.Last >= 0 && a.T-t.Last >= 3000 {
					out = append(out, "idle_then_act")
				}
			}
			switch linear, poly := t.approach(a); {
			case linear:
				out = append(out, "linear_path")
			case poly:
				out = append(out, "polynomial_path")
			}
		}
		if a.PT == ptTouch && a.CW <= 2 && a.CH <= 2 && (a.Pr == 1 || a.Pr == .5) {
			out = append(out, "touch_geometry")
		}
	}
	return out
}

func (t *Behavior) mouseBefore(at float64) [][]float64 {
	var out [][]float64
	for _, p := range t.M {
		if p[4] == ptMouse && p[0] <= at {
			out = append(out, p)
		}
	}
	return out
}

// warped: the pointer reached the press point in one jump (or never moved),
// as when a driver sets the position instead of moving the mouse.
func (t *Behavior) warped(a *Activation) bool {
	before := t.mouseBefore(a.T)
	i := len(before)
	for i > 0 && dist(before[i-1][1], before[i-1][2], a.X, a.Y) <= 30 {
		i--
	}
	if i == 0 {
		return len(before) <= 2
	}
	prev := before[i-1]
	if i == len(before) {
		return dist(a.X, a.Y, prev[1], prev[2]) > 150
	}
	first := before[i]
	return dist(first[1], first[2], prev[1], prev[2]) > 150 && first[3] <= 1
}

// approach looks at the last 1.5 s of mouse moves for runs of 8 samples a
// hand can't make: constant velocity on a line, or a smooth polynomial.
func (t *Behavior) approach(a *Activation) (linear, poly bool) {
	var win [][]float64
	for _, p := range t.M {
		if p[4] == ptMouse && p[0] <= a.T && p[0] >= a.T-1500 {
			win = append(win, p)
		}
	}
	if len(win) < 6 {
		return false, false
	}
	const run = 8
	for i := 0; i+run <= len(win); i++ {
		r := win[i : i+run]
		moving := true
		for j := 1; j < len(r); j++ {
			if dist(r[j][1], r[j][2], r[j-1][1], r[j-1][2]) < .5 {
				moving = false
				break
			}
		}
		if !moving || dist(r[len(r)-1][1], r[len(r)-1][2], r[0][1], r[0][2]) < 60 {
			continue
		}
		flat := func(d []float64) bool {
			for _, x := range d {
				if math.Abs(x) > .05 {
					return false
				}
			}
			return true
		}
		if flat(diffs(r, 1, 2)) && flat(diffs(r, 2, 2)) {
			linear = true
			continue
		}
		onGrid := true
		for _, p := range r {
			onGrid = onGrid && whole(p[1]*2) && whole(p[2]*2)
		}
		if !onGrid && spread(diffs(r, 1, 3)) <= .1 && spread(diffs(r, 2, 3)) <= .1 {
			poly = true
		}
	}
	return linear, poly
}

// cadence is the longest run of mouse moves one interval apart (within
// 0.05 ms). Generated traces step a fixed interval: native-payload's
// minimum-jerk paths (github.com/9xz/native-payload, biometrics.rs) and
// drivers moving in steps. A 125 Hz mouse on a 120 Hz screen with hardware
// timestamps can hold one interval too, so the flag carries no weight until
// real traces show how often that happens.
func (t *Behavior) cadence() int {
	best, run, gap, last := 0, 0, -1.0, math.NaN()
	for _, p := range t.M {
		if p[4] != ptMouse {
			continue
		}
		d := p[0] - last
		last = p[0]
		switch {
		case !(d > 0 && d < 100):
			run, gap = 0, -1
		case gap >= 0 && math.Abs(d-gap) <= .05:
			run++
		default:
			run, gap = 1, d
		}
		best = max(best, run)
	}
	return best
}

// agents matches the press against the click timings of known browser agents.
func (t *Behavior) agents() []string {
	var out []string
	a := t.A
	if a != nil && a.K == actPointer && a.PT == ptMouse && a.U >= 0 {
		before := t.mouseBefore(a.T)
		recent := 0
		for _, p := range before {
			if p[0] > a.T-1000 {
				recent++
			}
		}
		press := a.U - a.T
		center := math.Abs(a.CX) < .01 && math.Abs(a.CY) < .01
		intXY := whole(a.X) && whole(a.Y)
		if n := len(before); n > 0 && dist(before[n-1][1], before[n-1][2], a.X, a.Y) < 1 && recent <= 2 && t.Res <= fineClockMs {
			gap := a.T - before[n-1][0]
			switch {
			case gap < 6 && press < 4:
				out = append(out, "cdp-automation")
			case center && gap >= 35 && gap <= 90 && press >= 65 && press <= 130:
				out = append(out, "browser-use")
			case intXY && press >= 9 && press <= 30 && gap >= 80 && gap <= 900:
				out = append(out, "claude-in-chrome")
			case intXY && math.Abs(a.CX) <= 1 && math.Abs(a.CY) <= 1 && gap >= 4 && gap <= 15 && press >= 4 && press <= 15:
				out = append(out, "gemini-in-chrome")
			case center && a.W >= 16 && a.H >= 16:
				out = append(out, "click:exact_center")
			}
		}
		if a.Pr == 0 && press < 1 && math.Abs(a.CX) <= .5 && math.Abs(a.CY) <= .5 && recent == 0 {
			out = append(out, "click:ax_simulated")
		}
	}
	if iv, held := keyRhythm(t.K); t.Res <= fineClockMs && len(t.K) >= 7 && len(iv) >= 6 && len(held) >= 6 {
		hm, im := upperMid(held), upperMid(iv)
		if hm >= 20 && hm <= 32 && im >= 42 && im <= 62 && iqr(iv) <= 8 && iqr(held) <= 6 {
			out = append(out, "gemini-in-chrome")
		}
	}
	if t.count(nPhantomShift) >= 2 {
		out = append(out, "typing:phantom_shift")
	}
	if t.count(nKeylessInsert) > 0 {
		out = append(out, "typing:keyless_insert")
	}
	return slices.Compact(out)
}

func keyRhythm(keys [][]float64) (iv, held []float64) {
	for i, k := range keys {
		if k[1] >= 0 {
			held = append(held, k[1])
		}
		if i > 0 {
			if d := k[0] - keys[i-1][0]; d > 0 && d < 2000 {
				iv = append(iv, d)
			}
		}
	}
	return iv, held
}

func diffs(run [][]float64, axis, order int) []float64 {
	d := make([]float64, len(run))
	for i, p := range run {
		d[i] = p[axis]
	}
	for range order {
		for i := 1; i < len(d); i++ {
			d[i-1] = d[i] - d[i-1]
		}
		d = d[:len(d)-1]
	}
	return d
}

func spread(a []float64) float64 {
	if len(a) == 0 {
		return 0
	}
	return slices.Max(a) - slices.Min(a)
}

func median(a []float64) float64 {
	s := slices.Sorted(slices.Values(a))
	m := len(s) / 2
	if len(s)%2 == 1 {
		return s[m]
	}
	return (s[m-1] + s[m]) / 2
}

func upperMid(a []float64) float64 { return slices.Sorted(slices.Values(a))[len(a)/2] }

func iqr(a []float64) float64 {
	s := slices.Sorted(slices.Values(a))
	return s[len(s)*3/4] - s[len(s)/4]
}

// nearMedian is the share of values within tol (a fraction) of the median.
func nearMedian(a []float64, tol float64) float64 {
	m := median(a)
	if m == 0 {
		return 0
	}
	k := 0
	for _, x := range a {
		if math.Abs(x-m) <= tol*m {
			k++
		}
	}
	return float64(k) / float64(len(a))
}
