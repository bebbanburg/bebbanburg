package challenge

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	winChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	macChrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	linFF     = "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0"
)

var testNow = time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

// cleanExtra is what Chrome on a Windows desktop reports.
func cleanExtra() (Signals, UAView) {
	s := Signals{UA: winChrome, Langs: []string{"en-US", "en"}, HWC: 8, Screen: [2]int{1920, 1080}, Outer: [2]int{1920, 1032},
		GLRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
		Brands:     []Brand{{"Google Chrome", "158"}, {"Chromium", "158"}, {"Not.A/Brand", "99"}},
		Iframe:     &Iframe{UA: winChrome, Langs: []string{"en-US", "en"}, HWC: 8, Brands: "Google Chrome/158,Chromium/158,Not.A/Brand/99"},
		Extra: &Extra{TZDrift: ptr(0.0), Libc: []any{2147483647.0, false}, WordStep: ptr(4.0), ActiveText: []any{"rgb(255, 255, 255)", false},
			Injected: []string{}, Extended: ptr(false), Inner: [2]int{1920, 945}, DPR: 1, Voices: []float64{24, 19, 3000},
			Shader: &ShaderProbe{Translated: ptr("glsl")}, LangFirst: true,
			FontWidths: []float64{873.11, 905.2, 1036.8, 873.11, 905.2, 1036.8, 917.47, 873.11, 873.11, 873.11, 873.11, 873.11, 868.05, 873.98, 873.11, 873.11, 873.11},
			HTMLAttrs:  []string{"lang"}}}
	return s, UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"}
}

func TestExtraCleanChrome(t *testing.T) {
	s, u := cleanExtra()
	if c, _ := extraCodes(s, u, testNow); len(c) != 0 {
		t.Fatalf("clean Windows Chrome flagged: %v", c)
	}
	// Linux Chrome at scale 1 has hinted, whole-pixel text.
	s.UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	s.Extra.Libc, s.Extra.WordStep = []any{1215752191.0, true}, ptr(3.0)
	s.Extra.FontWidths = []float64{873, 905, 1036, 873, 905, 1036, 917, 873, 873, 873, 873, 873, 868, 873, 873, 873, 873}
	if c, _ := extraCodes(s, UAView{Family: "chromium", EngineMajor: 158, OS: "Linux"}, testNow); len(c) != 0 {
		t.Fatalf("clean Linux Chrome flagged: %v", c)
	}
}

func TestExtraCodes(t *testing.T) {
	cases := []struct {
		code string
		edit func(*Signals, *UAView)
	}{
		// Date says New York, the OS clock runs on UTC.
		{"js-tz-override", func(s *Signals, _ *UAView) {
			s.TZ, s.Extra.TZNow, s.Extra.TZDrift = "America/New_York", 300, ptr(300.0)
		}},
		{"js-libc-mismatch", func(s *Signals, _ *UAView) { s.Extra.Libc = []any{1215752191.0, true} }},
		{"js-libc-mismatch", func(s *Signals, u *UAView) { s.UA, u.OS = macChrome, "macOS"; s.Extra.WordStep = ptr(3.0) }},
		{"js-editing-mismatch", func(s *Signals, _ *UAView) { s.Extra.WordStep = ptr(3.0) }},
		{"js-activetext-os", func(s *Signals, _ *UAView) { s.Extra.ActiveText = []any{"rgb(255, 0, 0)", false} }},
		{"js-injected-globals", func(s *Signals, _ *UAView) { s.Extra.Injected = []string{"__pwInitScripts"} }},
		{"js-devtools-globals", func(s *Signals, _ *UAView) { s.Extra.DevTools = []string{"isTrusted"} }},
		{"js-stealth-descriptors", func(s *Signals, _ *UAView) { s.Extra.Descriptors = []string{"navigator"} }},
		{"js-doc-intercepted", func(s *Signals, _ *UAView) { s.Extra.Intercepted = true }},
		{"js-juggler", func(s *Signals, u *UAView) { s.UA, u.Family = linFF, "gecko"; s.Extra.Juggler = ptr(true) }},
		{"js-window-exceeds-screen", func(s *Signals, _ *UAView) { s.Outer[1] = 1200 }},
		{"js-viewport-override", func(s *Signals, _ *UAView) { s.Extra.Inner, s.Outer[1] = s.Screen, 1167 }},
		{"js-voices-missing", func(s *Signals, _ *UAView) { s.Extra.Voices = []float64{3, 0, 2000} }},
		{"js-shader-mismatch", func(s *Signals, _ *UAView) { s.Extra.Shader.Translated = ptr("metal") }},
		{"js-shader-mismatch", func(s *Signals, _ *UAView) {
			s.GLRenderer = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"
		}},
		{"js-cdp-name", func(s *Signals, _ *UAView) { s.Extra.CDPName = true }},
		{"js-stub-runtime", func(s *Signals, _ *UAView) { s.Extra.StubRuntime = true }},
		{"js-languages-inconsistent", func(s *Signals, _ *UAView) { s.Extra.LangFirst = false }},
		{"js-html-automation-attr", func(s *Signals, _ *UAView) { s.Extra.HTMLAttrs = append(s.Extra.HTMLAttrs, "data-playwright-id") }},
		{"js-attachshadow-patched", func(s *Signals, _ *UAView) { s.Extra.ShadowPatch = true }},
		{"js-devmem-on-gecko", func(s *Signals, u *UAView) { s.UA, u.Family, s.DevMem = linFF, "gecko", 8 }},
		{"js-geometry-quantized", func(s *Signals, u *UAView) {
			s.UA, u.Family, s.Extra.DPR = macChrome, "chromium", 2
			s.Extra.FontWidths = []float64{873, 905, 1036, 873, 905, 1036, 917, 873, 873, 873, 873, 873, 868, 873, 873, 873, 873}
		}},
		{"js-geometry-unmeasured", func(s *Signals, _ *UAView) { s.Extra.FontWidths = make([]float64, 17) }},
		{"js-frame-mismatch", func(s *Signals, _ *UAView) { s.Iframe.HWC = 4 }},
		{"js-frame-mismatch", func(s *Signals, _ *UAView) { s.Iframe.Brands = "HeadlessChrome/158" }},
		{"js-agent-marks", func(s *Signals, _ *UAView) { s.Extra.AgentMarks = []string{"cic_active", "harpa_installed"} }},
		{"js-agent-installed", func(s *Signals, _ *UAView) { s.Extra.AgentMarks = []string{"harpa_installed"} }},
	}
	for _, c := range cases {
		s, u := cleanExtra()
		c.edit(&s, &u)
		if got, _ := extraCodes(s, u, testNow); !slices.Contains(got, c.code) {
			t.Errorf("%s not raised: %v", c.code, got)
		}
	}
}

// Cap's exemptions: each case would be flagged without its reason to differ.
func TestExtraExemptions(t *testing.T) {
	cases := []struct {
		name, code string
		edit       func(*Signals, *UAView)
	}{
		{"drift not on a quarter hour", "js-tz-override", func(s *Signals, _ *UAView) {
			s.TZ, s.Extra.TZNow, s.Extra.TZDrift = "America/New_York", 300, ptr(7.0)
		}},
		// Windows and Chrome's ICU have disagreed on Morocco's offset (UTC+1, UTC+0).
		{"Morocco, OS right", "js-tz-override", func(s *Signals, _ *UAView) {
			s.TZ, s.Extra.TZNow, s.Extra.TZDrift = "Africa/Casablanca", 0, ptr(60.0)
		}},
		{"OS missed a DST change", "js-tz-override", func(s *Signals, _ *UAView) {
			s.TZ, s.Extra.TZNow, s.Extra.TZDrift = "America/Mexico_City", 360, ptr(60.0)
		}},
		{"unknown zone", "js-tz-override", func(s *Signals, _ *UAView) {
			s.TZ, s.Extra.TZNow, s.Extra.TZDrift = "Mars/Olympus", 0, ptr(300.0)
		}},
		{"forced colours", "js-activetext-os", func(s *Signals, _ *UAView) { s.Extra.ActiveText = []any{"rgb(255, 0, 0)", true} }},
		{"Chrome before 138", "js-activetext-os", func(s *Signals, _ *UAView) {
			s.UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36"
			s.Extra.ActiveText = []any{"rgb(255, 0, 0)", false}
		}},
		{"Firefox word step", "js-editing-mismatch", func(s *Signals, u *UAView) {
			s.UA, u.Family = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0", "gecko"
			s.Extra.WordStep = ptr(3.0)
		}},
		{"mobile libc", "js-libc-mismatch", func(s *Signals, u *UAView) { u.Mobile = true; s.Extra.Libc = []any{1215752191.0, true} }},
		{"two monitors unknown", "js-window-exceeds-screen", func(s *Signals, _ *UAView) { s.Outer[1] = 1200; s.Extra.Extended = nil }},
		{"Samsung desktop mode", "js-window-exceeds-screen", func(s *Signals, _ *UAView) {
			s.UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Safari/537.36"
			s.MaxTouch, s.Screen, s.Outer = 5, [2]int{412, 915}, [2]int{980, 2000}
		}},
		{"Brave screen bucket", "js-viewport-override", func(s *Signals, _ *UAView) { s.Brave = true; s.Extra.Inner, s.Outer[1] = s.Screen, 1167 }},
		{"fullscreen", "js-viewport-override", func(s *Signals, _ *UAView) { s.Extra.Inner, s.Outer = s.Screen, s.Screen }},
		{"plain Chromium voices", "js-voices-missing", func(s *Signals, _ *UAView) {
			s.Brands = []Brand{{"Chromium", "158"}}
			s.Extra.Voices = []float64{3, 0, 2000}
		}},
		{"Google voices still loading", "js-voices-missing", func(s *Signals, _ *UAView) { s.Extra.Voices = []float64{3, 0, 400} }},
		{"a script from before the list was timed", "js-voices-missing", func(s *Signals, _ *UAView) { s.Extra.Voices = []float64{3, 0} }},
		{"Gecko sanitises the renderer", "js-shader-mismatch", func(s *Signals, u *UAView) { u.Family = "gecko"; s.Extra.Shader.Translated = ptr("metal") }},
		{"Windows Chrome hints text", "js-geometry-quantized", func(s *Signals, _ *UAView) {
			s.Extra.FontWidths = []float64{873, 905, 1036, 873, 905, 1036, 917, 873, 873, 873, 873, 873, 868, 873, 873, 873, 873}
		}},
		{"Brave frame cores", "js-frame-mismatch", func(s *Signals, _ *UAView) { s.Brave = true; s.Iframe.HWC = 4 }},
		{"DuckDuckGo brand", "js-frame-mismatch", func(s *Signals, _ *UAView) {
			s.DDG = true
			s.Iframe.Brands += ",DuckDuckGo/5"
		}},
		{"Chrome deviceMemory", "js-devmem-on-gecko", func(s *Signals, _ *UAView) { s.DevMem = 8 }},
	}
	for _, c := range cases {
		s, u := cleanExtra()
		c.edit(&s, &u)
		if got, _ := extraCodes(s, u, testNow); slices.Contains(got, c.code) {
			t.Errorf("%s: %s raised: %v", c.name, c.code, got)
		}
	}
}

func TestExtraDetailFollowsWeight(t *testing.T) {
	s, u := cleanExtra()
	s.Extra.Injected = []string{"__pwInitScripts", "evil name<script>", "a", "b"}
	s.Extra.AgentMarks = []string{"cic_active"}
	w := func(c string) int { return map[string]int{"js-agent-marks": -1}[c] }
	_, why := Score(s, s.UA, u, w)
	if !slices.Contains(why, "shadow:js-agent-marks") || !slices.Contains(why, "mark:cic_active") {
		t.Fatalf("shadow code must log its detail: %v", why)
	}
	if slices.ContainsFunc(why, func(r string) bool { return len(r) > 3 && r[:3] == "ig:" }) {
		t.Fatalf("detail of an unweighted code logged: %v", why)
	}
	got := names("ig:", s.Extra.Injected, 3)
	if !slices.Equal(got, []string{"ig:__pwInitScripts", "ig:evilnamescript", "ig:a"}) {
		t.Fatalf("names: %v", got)
	}
}

func TestSeededRenderAcrossThreads(t *testing.T) {
	s, u := cleanExtra()
	s.Worker = &Worker{UA: s.UA, Seeded: "1a2b"}
	s.Seeded = "1a2b"
	w := func(c string) int { return map[string]int{"js-render-thread-mismatch": -1}[c] }
	if _, why := Score(s, s.UA, u, w); slices.Contains(why, "shadow:js-render-thread-mismatch") {
		t.Fatalf("same scene flagged: %v", why)
	}
	s.Seeded = "ffff"
	if _, why := Score(s, s.UA, u, w); !slices.Contains(why, "shadow:js-render-thread-mismatch") {
		t.Fatalf("page-only canvas patch missed: %v", why)
	}
	for name, edit := range map[string]func(*Signals){
		"Brave":        func(s *Signals) { s.Brave = true },
		"noise":        func(s *Signals) { s.CanvasDiff = true },
		"no worker 2D": func(s *Signals) { s.Worker.Seeded = "" },
	} {
		c := s
		c.Worker = &Worker{UA: s.UA, Seeded: s.Worker.Seeded}
		edit(&c)
		if _, why := Score(c, c.UA, u, w); slices.Contains(why, "shadow:js-render-thread-mismatch") {
			t.Errorf("%s: %v", name, why)
		}
	}
}

func TestCSSMismatch(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1, SignalFailAt: 60})
	w := func(c string) int { return map[string]int{"js-css-mismatch": -1}[c] }
	run := func(css func(want string) string) Result {
		tok, _ := is.Issue("b", "/")
		n, _ := is.tokenNonce(tok)
		decl, want := is.cssProbe(n)
		if decl == want || !strings.Contains(string(is.ProbeJS(tok)), "__abc") {
			t.Fatal("declarations must need serialising")
		}
		s := Signals{CSS: css(want)}
		return is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Signals: s, Probe: is.ProbeAnswer(tok, s)}, "b", "", UAView{}, w)
	}
	if r := run(func(want string) string { return want }); contains(r.Reasons, "shadow:js-css-mismatch") {
		t.Fatalf("engine serialisation flagged: %v", r.Reasons)
	}
	// A solver that echoes the declarations or trims them.
	if r := run(func(want string) string { return strings.ReplaceAll(want, ", ", ",") }); !contains(r.Reasons, "shadow:js-css-mismatch") {
		t.Fatalf("wrong serialisation missed: %v", r.Reasons)
	}
	// No CSS engine, but the probe's script ran: skipping is no way out.
	if r := run(func(string) string { return "" }); !contains(r.Reasons, "shadow:js-css-mismatch") {
		t.Fatalf("empty answer missed: %v", r.Reasons)
	}
	// The probe's script never ran: js-probe says so, once.
	tok, _ := is.Issue("b", "/")
	w2 := func(c string) int { return map[string]int{"js-css-mismatch": -1, "js-probe": 1}[c] }
	r := is.Verify(Submission{Token: tok, Counter: solveTok(t, is, tok), Probe: "1"}, "b", "", UAView{}, w2)
	if contains(r.Reasons, "shadow:js-css-mismatch") || !contains(r.Reasons, "js-probe") {
		t.Fatalf("failed probe script: %v", r.Reasons)
	}
}
