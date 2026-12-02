package challenge

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Extra holds the consistency checks ported from Cap (github.com/tiagozip/cap,
// core/src/detect.js at a2ce595, Apache License 2.0; see third_party/cap).
type Extra struct {
	TZDrift     *float64     `json:"tzd"` // minutes between a parsed document's lastModified and Date
	TZNow       float64      `json:"tzn"` // Date's getTimezoneOffset() now
	Libc        []any        `json:"lc"`  // [clamped width max, long decimal rounds above 1]
	WordStep    *float64     `json:"ws"`  // caret offset after a word move from the start of "abc def"
	ActiveText  []any        `json:"atx"` // [ActiveText colour, forced colours]
	Injected    []string     `json:"ig"`  // own globals of a fresh frame after Chromium's last built-in
	DevTools    []string     `json:"dg"`  // isTrusted, objectToInspect
	Descriptors []string     `json:"sd"`  // redefined screen, navigator, createElement, languages, toString
	Intercepted bool         `json:"doc"` // navigation answered by Fetch.fulfillRequest
	Juggler     *bool        `json:"jug"` // Playwright's Firefox protocol package; nil outside Gecko
	Extended    *bool        `json:"ext"` // screen.isExtended
	Inner       [2]int       `json:"inner"`
	DPR         float64      `json:"dpr"`
	Voices      []float64    `json:"vc"` // [voices, Google voices, ms the list has been unchanged]
	Shader      *ShaderProbe `json:"shd"`
	CDPName     bool         `json:"cdpn"` // a DevTools client read a logged error's name
	StubRuntime bool         `json:"rt"`   // chrome.runtime.sendMessage has a prototype
	LangFirst   bool         `json:"lg1"`  // languages is empty or starts with language
	FontWidths  []float64    `json:"fw"`
	FontMissing float64      `json:"fm"`
	HTMLAttrs   []string     `json:"ha"`
	ShadowPatch bool         `json:"asp"` // attachShadow is not native
	AgentMarks  []string     `json:"ag"`
}

type ShaderProbe struct {
	Renderer   *string `json:"r"`
	Translated *string `json:"t"`
}

var (
	claimsWindows  = regexp.MustCompile(`Windows NT`)
	claimsUnix     = regexp.MustCompile(`Macintosh|Mac OS X|X11|Linux x86_64|CrOS`)
	chromeMajor    = regexp.MustCompile(`Chrome/(\d+)`)
	automationAttr = regexp.MustCompile(`(?i)playwright|puppeteer|selenium|webdriver|cdp|automation|crawl|scrap`)
	metalRenderer  = regexp.MustCompile(`(?i)Metal|^Apple GPU$`)
	unsafeName     = regexp.MustCompile(`[^A-Za-z0-9_$.-]`)
	braveScreens   = map[[2]int]bool{{1280, 800}: true, {1366, 768}: true, {1440, 900}: true, {1680, 1050}: true,
		{1920, 1080}: true, {2560, 1440}: true, {3840, 2160}: true}
)

const (
	libcWindowsWidth = 2147483647 // INT32_MAX: the Windows C library clamps
	libcUnixWidth    = 1215752191 // 99999999999 mod 2^32: glibc and macOS wrap
	outerSlack       = 20
)

// extraCodes judges the Extra checks. detail holds, per code, names for the
// log (injected globals, agent marks); they never score.
func extraCodes(s Signals, u UAView, now time.Time) (codes []string, detail map[string][]string) {
	x := s.Extra
	if x == nil {
		return nil, nil
	}
	detail = map[string][]string{}
	add := func(cond bool, code string) {
		if cond {
			codes = append(codes, code)
		}
	}
	ua := s.UA
	mobile := u.Mobile
	chromium, gecko := u.Family == "chromium", u.Family == "gecko"
	win := claimsWindows.MatchString(ua)
	unix := claimsUnix.MatchString(ua) && !win

	if d := x.TZDrift; d != nil {
		add(tzOverridden(*d, x.TZNow, s.TZ, now), "js-tz-override")
	}

	if len(x.Libc) == 2 {
		w, _ := x.Libc[0].(float64)
		above, ok := x.Libc[1].(bool)
		libcWin := ok && w == libcWindowsWidth && !above
		libcUnix := ok && w == libcUnixWidth && above
		add(!mobile && ((win && libcUnix) || (unix && libcWin)), "js-libc-mismatch")
	}

	if ws := x.WordStep; ws != nil && chromium && !mobile {
		add((win && *ws == 3) || (unix && *ws == 4), "js-editing-mismatch")
	}

	if len(x.ActiveText) == 2 && win {
		c, _ := x.ActiveText[0].(string)
		forced, _ := x.ActiveText[1].(bool)
		major := 0
		if m := chromeMajor.FindStringSubmatch(ua); m != nil {
			major, _ = strconv.Atoi(m[1])
		}
		add(major >= 138 && c == "rgb(255, 0, 0)" && !forced, "js-activetext-os")
	}

	if len(x.Injected) > 0 {
		codes = append(codes, "js-injected-globals")
		detail["js-injected-globals"] = names("ig:", x.Injected, 3)
	}
	add(slices.Contains(x.DevTools, "isTrusted") || slices.Contains(x.DevTools, "objectToInspect"), "js-devtools-globals")
	add(len(x.Descriptors) > 0, "js-stealth-descriptors")
	add(x.Intercepted, "js-doc-intercepted")
	add(gecko && x.Juggler != nil && *x.Juggler, "js-juggler")

	braveScreen := s.Brave && braveScreens[s.Screen]
	singleMonitor := x.Extended != nil && !*x.Extended && !braveScreen
	// Samsung Internet's desktop mode on a phone.
	desktopPhone := strings.Contains(ua, "X11; Linux") && s.MaxTouch > 0 && s.Screen[0] > 0 && s.Screen[0] < 600
	add(!mobile && !desktopPhone && singleMonitor && s.Screen[1] > 0 && s.Outer[1] > s.Screen[1]+outerSlack, "js-window-exceeds-screen")
	add(!mobile && !braveScreen && x.Inner[0] > 0 && x.Inner == s.Screen && s.Outer[1] > x.Inner[1], "js-viewport-override")

	// Google's voices can arrive well after the OS ones on a busy machine, so
	// only a list that has settled counts.
	if len(x.Voices) == 3 && hasBrand(s.Brands, "Google Chrome") && !mobile {
		add(x.Voices[0] > 0 && x.Voices[1] == 0 && x.Voices[2] >= 1500, "js-voices-missing")
	}

	if sh := x.Shader; sh != nil && sh.Translated != nil && !gecko {
		r := s.GLRenderer
		if sh.Renderer != nil {
			r = *sh.Renderer
		}
		t := *sh.Translated
		if r != "" && (t == "hlsl" || t == "metal" || t == "glsl") {
			add(metalRenderer.MatchString(r) != (t == "metal"), "js-shader-mismatch")
		}
	}

	add(x.CDPName, "js-cdp-name")
	add(x.StubRuntime, "js-stub-runtime")
	add(!x.LangFirst, "js-languages-inconsistent")
	add(slices.ContainsFunc(x.HTMLAttrs, automationAttr.MatchString), "js-html-automation-attr")
	add(x.ShadowPatch, "js-attachshadow-patched")
	add(gecko && s.DevMem > 0, "js-devmem-on-gecko") // Firefox has no navigator.deviceMemory

	q, blank := geometry(x.FontWidths, x.DPR, ua, u)
	add(q, "js-geometry-quantized")
	add(blank, "js-geometry-unmeasured")

	if f := s.Iframe; f != nil {
		add(frameDiffers(s, f), "js-frame-mismatch")
	}

	if len(x.AgentMarks) > 0 {
		acting := slices.ContainsFunc(x.AgentMarks, func(m string) bool { return !strings.HasSuffix(m, "_installed") })
		code := "js-agent-installed"
		if acting {
			code = "js-agent-marks"
		}
		codes = append(codes, code)
		detail[code] = names("mark:", x.AgentMarks, 6)
	}
	return codes, detail
}

// tzOverridden: the OS clock (lastModified) runs drift minutes off Date. A
// DevTools override moves Date to the claimed zone's real offset and leaves
// the OS elsewhere. Real browsers disagree with their OS too, when one side
// has stale rules: Windows and ICU differ on Morocco, and an OS that missed a
// country dropping DST is an hour out. So the OS offset must also disagree
// with the claimed zone's current rules, by more than a DST step.
func tzOverridden(drift, dateOffset float64, zone string, now time.Time) bool {
	if drift == 0 || math.Mod(drift, 15) != 0 || math.Abs(drift) > 1680 || zone == "" {
		return false
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return false
	}
	_, sec := now.In(loc).Zone()
	osOffset := -dateOffset + drift
	gap := math.Abs(osOffset - float64(sec/60))
	return gap != 0 && gap != 30 && gap != 60
}

func names(prefix string, list []string, max int) []string {
	var out []string
	for _, n := range list {
		if len(out) == max {
			break
		}
		n = unsafeName.ReplaceAllString(n, "")
		if len(n) > 32 {
			n = n[:32]
		}
		if n != "" {
			out = append(out, prefix+n)
		}
	}
	return out
}

// geometry finds text laid out in whole pixels (Camoufox quantises glyph
// advances) or not at all. Hinted text is whole-pixel by design on ChromeOS
// and Linux at integer scales and in Chromium on Windows.
func geometry(widths []float64, dpr float64, ua string, u UAView) (quantized, blank bool) {
	if len(widths) > 64 {
		widths = widths[:64]
	}
	if len(widths) < 6 {
		return false, false
	}
	gecko := u.Family == "gecko"
	whole, zero := 0, 0
	distinct := map[float64]bool{}
	for _, w := range widths {
		if w <= 0 {
			zero++
		}
		if math.Trunc(w) == w {
			whole++
			distinct[w] = true
		}
	}
	intDPR := math.Round(dpr) == dpr
	hinted := dpr > 0 && !u.Mobile && ((strings.Contains(ua, "CrOS") && intDPR) ||
		(strings.Contains(ua, "Linux") && !strings.Contains(ua, "Android") && (dpr <= 1 || (gecko && intDPR))) ||
		(strings.Contains(ua, "Windows NT") && u.Family == "chromium"))
	need := 5
	if gecko {
		need = len(widths)
	}
	return whole >= need && len(distinct) >= 3 && !hinted, zero == len(widths)
}

// frameDiffers compares a fresh frame's navigator with the page's: an init
// script that patches only the top window leaves them apart. Brave
// randomises languages and cores per frame; DuckDuckGo adds its own brand.
func frameDiffers(s Signals, f *Iframe) bool {
	sent := f.Langs != nil // an older script sends none; an empty list is itself a mismatch
	if sent && len(s.Langs) > 0 && !s.Brave && strings.Join(f.Langs, ",") != strings.Join(s.Langs, ",") {
		return true
	}
	if f.HWC > 0 && s.HWC > 0 && !s.Brave && !s.DDG && f.HWC != s.HWC {
		return true
	}
	if f.Brands != "" && len(s.Brands) > 0 {
		page := make([]string, len(s.Brands))
		for i, b := range s.Brands {
			page[i] = b.Brand + "/" + b.Version
		}
		a, b := f.Brands, strings.Join(page, ",")
		if s.DDG {
			a, b = withoutDDG(a), withoutDDG(b)
		}
		return a != b
	}
	return false
}

func withoutDDG(v string) string {
	parts := strings.Split(v, ",")
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return strings.HasPrefix(p, "DuckDuckGo/") }), ",")
}
