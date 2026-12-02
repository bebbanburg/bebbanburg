package challenge

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // zone rules inside the binary (no system zoneinfo needed)
)

// Codes in one family report one underlying fact (a privacy extension noising
// reads, a VM's software GPU), so only the family's heaviest code counts.
var family = map[string]string{
	"js-canvas-noise": "noise", "js-text-metrics": "noise", "js-tampered": "noise", "js-gl-readback-mismatch": "noise",
	"js-software-gl": "softgpu", "js-vm-gl": "softgpu", "js-webgpu-fallback": "softgpu",
}

func Score(s Signals, headerUA string, u UAView, w Weights) (int, []string) {
	score := 0
	var why []string
	top := map[string]int{}
	hit := func(cond bool, code string) {
		if !cond {
			return
		}
		n := w(code)
		if n < 0 {
			why = append(why, "shadow:"+code)
			return
		}
		if n == 0 {
			return
		}
		why = append(why, code)
		if f := family[code]; f != "" {
			if n <= top[f] {
				return
			}
			n, top[f] = n-top[f], n
		}
		score += n
	}
	touch := s.MaxTouch > 0
	deskMode := androidDesktopMode(u, s)

	hit(s.Webdriver, "js-webdriver")
	hit(s.UA != headerUA, "js-ua-mismatch")
	hit(strings.Contains(s.UA, "HeadlessChrome") || hasBrand(s.Brands, "HeadlessChrome"), "js-headless-ua")
	hit(s.Engine != "" && wantEngine(u) != "" && s.Engine != wantEngine(u), "js-engine-mismatch")
	hit(s.HasUAData && !s.UADNative, "js-uadata-fake")
	hit(s.Detached, "js-stealth-iframe")
	noiseJudged := u.Family == "chromium" && !s.Brave
	hit(noiseJudged && s.CanvasDiff, "js-canvas-noise")
	hit(platformMismatch(u.OS, s.NavPlat), "js-platform-mismatch")
	hit(s.HasUAData && u.SecCHUA != "" && !sameBrands(u.SecCHUA, s.Brands), "js-ch-ua-mismatch")
	hit(len(s.Langs) > 0 && u.AcceptLang != "" && !strings.EqualFold(firstLang(u.AcceptLang), s.Langs[0]), "js-lang-mismatch")

	// The worker is a separate realm: page-only patches don't reach it.
	if wk := s.Worker; wk != nil {
		// iPadOS requests desktop sites: the page says MacIntel, the worker the real device.
		iosDesktop := s.NavPlat == "MacIntel" && s.MaxTouch > 1 && iosPlatform.MatchString(wk.Platform)
		hit(wk.Platform != "" && s.NavPlat != "" && wk.Platform != s.NavPlat && !iosDesktop, "js-worker-platform-mismatch")
		hit(wk.DevMem > 0 && s.DevMem > 0 && wk.DevMem != s.DevMem, "js-worker-devmem-mismatch")
		hit(s.GLX && !s.Brave && wk.GL != "" && s.GLRenderer != "" && wk.GL != s.GLRenderer, "js-worker-gl-mismatch")
		hit(wk.TZ != "" && s.TZ != "" && wk.TZ != s.TZ, "js-tz-realm-mismatch")
		// Same scene, same GPU: different pixels mean page-level readback
		// spoofing.
		hit(noiseJudged && wk.GLHash != "" && s.GLHash != "" && wk.GLHash != s.GLHash, "js-gl-readback-mismatch")
		// Per token, so no recording of either thread fits; noise extensions
		// already show as js-canvas-noise.
		hit(!s.Brave && !s.CanvasDiff && wk.Seeded != "" && s.Seeded != "" && wk.Seeded != s.Seeded, "js-render-thread-mismatch")
	}
	hit(s.Iframe != nil && s.Iframe.TZ != "" && s.TZ != "" && s.Iframe.TZ != s.TZ, "js-tz-realm-mismatch")
	hit(tzOffsetsWrong(s.TZ, s.TZOffsets, time.Now()), "js-tz-offset-mismatch")
	hit(s.GLX && glOSMismatch(u.OS, s.GLRenderer), "js-gl-os-mismatch")
	if f := s.Fonts; f != nil {
		winMissing := u.OS == "Windows" && !f.SegoeUI && !f.Consolas
		hit(winMissing, "js-fonts-missing-os")
		hit(winMissing && (f.DejaVu || f.Liberation), "js-fonts-linux-on-windows")
		hit(u.OS == "macOS" && !f.HelvNeue && !f.Menlo, "js-fonts-missing-mac")
	}
	hit(u.Mobile && s.MaxTouch == 0, "js-mobile-no-touch")
	hit(u.Mobile && s.Scrollbar > 0, "js-mobile-scrollbar")
	hit((u.OS == "iOS" || u.OS == "Android") && s.Arch == "x86", "js-mobile-x86")
	hit(u.Mobile && s.FineHover == 1 && s.MaxTouch > 0, "js-mobile-fine-hover")
	hit(noiseJudged && math.Abs(s.TextDelta) > 0.05, "js-text-metrics")
	hit(s.H264 != nil && *s.H264 == "" && hasBrand(s.Brands, "Google Chrome"), "js-chrome-no-h264")
	hit(len(s.Tampered) > 0, "js-tampered")
	if pl := s.Plugins2; pl != nil && len(pl.Names) > 0 && !s.Brave {
		// Chrome 94 replaced its plugin list with the fixed PDF set.
		oldList := u.Family == "chromium" && u.EngineMajor >= 94 && hasAny(pl.Names, "Native Client", "Chrome PDF Plugin")
		hit(!pl.Real || oldList, "js-plugins-fake")
	}
	hit(s.TimerStep > 0 && s.TimerStep < 0.005, "js-timer-fine")
	hit(s.Process, "js-electron")
	hit(s.DevMem > 0 && !validDeviceMemory(s.DevMem), "js-devmem-impossible")
	hit(s.GPUFallback, "js-webgpu-fallback")
	hit(s.Locale != "" && len(s.Langs) > 0 && !PrivacyMode(s, u) && !langListed(s.Locale, s.Langs), "js-locale-mismatch")
	if pa := s.PlatAPIs; pa != nil && u.Family == "chromium" {
		hit(u.OS == "Android" && pa.Desktop, "js-android-desktop-apis")
		hit(u.OS != "Android" && u.OS != "" && pa.Android && !deskMode, "js-desktop-android-apis")
	}
	hit(vmRenderer.MatchString(s.GLRenderer), "js-vm-gl")
	hit(s.GLX && malformedRenderer(s.GLRenderer), "js-gl-renderer-malformed")
	hit(s.Perms >= 3, "js-perms-granted")
	hit(s.AutoErr, "js-automation-error")
	hit(s.Activated && !s.Input, "js-activation-no-input")
	if (u.Family == "chromium" || u.Family == "gecko") && u.EngineMajor >= 90 {
		hit(s.WDType == "undefined", "js-webdriver-tampered") // the property exists in every modern browser
	}
	if u.Family == "gecko" && !strings.Contains(headerUA, "Goanna") {
		// Every Firefox since 64 reports this constant to web content.
		hit(s.BuildID != "" && s.BuildID != "20181001000000", "js-buildid")
		hit(s.OSCPU != "" && oscpuMismatch(u.OS, s.OSCPU), "js-oscpu-mismatch")
	}
	hit(s.Worker == nil, "js-no-worker")
	if wk := s.Worker; wk != nil {
		hit(wk.UA != s.UA && !geckoDesktopMode(s.UA, wk.UA), "js-worker-ua-mismatch")
		hit(wk.Webdriver, "js-worker-webdriver")
		hit(wk.HWC != s.HWC && !s.Brave && !coresNoised(s, wk.HWC), "js-worker-hwc-mismatch")
		hit(!s.Brave && strings.Join(wk.Langs, ",") != strings.Join(s.Langs, ","), "js-worker-langs-mismatch")
	}
	hit(len(s.Langs) == 0, "js-no-languages")
	// Background tabs report a 0x0 outer window: only judge visible pages.
	hit(s.Visibility != "hidden" && (s.Outer[0] == 0 || s.Outer[1] == 0), "js-outer-zero")
	hit(s.Screen[0] == 0 || s.Screen[1] == 0, "js-screen-zero")
	r := strings.ToLower(s.GLRenderer)
	hit(SoftwareRenderer(r), "js-software-gl")
	hit(s.CDP, "js-cdp")
	hit(s.NotifOdd, "js-notification-permission")
	hit(s.Globals, "js-automation-globals")
	hit(s.WDTampered, "js-webdriver-tampered")
	hit(s.Iframe != nil && (s.Iframe.UA != s.UA || s.Iframe.Webdriver != s.Webdriver || s.Iframe.Platform != s.NavPlat), "js-iframe-mismatch")
	hit(s.Screen[0] == 800 && s.Screen[1] == 600, "js-default-screen")
	hit(s.HWC <= 0, "js-no-hwc")
	hit(s.TZ == "", "js-no-timezone")
	hit(!PrivacyMode(s, u) && (s.TZ == "UTC" || s.TZ == "Etc/UTC" || s.TZ == "Etc/GMT"), "js-tz-utc") // servers use UTC; people rarely do

	codes, detail := extraCodes(s, u, time.Now())
	for _, c := range codes {
		hit(true, c)
		if w(c) != 0 {
			why = append(why, detail[c]...)
		}
	}

	switch u.Family {
	case "chromium":
		hit(!s.HasUAData && u.EngineMajor >= 90, "js-no-uadata")
		// A custom --user-agent or a privacy build blanks the brands; real
		// browsers do that, so it is weaker than wrong brands.
		blank := s.HasUAData && len(s.Brands) == 0
		hit(blank && !u.Mobile, "js-brands-blank")
		hit(s.HasUAData && !blank && !brandsHave(s.Brands, u.EngineMajor), "js-brand-version")
		hit(s.HasUAData && s.Mobile != u.Mobile, "js-uadata-mobile")
		hit(!u.Mobile && !s.ChromeObj && !touch && !strings.Contains(s.UA, "QtWebEngine"), "js-no-window-chrome")
		// No plugins when inline PDF viewing is off (a setting and a common policy).
		hit(!u.Mobile && s.Plugins == 0 && !deskMode && (s.PDF == nil || *s.PDF), "js-no-plugins")
		hit(s.EvalLen != 33, "js-eval-len")
		// Chromium 110+ has all three; engines imitating Chrome often don't.
		hit(u.EngineMajor >= 110 && !s.Features, "js-features-missing")
		missing, mismatch := hintCodes(s, u)
		hit(missing, "ch-missing")
		hit(mismatch, "ch-mismatch")
	case "gecko":
		hit(s.HasUAData, "js-uadata-on-gecko")
		hit(s.EvalLen != 37, "js-eval-len")
	case "webkit":
		// iOS browsers in the EU may ship their own engine; only judge JavaScriptCore.
		if u.OS != "iOS" || s.Engine == "" || s.Engine == "jsc" {
			hit(s.HasUAData, "js-uadata-on-webkit")
			hit(s.EvalLen != 37, "js-eval-len") // JavaScriptCore: same as Gecko
		}
	}
	return score, why
}

var (
	iosPlatform  = regexp.MustCompile(`^(iPad|iPhone|iPod)`)
	armPlatform  = regexp.MustCompile(`^Linux (armv|aarch64)`)
	vivoModel    = regexp.MustCompile(`\bAndroid [\d.]+; V\d{4}[A-Z]{0,2}\b`)
	geckoDesktop = regexp.MustCompile(`^Mozilla/5\.0 \(X11; Linux x86_64; rv:(\d+)\.0\) Gecko/20100101 Firefox/(\d+)\.0$`)
	geckoAndroid = regexp.MustCompile(`^Mozilla/5\.0 \(Android [\d.]+; (?:Mobile|Tablet|TV); rv:(\d+)\.0\) Gecko/(\d+)\.0 Firefox/(\d+)\.0$`)
)

// "Desktop site" on an Android phone or tablet: a Linux desktop UA on a
// touch device with an ARM CPU.
func androidDesktopMode(u UAView, s Signals) bool {
	return u.OS == "Linux" && s.MaxTouch > 0 && (s.Arch == "arm" || armPlatform.MatchString(s.NavPlat))
}

// Firefox for Android in desktop mode rewrites the page's UA but not the worker's.
func geckoDesktopMode(page, worker string) bool {
	d, a := geckoDesktop.FindStringSubmatch(page), geckoAndroid.FindStringSubmatch(worker)
	if d == nil || a == nil {
		return false
	}
	for _, v := range append(d[1:], a[1:]...) {
		if v != d[1] {
			return false
		}
	}
	return true
}

// Core counts real browsers report differently in the page and a worker:
// Chromium builds that noise the page's count (rounded down to even, or 2 or
// 4 less), Vivo phones (page 2 or fewer), DuckDuckGo (page 4 or 8).
func coresNoised(s Signals, worker int) bool {
	if strings.Contains(s.UA, "Chrome/") {
		n := min(16, max(2, worker)) &^ 1
		if s.HWC == n || (n > 2 && s.HWC == n-2) || (n > 4 && s.HWC == n-4) {
			return true
		}
	}
	if vivoModel.MatchString(s.UA) && s.HWC <= 2 && worker > s.HWC {
		return true
	}
	return s.DDG && (s.HWC == 4 || s.HWC == 8)
}

func brandsHave(bs []Brand, major int) bool {
	want := strconv.Itoa(major)
	for _, b := range bs {
		if strings.Contains(strings.ToLower(b.Brand), "not") {
			continue
		}
		if b.Version == want {
			return true
		}
	}
	return false
}

// iOS may ship non-WebKit engines in the EU.
func wantEngine(u UAView) string {
	if u.OS == "iOS" {
		return ""
	}
	switch u.Family {
	case "chromium":
		return "v8"
	case "gecko":
		return "spidermonkey"
	case "webkit":
		return "jsc"
	}
	return ""
}

func platformMismatch(os, plat string) bool {
	if plat == "" {
		return false
	}
	p := strings.ToLower(plat)
	switch os {
	case "Windows":
		return !strings.HasPrefix(p, "win")
	case "macOS":
		return !strings.HasPrefix(p, "mac")
	case "Linux", "Android", "Chrome OS":
		return !strings.HasPrefix(p, "linux") && !strings.HasPrefix(p, "x11") && !strings.HasPrefix(p, "android")
	case "iOS":
		return !strings.HasPrefix(p, "iphone") && !strings.HasPrefix(p, "ipad") && !strings.HasPrefix(p, "ipod") && !strings.HasPrefix(p, "mac")
	}
	return false
}

func hasBrand(bs []Brand, name string) bool {
	for _, b := range bs {
		if b.Brand == name {
			return true
		}
	}
	return false
}

func sameBrands(header string, bs []Brand) bool {
	got, ok := parseBrandList(header)
	return ok && sameBrandVersions(got, bs)
}

func firstLang(al string) string {
	first, _, _ := strings.Cut(al, ",")
	tag, _, _ := strings.Cut(first, ";")
	return strings.TrimSpace(tag)
}

var (
	glNotWindows = regexp.MustCompile(`(?i)mesa|llvmpipe|apple m\d|apple gpu|\bmali\b|powervr`)
	glWindows    = regexp.MustCompile(`(?i)direct3d(9|11)`)
)

// Windows browsers render through Direct3D (VMs too), so Mesa, Apple, Mali and
// PowerVR never appear there, and only Windows reports Direct3D 9/11.
func glOSMismatch(os, renderer string) bool {
	switch {
	case renderer == "" || os == "":
		return false
	case os == "Windows":
		return glNotWindows.MatchString(renderer)
	default:
		return glWindows.MatchString(renderer)
	}
}

// Firefox's navigator.oscpu names the real OS family.
func oscpuMismatch(os, oscpu string) bool {
	o := strings.ToLower(oscpu)
	switch os {
	case "Windows":
		return !strings.Contains(o, "windows")
	case "macOS":
		return !strings.Contains(o, "mac os")
	case "Linux", "Android", "Chrome OS":
		return !strings.Contains(o, "linux") && !strings.Contains(o, "cros")
	}
	return false
}

// Spoofing only the zone name leaves the real Jan 1 and Jul 1 offsets behind.
func tzOffsetsWrong(tz string, offs []int, now time.Time) bool {
	if tz == "" || len(offs) < 2 {
		return false
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false
	}
	for i, m := range []time.Month{time.January, time.July} {
		_, off := time.Date(now.Year(), m, 1, 12, 0, 0, 0, loc).Zone()
		if offs[i] != -off/60 {
			return true
		}
	}
	return false
}

func SoftwareRenderer(renderer string) bool {
	r := strings.ToLower(renderer)
	for _, k := range []string{"swiftshader", "llvmpipe", "softpipe", "basic render driver", "lavapipe"} {
		if strings.Contains(r, k) {
			return true
		}
	}
	return false
}

var vmRenderer = regexp.MustCompile(`(?i)microsoft basic render|vmware|virtualbox|parallels`)

// Shapes no real driver produces, left by randomised or hand-typed spoofs
// (idea from CreepJS, MIT).
func malformedRenderer(r string) bool {
	if r == "" {
		return false
	}
	if strings.Contains(r, "  ") || strings.TrimSpace(r) != r {
		return true
	}
	return strings.HasPrefix(r, "ANGLE") && !strings.HasPrefix(r, "ANGLE (")
}

// Brave and resistFingerprinting Firefox (LibreWolf, Mullvad, Tor Browser) report
// odd values as privacy features, not bot tells.
func PrivacyMode(s Signals, u UAView) bool {
	if s.Brave {
		return true
	}
	return u.Family == "gecko" && (s.GLRenderer == "Mozilla" || s.TZ == "Atlantic/Reykjavik" || s.TZ == "UTC")
}

func hasAny(list []string, want ...string) bool {
	for _, x := range list {
		for _, w := range want {
			if x == w {
				return true
			}
		}
	}
	return false
}

func validDeviceMemory(v float64) bool {
	for _, ok := range []float64{0.25, 0.5, 1, 2, 4, 8, 16, 32, 64} {
		if v == ok {
			return true
		}
	}
	return false
}

func langListed(locale string, langs []string) bool {
	base := strings.ToLower(strings.SplitN(locale, "-", 2)[0])
	for _, l := range langs {
		if strings.ToLower(strings.SplitN(l, "-", 2)[0]) == base {
			return true
		}
	}
	return false
}
