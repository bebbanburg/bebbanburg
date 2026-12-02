package challenge

import "testing"

// Real browsers that Cap's production reports showed tripping realm and
// platform checks (cap bc8166e, ac25065, e7b90cf, efca871, 300f7a0, 94fd28f,
// #89, #235).
func TestRealBrowserExemptions(t *testing.T) {
	w := func(string) int { return 10 }
	chromeUA := func(os string) string {
		return "Mozilla/5.0 (" + os + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	}
	tru, fls := true, false
	for _, c := range []struct {
		name    string
		u       UAView
		s       Signals
		absent  []string
		present []string
	}{
		{name: "iPad desktop mode",
			u:      UAView{Family: "webkit", OS: "macOS"},
			s:      Signals{NavPlat: "MacIntel", MaxTouch: 5, Worker: &Worker{Platform: "iPad"}},
			absent: []string{"js-worker-platform-mismatch"}},
		{name: "Mac claiming an iPad worker",
			u:       UAView{Family: "webkit", OS: "macOS"},
			s:       Signals{NavPlat: "MacIntel", Worker: &Worker{Platform: "iPad"}},
			present: []string{"js-worker-platform-mismatch"}},
		{name: "Firefox Android desktop mode",
			u: UAView{Family: "gecko", OS: "Linux"},
			s: Signals{UA: "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0",
				Worker: &Worker{UA: "Mozilla/5.0 (Android 14; Mobile; rv:151.0) Gecko/151.0 Firefox/151.0"}},
			absent: []string{"js-worker-ua-mismatch"}},
		{name: "Firefox worker UA from another version",
			u: UAView{Family: "gecko", OS: "Linux"},
			s: Signals{UA: "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0",
				Worker: &Worker{UA: "Mozilla/5.0 (Android 14; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0"}},
			present: []string{"js-worker-ua-mismatch"}},
		{name: "Chrome 86",
			u:      UAView{Family: "chromium", EngineMajor: 86, OS: "Windows"},
			s:      Signals{Plugins: 3, ChromeObj: true, Plugins2: &Plugins{Real: true, Names: []string{"Chrome PDF Plugin", "Chrome PDF Viewer", "Native Client"}}},
			absent: []string{"js-no-uadata", "js-plugins-fake"}},
		{name: "Chrome 158 with the pre-2021 plugin list",
			u:       UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:       Signals{Plugins: 3, Plugins2: &Plugins{Real: true, Names: []string{"Chrome PDF Plugin", "Native Client"}}},
			present: []string{"js-no-uadata", "js-plugins-fake"}},
		{name: "Android Chrome in desktop mode",
			u:      UAView{Family: "chromium", EngineMajor: 158, OS: "Linux"},
			s:      Signals{MaxTouch: 5, Arch: "arm", NavPlat: "Linux armv81", ChromeObj: true, PlatAPIs: &PlatAPIs{Android: true}},
			absent: []string{"js-desktop-android-apis", "js-no-plugins", "js-no-window-chrome"}},
		{name: "Linux desktop with the Contact Picker",
			u:       UAView{Family: "chromium", EngineMajor: 158, OS: "Linux"},
			s:       Signals{NavPlat: "Linux x86_64", Arch: "x86", ChromeObj: true, PlatAPIs: &PlatAPIs{Android: true}},
			present: []string{"js-desktop-android-apis", "js-no-plugins"}},
		{name: "PDF viewer turned off",
			u:      UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:      Signals{PDF: &fls, ChromeObj: true},
			absent: []string{"js-no-plugins"}},
		{name: "PDF viewer on but no plugins",
			u:       UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:       Signals{PDF: &tru, ChromeObj: true},
			present: []string{"js-no-plugins"}},
		{name: "Brave farbles worker values",
			u: UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s: Signals{Brave: true, GLX: true, GLRenderer: "ANGLE (A)", HWC: 4, Langs: []string{"en-US"},
				Worker: &Worker{GL: "ANGLE (B)", HWC: 8, Langs: []string{"en-US", "en"}}},
			absent: []string{"js-worker-gl-mismatch", "js-worker-hwc-mismatch", "js-worker-langs-mismatch"}},
		{name: "DuckDuckGo core count",
			u:      UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:      Signals{UA: "x", DDG: true, HWC: 8, Worker: &Worker{UA: "x", HWC: 12}},
			absent: []string{"js-worker-hwc-mismatch"}},
		{name: "Vivo core count",
			u: UAView{Family: "chromium", EngineMajor: 158, OS: "Android", Mobile: true},
			s: Signals{UA: "Mozilla/5.0 (Linux; Android 13; V2207) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
				HWC: 2, Worker: &Worker{HWC: 8}},
			absent: []string{"js-worker-hwc-mismatch"}},
		{name: "Chromium build noising the page core count",
			u:      UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:      Signals{UA: chromeUA("Windows NT 10.0; Win64; x64"), HWC: 10, Worker: &Worker{HWC: 12}},
			absent: []string{"js-worker-hwc-mismatch"}},
		{name: "page core count unrelated to the worker",
			u:       UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:       Signals{UA: chromeUA("Windows NT 10.0; Win64; x64"), HWC: 3, Worker: &Worker{HWC: 12}},
			present: []string{"js-worker-hwc-mismatch"}},
		{name: "blank brands on desktop",
			u:       UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:       Signals{HasUAData: true, ChromeObj: true},
			absent:  []string{"js-brand-version"},
			present: []string{"js-brands-blank"}},
		{name: "touch Chromium without window.chrome",
			u:      UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"},
			s:      Signals{MaxTouch: 10},
			absent: []string{"js-no-window-chrome"}},
		{name: "QtWebEngine",
			u:      UAView{Family: "chromium", EngineMajor: 134, OS: "Linux"},
			s:      Signals{UA: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) QtWebEngine/6.9.0 Chrome/134.0.0.0 Safari/537.36"},
			absent: []string{"js-no-window-chrome"}},
	} {
		_, why := Score(c.s, c.s.UA, c.u, w)
		for _, code := range c.absent {
			if contains(why, code) {
				t.Errorf("%s: %s raised: %v", c.name, code, why)
			}
		}
		for _, code := range c.present {
			if !contains(why, code) {
				t.Errorf("%s: %s not raised: %v", c.name, code, why)
			}
		}
	}
}

func TestFamilyCountsOnce(t *testing.T) {
	weights := map[string]int{"js-canvas-noise": 30, "js-text-metrics": 30, "js-tampered": 40,
		"js-software-gl": 40, "js-vm-gl": 20, "js-webgpu-fallback": 40, "js-cdp": 30}
	w := func(c string) int { return weights[c] }
	u := UAView{Family: "chromium", EngineMajor: 158, OS: "Windows"}
	base := Signals{UA: "x", HasUAData: true, Brands: []Brand{{"Chromium", "158"}}, ChromeObj: true, Plugins: 5, EvalLen: 33,
		Langs: []string{"en"}, HWC: 8, TZ: "Europe/Paris", Outer: [2]int{1, 1}, Screen: [2]int{1, 1}, Worker: &Worker{UA: "x", HWC: 8, Langs: []string{"en"}}}

	ext := base
	ext.CanvasDiff, ext.TextDelta, ext.Tampered = true, 1, []string{"getContext"}
	if score, why := Score(ext, "x", u, w); score != 40 || len(why) != 3 {
		t.Errorf("privacy extension: %d %v, want 40 and three reasons", score, why)
	}

	vm := base
	vm.GLRenderer, vm.GPUFallback = "ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11)", true
	if score, why := Score(vm, "x", u, w); score != 40 || len(why) != 3 {
		t.Errorf("Windows VM: %d %v, want 40 and three reasons", score, why)
	}

	both := ext
	both.CDP = true
	if score, _ := Score(both, "x", u, w); score != 70 {
		t.Errorf("codes outside a family still add: %d, want 70", score)
	}
}
