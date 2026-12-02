package challenge

import (
	"reflect"
	"testing"
)

// Captured from Chrome 158 on Windows after the page's Accept-CH: the verify
// fetch()'s headers and getHighEntropyValues() from the same page.
var chrome158 = struct {
	hints Hints
	he    HighEntropy
}{
	Hints{
		FullVersionList: `"Chromium";v="158.0.8127.38", "Not.A/Brand";v="24.0.0.0", "Google Chrome";v="158.0.8127.38"`,
		PlatformVersion: `"15.0.0"`, Arch: `"x86"`, Bitness: `"64"`,
	},
	HighEntropy{PlatformVersion: "15.0.0", Arch: "x86", Bitness: "64", FullVersionList: []Brand{
		{"Chromium", "158.0.8127.38"}, {"Not.A/Brand", "24.0.0.0"}, {"Google Chrome", "158.0.8127.38"}}},
}

func TestParseBrandList(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []Brand
	}{
		{`"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`,
			[]Brand{{"Chromium", "158"}, {"Not.A/Brand", "24"}, {"Google Chrome", "158"}}},
		// GREASE brands of Chrome 160 and 150: ";" and "=" inside the quotes.
		{`"Not)A;Brand";v="8", "Chromium";v="160"`, []Brand{{"Not)A;Brand", "8"}, {"Chromium", "160"}}},
		{`"Not;A=Brand";v="99"`, []Brand{{"Not;A=Brand", "99"}}},
		// Chrome 84-era escaping.
		{`"\\Not\"A;Brand";v="99", "Chromium";v="84"`, []Brand{{`\Not"A;Brand`, "99"}, {"Chromium", "84"}}},
		{`"x86"`, []Brand{{"x86", ""}}},
		{`"a";q;v="1"`, []Brand{{"a", "1"}}},
	} {
		got, ok := parseBrandList(c.in)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v %v", c.in, got, ok)
		}
	}
	for _, bad := range []string{``, `Chromium;v="1"`, `"a";v="1",`, `"a" "b"`, `"unterminated`, `"a";v=1`, `"bad\x"`, `"a";=1`} {
		if got, ok := parseBrandList(bad); ok {
			t.Errorf("%q parsed as %v", bad, got)
		}
	}
}

// The old comma/semicolon split read Chrome 160's GREASE brand as "Not)A".
func TestSameBrandsGreaseSemicolon(t *testing.T) {
	bs := []Brand{{"Not)A;Brand", "8"}, {"Chromium", "160"}, {"Google Chrome", "160"}}
	if !sameBrands(`"Not)A;Brand";v="8", "Chromium";v="160", "Google Chrome";v="160"`, bs) {
		t.Fatal("real Chrome 160 brands judged different")
	}
	if sameBrands(`"Not)A;Brand";v="8", "Chromium";v="159", "Google Chrome";v="160"`, bs) {
		t.Fatal("version difference missed")
	}
}

func TestHintCodes(t *testing.T) {
	chrome := UAView{Family: "chromium", EngineMajor: 158, Hints: chrome158.hints}
	sig := func(mod func(*Signals)) Signals {
		he := chrome158.he
		s := Signals{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0", HE: &he}
		if mod != nil {
			mod(&s)
		}
		return s
	}
	for _, c := range []struct {
		name              string
		s                 Signals
		u                 UAView
		missing, mismatch bool
	}{
		{"real Chrome 158", sig(nil), chrome, false, false},
		{"client without Accept-CH", sig(nil), UAView{Family: "chromium", EngineMajor: 158}, true, false},
		{"platform version from another profile", sig(func(s *Signals) { s.HE.PlatformVersion = "10.0.0" }), chrome, false, true},
		{"arch from another profile", sig(func(s *Signals) { s.HE.Arch = "arm" }), chrome, false, true},
		{"UA claims another major", sig(nil), UAView{Family: "chromium", EngineMajor: 157, Hints: chrome158.hints}, false, true},
		{"unparseable list", sig(nil), UAView{Family: "chromium", EngineMajor: 158, Hints: Hints{FullVersionList: `Chromium;v=158`}}, false, true},
		{"Brave", sig(func(s *Signals) { s.Brave = true }), UAView{Family: "chromium", EngineMajor: 158}, false, false},
		{"Android WebView", sig(func(s *Signals) { s.UA = "Mozilla/5.0 (Linux; Android 14; wv) Chrome/158.0.0.0" }), UAView{Family: "chromium", EngineMajor: 158}, false, false},
		{"no getHighEntropyValues", Signals{}, UAView{Family: "chromium", EngineMajor: 158}, false, false},
		{"Firefox", sig(nil), UAView{Family: "gecko", EngineMajor: 140}, false, false},
	} {
		m, mm := hintCodes(c.s, c.u)
		if m != c.missing || mm != c.mismatch {
			t.Errorf("%s: missing %v mismatch %v", c.name, m, mm)
		}
	}
}

func FuzzParseBrandList(f *testing.F) {
	f.Add(chrome158.hints.FullVersionList)
	f.Add(`"\Not\"A;Brand";v="99", "Chromium";v="84"`)
	f.Fuzz(func(t *testing.T, s string) {
		if bs, ok := parseBrandList(s); ok && len(bs) == 0 {
			t.Fatal("ok with no brands")
		}
	})
}
