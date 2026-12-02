package challenge

import (
	"strconv"
	"strings"
)

// Chromium fills the Sec-CH-UA-* headers a page asks for with Accept-CH from
// the same values getHighEntropyValues returns. HTTP clients that impersonate
// Chrome must keep that negotiation per site and agree with the JS side.
func hintCodes(s Signals, u UAView) (missing, mismatch bool) {
	if u.Family != "chromium" || s.Brave || s.HE == nil || len(s.HE.FullVersionList) == 0 || strings.Contains(s.UA, "; wv)") {
		return false, false
	}
	h := u.Hints
	if h.FullVersionList == "" && h.PlatformVersion == "" && h.Arch == "" && h.Bitness == "" {
		return true, false
	}
	if h.FullVersionList != "" {
		got, ok := parseBrandList(h.FullVersionList)
		if !ok || !sameBrandVersions(got, s.HE.FullVersionList) || !hasMajor(got, u.EngineMajor) {
			return false, true
		}
	}
	for _, p := range [][2]string{{h.PlatformVersion, s.HE.PlatformVersion}, {h.Arch, s.HE.Arch}, {h.Bitness, s.HE.Bitness}} {
		if p[0] != "" {
			if v, ok := sfString(p[0]); !ok || v != p[1] {
				return false, true
			}
		}
	}
	return false, false
}

func sameBrandVersions(a, b []Brand) bool {
	if len(a) != len(b) {
		return false
	}
	want := map[Brand]bool{}
	for _, x := range b {
		want[x] = true
	}
	for _, x := range a {
		if !want[x] {
			return false
		}
	}
	return true
}

func hasMajor(bs []Brand, major int) bool {
	for _, b := range bs {
		if m, _, _ := strings.Cut(b.Version, "."); m == strconv.Itoa(major) {
			return true
		}
	}
	return false
}

// parseBrandList reads an RFC 8941 list of strings with a "v" parameter, as in
// Sec-CH-UA and Sec-CH-UA-Full-Version-List. GREASE brands may hold ";" or
// "," inside the quotes, so the list can't be split on them.
func parseBrandList(h string) ([]Brand, bool) {
	var out []Brand
	i := 0
	ows := func() {
		for i < len(h) && (h[i] == ' ' || h[i] == '\t') {
			i++
		}
	}
	str := func() (string, bool) {
		if i >= len(h) || h[i] != '"' {
			return "", false
		}
		var b strings.Builder
		for i++; i < len(h); i++ {
			switch c := h[i]; c {
			case '"':
				i++
				return b.String(), true
			case '\\':
				if i+1 >= len(h) || (h[i+1] != '"' && h[i+1] != '\\') {
					return "", false
				}
				i++
				b.WriteByte(h[i])
			default:
				if c < 0x20 || c > 0x7e {
					return "", false
				}
				b.WriteByte(c)
			}
		}
		return "", false
	}
	ows()
	for i < len(h) {
		name, ok := str()
		if !ok {
			return nil, false
		}
		br := Brand{Brand: name}
		for i < len(h) && h[i] == ';' {
			i++
			ows()
			k := i
			for i < len(h) && (h[i] >= 'a' && h[i] <= 'z' || h[i] >= '0' && h[i] <= '9' || h[i] == '_' || h[i] == '-' || h[i] == '.' || h[i] == '*') {
				i++
			}
			key := h[k:i]
			if key == "" {
				return nil, false
			}
			if i < len(h) && h[i] == '=' {
				i++
				v, ok := str()
				if !ok {
					return nil, false
				}
				if key == "v" {
					br.Version = v
				}
			}
		}
		out = append(out, br)
		ows()
		if i == len(h) {
			break
		}
		if h[i] != ',' {
			return nil, false
		}
		i++
		ows()
		if i == len(h) {
			return nil, false
		}
	}
	return out, len(out) > 0
}

func sfString(h string) (string, bool) {
	bs, ok := parseBrandList(strings.TrimSpace(h))
	if !ok || len(bs) != 1 {
		return "", false
	}
	return bs[0].Brand, true
}
