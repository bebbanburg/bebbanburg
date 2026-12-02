package knownfp

import (
	"regexp"
	"strconv"
)

type ref struct {
	major int // 0 when the recording's user agent shows none
	order []string
}

// Recorded navigation orders of browsers near the claimed version (Chrome/
// version for Chromium forks). Orders change between versions, so an order
// that only an old version sends doesn't pass for a new one.
func (x *Index) HeaderOrders(family string, major int) [][]string {
	if x == nil {
		return nil
	}
	return near(x.orders[family], major)
}

// FetchOrders are recorded orders of the challenge page's verify fetch().
func (x *Index) FetchOrders(family string, major int) [][]string {
	if x == nil {
		return nil
	}
	return near(x.fetches[family], major)
}

// HeadersPrios are the recorded HEADERS frame priorities (exclusive:dependency:weight)
// of a top-level navigation opening the connection.
func (x *Index) HeadersPrios(family string, major int) []string {
	if x == nil {
		return nil
	}
	var out []string
	for _, r := range near(x.prios[family], major) {
		out = append(out, r[0])
	}
	return out
}

// Versions within this many majors of the nearest recorded one count, so a
// release newer than every recording still has references.
const nearMajors = 2

func near(refs []ref, major int) [][]string {
	best := -1
	if major > 0 {
		for _, r := range refs {
			if r.major > 0 && (best < 0 || abs(r.major-major) < best) {
				best = abs(r.major - major)
			}
		}
	}
	var out [][]string
	for _, r := range refs {
		if best < 0 || r.major == 0 || abs(r.major-major) <= best+nearMajors {
			out = append(out, r.order)
		}
	}
	return out
}

func abs(n int) int { return max(n, -n) }

// Recordings come from Chrome for Testing, where experiments run enabled;
// stable Chrome can trail them by many versions (stable 153 sent the
// extensions of testing build 150, without 0x12e0). So the TLS check allows
// far more versions than the header orders.
const versionSlack = 12

// VersionFits reports whether a client claiming this major could send the
// tuple: false only when the tuple is recorded for the family, but only for
// versions far from the claim (an old TLS stack under a new User-Agent).
func (x *Index) VersionFits(ja4Stable, h2, family string, major int) bool {
	if x == nil || major <= 0 {
		return true
	}
	majors := x.tupleMajors[family+"|"+ja4Stable+"|"+h2]
	if len(majors) == 0 {
		return true
	}
	best := -1
	for _, m := range x.famMajors[family] {
		if best < 0 || abs(m-major) < best {
			best = abs(m - major)
		}
	}
	for _, m := range majors {
		if abs(m-major) <= best+versionSlack {
			return true
		}
	}
	return false
}

// Recorded reports whether a family's recordings reach the claimed major
// (with two versions of slack): checks built on how one release behaves
// should not judge releases nobody has recorded yet.
func (x *Index) Recorded(family string, major int) bool {
	if x == nil || major <= 0 {
		return false
	}
	for _, m := range x.famMajors[family] {
		if major <= m+2 {
			return true
		}
	}
	return false
}

var engineVersion = map[string]*regexp.Regexp{
	"chromium": regexp.MustCompile(`(?:Chrome|Chromium|HeadlessChrome)/(\d+)`),
	"gecko":    regexp.MustCompile(`Firefox/(\d+)`),
}

func uaMajor(family, agent string) int {
	if re := engineVersion[family]; re != nil {
		if m := re.FindStringSubmatch(agent); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
	}
	return 0
}

const MinCommonHeaders = 4

func OrderConsistent(observed []string, refs [][]string) bool {
	if len(refs) == 0 {
		return true
	}
	judged := false
	for _, ref := range refs {
		pos := make(map[string]int, len(ref))
		for i, h := range ref {
			if _, dup := pos[h]; !dup {
				pos[h] = i
			}
		}
		last, common, ok := -1, 0, true
		seen := map[string]bool{}
		for _, h := range observed {
			p, in := pos[h]
			if !in || seen[h] {
				continue
			}
			seen[h] = true
			common++
			if p < last {
				ok = false
			}
			last = p
		}
		if common < MinCommonHeaders {
			continue
		}
		judged = true
		if ok {
			return true
		}
	}
	return !judged
}
