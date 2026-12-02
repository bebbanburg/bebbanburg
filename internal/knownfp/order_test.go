package knownfp

import (
	"strings"
	"testing"
)

func TestOrderConsistent(t *testing.T) {
	chrome := strings.Split("sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,accept-encoding,accept-language,priority", ",")
	refs := [][]string{chrome}
	cases := []struct {
		obs  string
		want bool
	}{
		{"sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,accept-encoding,accept-language,priority", true},
		// Chrome fetch() order differs from navigation (engine only judges navigations)
		{"sec-ch-ua-platform,user-agent,sec-ch-ua,content-type,sec-ch-ua-mobile,accept,origin,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language", false},
		{"sec-ch-ua,user-agent,content-type,accept,origin,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,cookie", true},
		// typical library order
		{"user-agent,accept-encoding,accept,accept-language,sec-ch-ua", false},
		// too few shared headers: not judged
		{"user-agent,accept,x-foo", true},
	}
	for _, c := range cases {
		if got := OrderConsistent(strings.Split(c.obs, ","), refs); got != c.want {
			t.Errorf("%s -> %v, want %v", c.obs, got, c.want)
		}
	}
	if !OrderConsistent([]string{"a", "b"}, nil) {
		t.Error("no references must pass")
	}
}

func TestNearVersions(t *testing.T) {
	refs := []ref{{50, []string{"a50"}}, {51, []string{"a51"}}, {90, []string{"a90"}}, {158, []string{"a158"}}, {160, []string{"a160"}}, {0, []string{"any"}}}
	for _, c := range []struct {
		major int
		want  string
	}{
		{160, "a158 a160 any"},
		{170, "a158 a160 any"},           // newer than every recording: the nearest ones
		{89, "a90 any"},                  // between recordings
		{40, "a50 a51 any"},              // older than every recording
		{52, "a50 a51 any"},              // 50 is within two of 52
		{0, "a50 a51 a90 a158 a160 any"}, // no version claimed
	} {
		var got []string
		for _, o := range near(refs, c.major) {
			got = append(got, o[0])
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("major %d: got %v want %s", c.major, got, c.want)
		}
	}
}

func TestUAMajor(t *testing.T) {
	for _, c := range []struct {
		family, ua string
		want       int
	}{
		{"chromium", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/50.0.2661.0 Safari/537.36", 50},
		{"chromium", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0", 158},
		{"gecko", "Mozilla/5.0 (X11; Linux x86_64; rv:45.0) Gecko/20100101 Firefox/45.0", 45},
		{"gecko", "", 0},
	} {
		if got := uaMajor(c.family, c.ua); got != c.want {
			t.Errorf("%s: %d", c.ua, got)
		}
	}
}

func TestVersionFits(t *testing.T) {
	x := &Index{tupleMajors: map[string][]int{
		"chromium|old|h2a": {99, 100, 101},
		"chromium|new|h2b": {131, 140, 160},
	}, famMajors: map[string][]int{"chromium": {45, 99, 100, 101, 131, 140, 160}}}
	for _, c := range []struct {
		tuple string
		major int
		want  bool
	}{
		{"new|h2b", 160, true},
		{"new|h2b", 170, true}, // newer than the recordings
		{"old|h2a", 100, true},
		{"old|h2a", 112, true},  // an experiment stable Chrome hasn't shipped yet
		{"old|h2a", 160, false}, // Chrome 100's TLS under a Chrome 160 User-Agent
		{"old|h2a", 0, true},    // no version claimed
		{"unrecorded|h2c", 160, true},
	} {
		ja4, h2, _ := strings.Cut(c.tuple, "|")
		if got := x.VersionFits(ja4, h2, "chromium", c.major); got != c.want {
			t.Errorf("%s claiming %d: %v", c.tuple, c.major, got)
		}
	}
	if !x.VersionFits("old", "h2a", "gecko", 160) {
		t.Error("another family's recording judged")
	}
}

func TestHeadersPrios(t *testing.T) {
	x := &Index{prios: map[string][]ref{"chromium": {{47, []string{"0:0:256"}}, {50, []string{"1:0:256"}}, {160, []string{"1:0:256"}}}}}
	if got := x.HeadersPrios("chromium", 47); strings.Join(got, " ") != "0:0:256" {
		t.Errorf("47: %v", got)
	}
	if got := x.HeadersPrios("chromium", 49); strings.Join(got, " ") != "0:0:256 1:0:256" {
		t.Errorf("49: %v", got)
	}
	if got := x.HeadersPrios("chromium", 158); strings.Join(got, " ") != "1:0:256" {
		t.Errorf("158: %v", got)
	}
	if got := x.HeadersPrios("gecko", 140); got != nil {
		t.Errorf("gecko: %v", got)
	}
}

func TestRecorded(t *testing.T) {
	x := &Index{famMajors: map[string][]int{"chromium": {45, 160}, "gecko": {161}}}
	for _, c := range []struct {
		family string
		major  int
		want   bool
	}{{"chromium", 160, true}, {"chromium", 162, true}, {"chromium", 163, false}, {"chromium", 50, true},
		{"gecko", 140, true}, {"gecko", 170, false}, {"webkit", 26, false}, {"chromium", 0, false}} {
		if got := x.Recorded(c.family, c.major); got != c.want {
			t.Errorf("%s %d: %v", c.family, c.major, got)
		}
	}
}
