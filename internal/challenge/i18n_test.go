package challenge

import (
	"encoding/json"
	"html"
	"regexp"
	"strings"
	"testing"
)

func TestTextFor(t *testing.T) {
	for header, want := range map[string]string{
		"":                                "en",
		"fr-FR,fr;q=0.9,en;q=0.8":         "fr",
		"en-US,en;q=0.9,de;q=0.8":         "en",
		"xx,de-CH;q=0.7":                  "de",
		"de;q=0.2, es;q=0.9":              "es",
		"fr;q=0, it":                      "it",
		"zh-TW,zh;q=0.9,ja;q=0.8":         "zh-CN", // bare zh is fine after the Traditional tag
		"zh-Hant-HK,ja;q=0.8":             "ja",
		"zh-CN":                           "zh-CN",
		"AR-MA, fr;q=0.5":                 "ar",
		"pt-BR;q=garbage":                 "pt",
		"*":                               "en",
		",,;q=1, nl-BE ; q=0.5":           "nl",
		strings.Repeat("xx,", 10) + "ru":  "ru",
		strings.Repeat("xx,", 200) + "ru": "en", // only the first 16 are read
	} {
		if got := TextFor(header).Lang; got != want {
			t.Errorf("%q: %s, want %s", header, got, want)
		}
	}
	if TextFor("ar").Dir != "rtl" || TextFor("fr").Dir != "ltr" {
		t.Error("text direction")
	}
}

// Every language says everything English says, and keeps one slot for the
// site name.
func TestTextsComplete(t *testing.T) {
	en := texts["en"]
	for code, tx := range texts {
		if tx.Lang == "" || tx.Title == "" || tx.NoScript == "" || tx.NoScriptRef == "" || tx.Imprint == "" || tx.Privacy == "" {
			t.Errorf("%s: page strings missing", code)
		}
		if strings.Count(tx.Lead, "%s") != 1 || strings.Count(tx.Lead, "%") != 1 {
			t.Errorf("%s: lead needs exactly one %%s: %q", code, tx.Lead)
		}
		for k := range en.Script {
			if tx.Script[k] == "" {
				t.Errorf("%s: script string %q missing", code, k)
			}
		}
		if len(tx.Script) != len(en.Script) {
			t.Errorf("%s: %d script strings, English has %d", code, len(tx.Script), len(en.Script))
		}
	}
}

func TestPageLocalized(t *testing.T) {
	var b strings.Builder
	err := Render(&b, PageData{Token: "tok", SiteName: "Shop <x>", Ref: "abc123", Contact: "help@shop.example", T: TextFor("fr-FR")})
	if err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{`<html lang="fr" dir="ltr">`, "<title>Vérification de votre navigateur</title>",
		"Shop &lt;x&gt; vérifie que vous êtes une personne", "<code>abc123</code>", `href="mailto:help@shop.example"`, `id="alert" class="sr" role="alert"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	m := regexp.MustCompile(`<meta name="ab-l" content="([^"]*)">`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no ab-l meta")
	}
	var script map[string]string
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &script); err != nil || script["cont"] != "Continuer" {
		t.Fatalf("ab-l: %v %v", script, err)
	}
	b.Reset()
	Render(&b, PageData{Token: "tok", SiteName: "S", Ref: "r", Contact: `x"><script>alert(1)</script>@e.com`})
	if strings.Contains(b.String(), "<script>alert(1)") || strings.Contains(b.String(), "mailto:") {
		t.Fatal("contact must be escaped and not linked")
	}
	if !strings.Contains(b.String(), `<html lang="en" dir="ltr">`) {
		t.Fatal("zero Text must render English")
	}
}
