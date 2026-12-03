package challenge

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"
)

//go:embed page.html
var pageHTML string

var pageTmpl = template.Must(template.New("c").Parse(pageHTML))

type PageData struct {
	Token      string
	Difficulty int
	SiteName   string
	Probe      template.JS
	Honeypot   string
	Script     template.JS
	// For visitors without JavaScript: this challenge's event reference and
	// who to send it to (deny_contact).
	Ref, Contact string
	T            Text // the wording; zero means English
	Legal        Legal
	// The no-JavaScript pass: where the meta refresh goes, after NoJSWait
	// seconds. Empty when this visitor isn't offered one.
	NoJS     string
	NoJSWait int

	Lead        string
	ContactHref template.URL
	NoJSRefresh string
}

// Legal holds the operator's imprint and privacy page addresses.
type Legal struct{ Imprint, Privacy string }

type legalLinks struct {
	Imprint, Privacy           template.URL
	ImprintLabel, PrivacyLabel string
}

func (l Legal) links(t Text) legalLinks {
	return legalLinks{Imprint: pageHref(l.Imprint), Privacy: pageHref(l.Privacy), ImprintLabel: t.Imprint, PrivacyLabel: t.Privacy}
}

func (d PageData) LegalLinks() legalLinks { return d.Legal.links(d.T) }

func Render(w io.Writer, d PageData) error {
	if d.T.Lang == "" {
		d.T = TextFor("")
	}
	d.Lead = fmt.Sprintf(d.T.Lead, d.SiteName)
	d.ContactHref = contactHref(d.Contact)
	if d.NoJS != "" {
		d.NoJSRefresh = fmt.Sprintf("%d;url=%s", max(d.NoJSWait, 0), d.NoJS)
	}
	return pageTmpl.Execute(w, d)
}

// pageHref accepts an absolute http(s) URL or a path on this site.
func pageHref(u string) template.URL {
	u = strings.TrimSpace(u)
	low := strings.ToLower(u)
	if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
		return template.URL(u)
	}
	return ""
}

// contactHref links a deny_contact that is a URL or an e-mail address.
func contactHref(c string) template.URL {
	switch c = strings.TrimSpace(c); {
	case strings.HasPrefix(c, "https://") || strings.HasPrefix(c, "http://"):
		return template.URL(c)
	case strings.Contains(c, "@") && !strings.ContainsAny(c, " <>\"'"):
		return template.URL("mailto:" + c)
	}
	return ""
}

//go:embed blocked.html
var blockedHTML string

var blockedTmpl = template.Must(template.New("b").Parse(blockedHTML))

type BlockedData struct {
	Title, SiteName, Ref string
	RateLimited          bool
	Contact              string
	ContactHref          template.URL
	Legal                Legal
	T                    Text // only the legal link labels are used
}

func (d BlockedData) LegalLinks() legalLinks { return d.Legal.links(d.T) }

func RenderBlocked(w io.Writer, d BlockedData) error {
	if d.T.Lang == "" {
		d.T = TextFor("")
	}
	d.ContactHref = contactHref(d.Contact)
	return blockedTmpl.Execute(w, d)
}
