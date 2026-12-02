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

	Lead        string
	ContactHref template.URL
}

func Render(w io.Writer, d PageData) error {
	if d.T.Lang == "" {
		d.T = TextFor("")
	}
	d.Lead = fmt.Sprintf(d.T.Lead, d.SiteName)
	d.ContactHref = contactHref(d.Contact)
	return pageTmpl.Execute(w, d)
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
}

func RenderBlocked(w io.Writer, d BlockedData) error {
	d.ContactHref = contactHref(d.Contact)
	return blockedTmpl.Execute(w, d)
}
