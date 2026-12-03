// Package preview builds the page a claimed link-preview bot gets instead of
// the site: the requested page's title and Open Graph tags, nothing else.
// The idea is Anubis's Open Graph passthrough:
// https://github.com/TecharoHQ/anubis/tree/main/internal/ogtags
package preview

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const (
	maxTags  = 48
	maxLinks = 4
	maxValue = 1024
)

var namePrefixes = []string{"og:", "twitter:", "fediverse:", "article:"}

var names = map[string]bool{"description": true, "author": true, "theme-color": true}

type Tag struct {
	Key, Content string
	Prop         bool // property= rather than name=
}

type Link struct{ Rel, Href string }

type Card struct {
	Title string
	Tags  []Tag
	Links []Link
}

func (c Card) Heading() string {
	if t := c.get("og:title"); t != "" {
		return t
	}
	return c.Title
}

func (c Card) Description() string {
	for _, k := range []string{"og:description", "twitter:description", "description"} {
		if d := c.get(k); d != "" {
			return d
		}
	}
	return ""
}

func (c Card) get(key string) string {
	for _, t := range c.Tags {
		if t.Key == key {
			return t.Content
		}
	}
	return ""
}

// Parse reads the document head only: it stops at <body> or </head>. Tags
// that belong in a body don't stop it, since broken heads are common.
func Parse(r io.Reader) Card {
	var c Card
	done := func() Card {
		c.Title = clip(strings.Join(strings.Fields(c.Title), " "))
		return c
	}
	z := html.NewTokenizer(r)
	inTitle, titled := false, false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return done()
		case html.TextToken:
			if inTitle && len(c.Title) < 4*maxValue {
				c.Title += string(z.Text())
			}
		case html.EndTagToken:
			switch name, _ := z.TagName(); string(name) {
			case "head":
				return done()
			case "title":
				inTitle = false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			switch string(name) {
			case "body":
				return done()
			case "title":
				inTitle, titled = !titled, true
			case "meta":
				if t, ok := metaTag(z, more); ok && len(c.Tags) < maxTags {
					c.Tags = append(c.Tags, t)
				}
			case "link":
				if l, ok := iconLink(z, more); ok && len(c.Links) < maxLinks {
					c.Links = append(c.Links, l)
				}
			}
		}
	}
}

func attrs(z *html.Tokenizer, more bool) map[string]string {
	m := map[string]string{}
	for more {
		var k, v []byte
		k, v, more = z.TagAttr()
		if _, seen := m[string(k)]; !seen {
			m[string(k)] = string(v)
		}
	}
	return m
}

func metaTag(z *html.Tokenizer, more bool) (Tag, bool) {
	a := attrs(z, more)
	content := clip(strings.TrimSpace(a["content"]))
	if content == "" {
		return Tag{}, false
	}
	for _, attr := range []string{"property", "name"} {
		key := strings.ToLower(strings.TrimSpace(a[attr]))
		if key == "" {
			continue
		}
		if names[key] || hasPrefix(key, namePrefixes) {
			return Tag{Key: key, Content: content, Prop: attr == "property"}, true
		}
	}
	return Tag{}, false
}

func iconLink(z *html.Tokenizer, more bool) (Link, bool) {
	a := attrs(z, more)
	rel := strings.ToLower(strings.Join(strings.Fields(a["rel"]), " "))
	href := strings.TrimSpace(a["href"])
	if !strings.Contains(rel, "icon") || href == "" || len(href) > maxValue {
		return Link{}, false
	}
	// Absolute http(s) or a path on this site; html/template would defang
	// anything else anyway.
	low := strings.ToLower(href)
	if !strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "http://") && !strings.HasPrefix(href, "/") {
		return Link{}, false
	}
	return Link{Rel: rel, Href: href}, true
}

func hasPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func clip(s string) string {
	if len(s) <= maxValue {
		return s
	}
	s = s[:maxValue]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

//go:embed card.html
var cardHTML string

var cardTmpl = template.Must(template.New("card").Parse(cardHTML))

func Render(w io.Writer, c Card) error { return cardTmpl.Execute(w, c) }
