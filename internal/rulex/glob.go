package rulex

import "strings"

// glob is a wildcard pattern: * matches any run of characters, \* and \\
// stand for themselves. Taking each middle run at its leftmost match is
// enough for star-only patterns, so matching never backtracks.
type glob struct {
	parts []string // literal runs between stars; one part means no star
	fold  bool
}

func compileGlob(pat string, fold bool) glob {
	if fold {
		pat = strings.ToLower(pat)
	}
	g := glob{fold: fold}
	var cur strings.Builder
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; {
		case c == '\\' && i+1 < len(pat) && (pat[i+1] == '*' || pat[i+1] == '\\'):
			cur.WriteByte(pat[i+1])
			i++
		case c == '*':
			g.parts = append(g.parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	g.parts = append(g.parts, cur.String())
	return g
}

func (g glob) match(s string) bool {
	if g.fold {
		s = strings.ToLower(s)
	}
	if len(g.parts) == 1 {
		return s == g.parts[0]
	}
	first, last := g.parts[0], g.parts[len(g.parts)-1]
	if !strings.HasPrefix(s, first) {
		return false
	}
	s = s[len(first):]
	for _, mid := range g.parts[1 : len(g.parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}
