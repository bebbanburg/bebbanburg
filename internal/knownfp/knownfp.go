package knownfp

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type FP struct {
	JA4       string `json:"ja4"`
	JA4Stable string `json:"ja4_stable"`
	JA3       string `json:"ja3,omitempty"`
	JA4T      string `json:"ja4t,omitempty"`
	H2        string `json:"h2"`
	Client    string `json:"client"`
	Family    string `json:"family"`
	Kind      string `json:"kind"`
	Feed      string `json:"feed"`
}

type Index struct {
	byJA4   map[string][]FP
	byJA3   map[string][]FP
	byJA4T  map[string][]FP
	byExact map[string]FP
	byTool  map[string]FP
	orders  map[string][]ref
	fetches map[string][]ref
	prios   map[string][]ref // HEADERS frame priority of the first navigation
	// majors of the recorded browsers per exact tuple, and per family
	tupleMajors map[string][]int
	famMajors   map[string][]int
	n           int
}

func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	rs, err := db.QueryContext(ctx, "SELECT ja4, ja4_stable, ja3, ja4t, h2, client, family, kind, feed, header_order, fetch_order, user_agent, headers_prio FROM known_fingerprints")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	x := &Index{byJA4: map[string][]FP{}, byJA3: map[string][]FP{}, byJA4T: map[string][]FP{}, byExact: map[string]FP{}, byTool: map[string]FP{}, orders: map[string][]ref{}, fetches: map[string][]ref{}, prios: map[string][]ref{},
		tupleMajors: map[string][]int{}, famMajors: map[string][]int{}}
	seenOrder := map[string]bool{}
	for rs.Next() {
		var f FP
		var order, fetch, agent, prio string
		if err := rs.Scan(&f.JA4, &f.JA4Stable, &f.JA3, &f.JA4T, &f.H2, &f.Client, &f.Family, &f.Kind, &f.Feed, &order, &fetch, &agent, &prio); err != nil {
			return nil, err
		}
		if f.Kind == "browser" && f.Family != "" {
			major := uaMajor(f.Family, agent)
			if major > 0 {
				x.famMajors[f.Family] = append(x.famMajors[f.Family], major)
				if f.JA4Stable != "" && f.H2 != "" {
					k := f.Family + "|" + f.JA4Stable + "|" + f.H2
					x.tupleMajors[k] = append(x.tupleMajors[k], major)
				}
			}
			for _, o := range []struct {
				m    map[string][]ref
				kind string
				s    string
			}{{x.orders, "nav", order}, {x.fetches, "fetch", fetch}, {x.prios, "prio", prio}} {
				k := fmt.Sprint(o.kind, "|", f.Family, "|", major, "|", o.s)
				if o.s != "" && !seenOrder[k] {
					seenOrder[k] = true
					o.m[f.Family] = append(o.m[f.Family], ref{major, strings.Split(o.s, ",")})
				}
			}
		}
		if f.JA4T != "" {
			x.byJA4T[f.JA4T] = append(x.byJA4T[f.JA4T], f)
		}
		if f.JA3 != "" {
			x.byJA3[f.JA3] = append(x.byJA3[f.JA3], f)
		}
		if f.JA4 == "" {
			x.n++
			continue
		}
		x.byJA4[f.JA4] = append(x.byJA4[f.JA4], f)
		if f.JA4Stable != "" && f.JA4Stable != f.JA4 {
			x.byJA4[f.JA4Stable] = append(x.byJA4[f.JA4Stable], f)
		}
		if f.Kind == "browser" && f.JA4Stable != "" && f.H2 != "" {
			x.byExact[f.JA4Stable+"|"+f.H2] = f
		}
		if (f.Kind == "tool" || f.Kind == "library") && f.JA4Stable != "" && f.H2 != "" {
			x.byTool[f.JA4Stable+"|"+f.H2] = f
		}
		x.n++
	}
	return x, rs.Err()
}

func (x *Index) Lookup(ja4, ja4Stable string) []FP {
	if x == nil {
		return nil
	}
	out := x.byJA4[ja4]
	if ja4Stable != ja4 {
		out = append(append([]FP(nil), out...), x.byJA4[ja4Stable]...)
	}
	return out
}

func (x *Index) ExactBrowser(ja4Stable, h2 string) (FP, bool) {
	if x == nil {
		return FP{}, false
	}
	f, ok := x.byExact[ja4Stable+"|"+h2]
	return f, ok
}

func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return x.n
}

func (x *Index) LookupJA3(ja3 string) []FP {
	if x == nil || ja3 == "" {
		return nil
	}
	return x.byJA3[ja3]
}

func (x *Index) LookupJA4T(ja4t string) []FP {
	if x == nil || ja4t == "" {
		return nil
	}
	return x.byJA4T[ja4t]
}

// Never a tool when a real browser sends the same tuple (exact copies).
func (x *Index) ToolTuple(ja4Stable, h2 string) (FP, bool) {
	if x == nil || h2 == "" {
		return FP{}, false
	}
	k := ja4Stable + "|" + h2
	if _, browser := x.byExact[k]; browser {
		return FP{}, false
	}
	f, ok := x.byTool[k]
	return f, ok
}
