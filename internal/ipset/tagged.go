package ipset

import (
	"container/heap"
	"slices"
)

// Tagged is the union of several sets: one binary search answers which of them
// hold an address, instead of one search per set.
// IPv4, the bulk, is kept as segment starts only (a start with tag 0 opens a
// gap) with 2-byte tags: 6 bytes a boundary, about what the separate lists took.
// A 256 KB table of where each /16 begins narrows a search to that /16.
type Tagged struct {
	starts []uint32
	tag16  []uint16
	tag32  []uint32 // instead of tag16 past 65535 distinct combinations
	jump   []uint32 // jump[h]: index of the first start at or after h<<16
	v6     []tseg6
	tags   [][]uint16

	open bool // building: the last IPv4 segment ends at last
	last uint32
}

type tseg6 struct {
	lo, hi U128
	tag    uint32
}

var narrowTags = 1<<16 - 1 // tag 0 marks a gap

var (
	v4Lo = U128{0, v4Mark}
	v4Up = U128{0, v4Mark | 0xffffffff}
)

// NewTagged merges sets (at most 65536); Lookup reports them by index.
func NewTagged(sets []*Set) *Tagged {
	t := &Tagged{}
	ids := map[string]uint32{}
	cur := make([]cursor, len(sets))
	h := &events{}
	for i, s := range sets {
		cur[i] = cursor{s: s}
		if r, ok := cur[i].next(); ok {
			heap.Push(h, event{r.Lo, int32(i), true})
			cur[i].hi = r.Hi
		}
	}
	var active []uint16
	var key []byte
	for h.Len() > 0 {
		at := (*h)[0].at
		for h.Len() > 0 && (*h)[0].at == at {
			e := heap.Pop(h).(event)
			c := &cur[e.set]
			if e.open {
				active = insertSorted(active, uint16(e.set))
				if end, ok := c.hi.inc(); ok {
					heap.Push(h, event{end, e.set, false})
				}
				continue
			}
			active = removeSorted(active, uint16(e.set))
			if r, ok := c.next(); ok {
				heap.Push(h, event{r.Lo, e.set, true})
				c.hi = r.Hi
			}
		}
		if len(active) == 0 {
			continue
		}
		end := U128{^uint64(0), ^uint64(0)}
		if h.Len() > 0 {
			end, _ = (*h)[0].at.dec()
		}
		key = key[:0]
		for _, a := range active {
			key = append(key, byte(a>>8), byte(a))
		}
		id, ok := ids[string(key)]
		if !ok {
			id = uint32(len(t.tags))
			ids[string(key)] = id
			t.tags = append(t.tags, slices.Clone(active))
		}
		t.add(at, end, id)
	}
	if t.open && t.last != ^uint32(0) {
		t.starts = append(t.starts, t.last+1)
		t.tag32 = append(t.tag32, 0)
	}
	t.starts, t.v6 = slices.Clone(t.starts), slices.Clone(t.v6)
	if len(t.starts) > 0 {
		t.jump = make([]uint32, 1<<16+1)
		i := 0
		for h := range t.jump {
			for i < len(t.starts) && uint64(t.starts[i]) < uint64(h)<<16 {
				i++
			}
			t.jump[h] = uint32(i)
		}
	}
	if len(t.tags) < narrowTags {
		t.tag16 = make([]uint16, len(t.tag32))
		for i, x := range t.tag32 {
			t.tag16[i] = uint16(x)
		}
		t.tag32 = nil
	} else {
		t.tag32 = slices.Clone(t.tag32)
	}
	return t
}

// add stores [lo, hi], split so IPv4-mapped space is kept as uint32 segments.
func (t *Tagged) add(lo, hi U128, tag uint32) {
	if lo.less(v4Lo) {
		h := hi
		if !hi.less(v4Lo) {
			h, _ = v4Lo.dec()
		}
		t.add6(lo, h, tag)
		if hi.less(v4Lo) {
			return
		}
		lo = v4Lo
	}
	if !v4Up.less(lo) {
		h := hi
		if v4Up.less(hi) {
			h = v4Up
		}
		t.add4(uint32(lo.Lo), uint32(h.Lo), tag)
		if !v4Up.less(hi) {
			return
		}
		lo, _ = v4Up.inc()
	}
	t.add6(lo, hi, tag)
}

func (t *Tagged) add4(lo, hi uint32, tag uint32) {
	if t.open && t.last+1 == lo && t.tag32[len(t.tag32)-1] == tag+1 {
		t.last = hi
		return
	}
	if t.open && t.last+1 != lo {
		t.starts = append(t.starts, t.last+1)
		t.tag32 = append(t.tag32, 0)
	}
	t.starts = append(t.starts, lo)
	t.tag32 = append(t.tag32, tag+1)
	t.open, t.last = true, hi
}

func (t *Tagged) add6(lo, hi U128, tag uint32) {
	if n := len(t.v6); n > 0 && t.v6[n-1].tag == tag {
		if next, ok := t.v6[n-1].hi.inc(); ok && next == lo {
			t.v6[n-1].hi = hi
			return
		}
	}
	t.v6 = append(t.v6, tseg6{lo, hi, tag})
}

// Lookup returns the indexes of the sets holding u, ascending. The slice is shared: do not modify it.
func (t *Tagged) Lookup(u U128) []uint16 {
	if t == nil {
		return nil
	}
	if isV4(u) {
		if len(t.starts) == 0 {
			return nil
		}
		v := uint32(u.Lo)
		// i ends as the number of starts <= v; the segment holding v is i-1.
		i, j := t.jump[v>>16], t.jump[v>>16+1]
		for i < j {
			m := i + (j-i)/2
			if t.starts[m] <= v {
				i = m + 1
			} else {
				j = m
			}
		}
		if i == 0 {
			return nil
		}
		var tag uint32
		if t.tag16 != nil {
			tag = uint32(t.tag16[i-1])
		} else {
			tag = t.tag32[i-1]
		}
		if tag == 0 {
			return nil
		}
		return t.tags[tag-1]
	}
	i, _ := slices.BinarySearchFunc(t.v6, u, func(s tseg6, x U128) int {
		if x.less(s.lo) {
			return 1
		}
		return -1
	})
	if i > 0 && !t.v6[i-1].hi.less(u) {
		return t.tags[t.v6[i-1].tag]
	}
	return nil
}

func (t *Tagged) Segments() int { return len(t.starts) + len(t.v6) }

// cursor walks one set's ranges in address order, IPv4 and IPv6 interleaved.
type cursor struct {
	s      *Set
	i4, i6 int
	hi     U128
}

func (c *cursor) next() (Range, bool) {
	if c.s == nil {
		return Range{}, false
	}
	has4, has6 := c.i4 < len(c.s.v4), c.i6 < len(c.s.v6)
	var a Range
	if has4 {
		x := c.s.v4[c.i4]
		a = Range{U128{0, v4Mark | uint64(x.lo)}, U128{0, v4Mark | uint64(x.hi)}}
	}
	switch {
	case has4 && (!has6 || a.Lo.less(c.s.v6[c.i6].Lo)):
		c.i4++
		return a, true
	case has6:
		c.i6++
		return c.s.v6[c.i6-1], true
	}
	return Range{}, false
}

type event struct {
	at   U128
	set  int32
	open bool
}

type events []event

func (h events) Len() int           { return len(h) }
func (h events) Less(i, j int) bool { return h[i].at.less(h[j].at) }
func (h events) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *events) Push(x any)        { *h = append(*h, x.(event)) }
func (h *events) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func insertSorted(s []uint16, v uint16) []uint16 {
	i, found := slices.BinarySearch(s, v)
	if found {
		return s
	}
	return slices.Insert(s, i, v)
}

func removeSorted(s []uint16, v uint16) []uint16 {
	if i, found := slices.BinarySearch(s, v); found {
		return slices.Delete(s, i, i+1)
	}
	return s
}
