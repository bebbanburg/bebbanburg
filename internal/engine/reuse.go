package engine

import (
	"sync"
	"time"
)

// A solver that captured one real browser's signals sends them unchanged from
// every proxy. Real devices also share signals (same phone model and settings),
// so this counts networks per signal set rather than flagging any repeat.
type reuse struct {
	mu sync.Mutex
	m  map[string]*reuseEntry
}

type reuseEntry struct {
	start    time.Time
	prefixes map[string]struct{}
}

const (
	reuseMaxKeys     = 200000
	reuseMaxPrefixes = 64
)

func (r *reuse) observe(key, prefix string, win time.Duration) int {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*reuseEntry{}
	}
	e := r.m[key]
	if e == nil || now.Sub(e.start) > win {
		if e == nil && len(r.m) >= reuseMaxKeys {
			return 1 // under memory pressure: don't track new keys
		}
		e = &reuseEntry{start: now, prefixes: map[string]struct{}{}}
		r.m[key] = e
	}
	if len(e.prefixes) < reuseMaxPrefixes {
		e.prefixes[prefix] = struct{}{}
	}
	return len(e.prefixes)
}

func (r *reuse) sweep(win time.Duration) {
	cut := time.Now().Add(-win)
	r.mu.Lock()
	for k, e := range r.m {
		if e.start.Before(cut) {
			delete(r.m, k)
		}
	}
	r.mu.Unlock()
}
