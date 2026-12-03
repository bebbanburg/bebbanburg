package ratelimit

import (
	"sync"
	"time"
)

// Windows counts requests per key over a sliding period, estimated from
// the current and previous fixed windows as Cloudflare and nginx do.
type Windows struct {
	mu sync.Mutex
	m  map[string]*slide
}

type slide struct {
	period    time.Duration
	idx       int64 // current window number
	cur, prev int
	until     time.Time // mitigation ends
}

// Hit counts one request and reports whether the key is over limit, and
// for how long the caller should ask it to wait. Once over with a timeout,
// the key stays over until the timeout ends, whatever its rate.
func (w *Windows) Hit(key string, limit int, period, timeout time.Duration, now time.Time) (over bool, retry time.Duration) {
	if limit <= 0 || period <= 0 {
		return false, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = map[string]*slide{}
	}
	s := w.m[key]
	if s == nil {
		if len(w.m) >= maxKeys {
			return false, 0
		}
		s = &slide{period: period}
		w.m[key] = s
	}
	if now.Before(s.until) {
		return true, s.until.Sub(now)
	}
	est, into := s.add(period, now)
	if est <= float64(limit) {
		return false, 0
	}
	if timeout > 0 {
		s.until = now.Add(timeout)
		return true, timeout
	}
	return true, period - into
}

func (s *slide) add(period time.Duration, now time.Time) (est float64, into time.Duration) {
	if s.period != period {
		*s = slide{period: period}
	}
	idx := now.UnixNano() / int64(period)
	switch idx - s.idx {
	case 0:
	case 1:
		s.prev, s.cur = s.cur, 0
	default:
		s.prev, s.cur = 0, 0
	}
	s.idx = idx
	s.cur++
	into = time.Duration(now.UnixNano() - idx*int64(period))
	return float64(s.prev)*float64(period-into)/float64(period) + float64(s.cur), into
}

// Add counts one event and returns the sliding count over period.
func (w *Windows) Add(key string, period time.Duration, now time.Time) float64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = map[string]*slide{}
	}
	s := w.m[key]
	if s == nil {
		if len(w.m) >= maxKeys {
			return 0
		}
		s = &slide{period: period}
		w.m[key] = s
	}
	est, _ := s.add(period, now)
	return est
}

func (w *Windows) Sweep(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, s := range w.m {
		if now.UnixNano()/int64(s.period)-s.idx >= 2 && !now.Before(s.until) {
			delete(w.m, k)
		}
	}
}

func (w *Windows) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.m)
}

// Decay is a per-key count that halves every halfLife, for "recent" tallies
// that should fade rather than reset at a window edge.
type Decay struct {
	mu sync.Mutex
	m  map[string]*decaying
}

type decaying struct {
	v  float64
	at time.Time
}

func halve(v float64, dt, halfLife time.Duration) float64 {
	if halfLife <= 0 || dt <= 0 {
		return v
	}
	if dt >= 64*halfLife {
		return 0
	}
	for dt >= halfLife && v > 0 {
		v /= 2
		dt -= halfLife
	}
	// Linear between halvings: close enough, and no math.Pow per request.
	return v * (1 - 0.5*float64(dt)/float64(halfLife))
}

func (d *Decay) Add(key string, n float64, halfLife time.Duration, now time.Time) float64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]*decaying{}
	}
	x := d.m[key]
	if x == nil {
		if len(d.m) >= maxKeys {
			return 0
		}
		x = &decaying{at: now}
		d.m[key] = x
	}
	x.v = halve(x.v, now.Sub(x.at), halfLife) + n
	x.at = now
	return x.v
}

func (d *Decay) Get(key string, halfLife time.Duration, now time.Time) float64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if x := d.m[key]; x != nil {
		return halve(x.v, now.Sub(x.at), halfLife)
	}
	return 0
}

func (d *Decay) Reset(key string) {
	d.mu.Lock()
	delete(d.m, key)
	d.mu.Unlock()
}

func (d *Decay) Sweep(halfLife time.Duration, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, x := range d.m {
		if halve(x.v, now.Sub(x.at), halfLife) < 0.1 {
			delete(d.m, k)
		}
	}
}
