package preview

import (
	"bytes"
	"context"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/ratelimit"
)

const (
	UserAgent  = "Bebbanburg-Preview/1.0"
	maxHead    = 256 << 10
	maxEntries = 4096
	timeout    = 3 * time.Second
	ttl        = time.Hour
	failTTL    = 5 * time.Minute
	// Fetches that miss the cache, per minute, for all URLs: a bot claiming
	// a preview identity can pick any URL, and each new one costs a backend
	// request.
	fetchesPerMin = 30
)

type Result struct {
	Card Card
	// The backend answers this URL with an image: previews fetch og:image
	// with the same user agent, and an image is safe to pass through.
	Image bool
}

type entry struct {
	res     Result
	expires time.Time
}

type call struct {
	done chan struct{}
	res  Result
}

// Cache is ready to use as a zero value.
type Cache struct {
	mu     sync.Mutex
	items  map[string]entry
	flight map[string]*call
	lim    *ratelimit.Limiter
}

// Get fetches r's URL from next without the visitor's cookies or headers,
// once per URL per hour.
func (c *Cache) Get(next http.Handler, r *http.Request) Result {
	key := r.Host + r.URL.RequestURI()
	now := time.Now()
	c.mu.Lock()
	if c.items == nil {
		c.items, c.flight = map[string]entry{}, map[string]*call{}
		c.lim = ratelimit.New(float64(fetchesPerMin)/60, fetchesPerMin)
	}
	if e, ok := c.items[key]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		return e.res
	}
	if cl, ok := c.flight[key]; ok {
		c.mu.Unlock()
		<-cl.done
		return cl.res
	}
	if !c.lim.Allow("fetch") {
		c.mu.Unlock()
		return Result{}
	}
	cl := &call{done: make(chan struct{})}
	c.flight[key] = cl
	c.mu.Unlock()

	res, ok := fetch(next, r.Host, r.URL.RequestURI())
	life := ttl
	if !ok {
		life = failTTL
	}
	c.mu.Lock()
	c.store(key, entry{res: res, expires: now.Add(life)}, now)
	delete(c.flight, key)
	c.mu.Unlock()
	cl.res = res
	close(cl.done)
	return res
}

func (c *Cache) store(key string, e entry, now time.Time) {
	if len(c.items) >= maxEntries {
		for k, old := range c.items {
			if now.After(old.expires) {
				delete(c.items, k)
			}
		}
		for k := range c.items {
			if len(c.items) < maxEntries {
				break
			}
			delete(c.items, k)
		}
	}
	c.items[key] = e
}

func fetch(next http.Handler, host, uri string) (Result, bool) {
	// Not the visitor's context: other requests may be waiting on this fetch.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return Result{}, false
	}
	req.Host = host
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,image/*;q=0.8")
	req.Header.Set("X-Bebbanburg-Action", "preview")
	w := &capture{h: http.Header{}}
	next.ServeHTTP(w, req)
	if w.code != http.StatusOK {
		return Result{}, false
	}
	if enc := w.h.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return Result{}, false
	}
	ct := w.h.Get("Content-Type")
	if ct == "" {
		ct = http.DetectContentType(w.buf)
	}
	mt, _, _ := mime.ParseMediaType(ct)
	switch {
	case strings.HasPrefix(mt, "image/") && mt != "image/svg+xml":
		return Result{Image: true}, true
	case mt == "text/html" || mt == "application/xhtml+xml":
		return Result{Card: Parse(bytes.NewReader(w.buf))}, true
	}
	return Result{}, true
}

// capture keeps the first maxHead bytes and discards the rest without an
// error: a write error would make httputil.ReverseProxy abort and log.
type capture struct {
	h    http.Header
	code int
	buf  []byte
}

func (c *capture) Header() http.Header { return c.h }

func (c *capture) WriteHeader(code int) {
	if c.code == 0 && code >= 200 {
		c.code = code
	}
}

func (c *capture) Write(p []byte) (int, error) {
	if c.code == 0 {
		c.code = http.StatusOK
	}
	if room := maxHead - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}
