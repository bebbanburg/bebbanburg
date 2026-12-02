package feeds

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// A bundle is what bebbanburg/intel publishes: every public feed already
// parsed, one gzipped JSON Result per feed, listed in a manifest signed with
// Ed25519. Hashes are of the uncompressed JSON.

const (
	bundleVersion  = 1
	bundleMaxAge   = 72 * time.Hour
	manifestName   = "manifest.json"
	signatureName  = "manifest.json.sig"
	maxBundleBytes = 1 << 30
)

type Manifest struct {
	Version int                   `json:"version"`
	Built   time.Time             `json:"built"`
	Base    string                `json:"base,omitempty"` // where the files are; default beside the manifest
	Feeds   map[string]BundleFeed `json:"feeds"`
	Failed  map[string]string     `json:"failed,omitempty"`
}

type BundleFeed struct {
	File    string    `json:"file"`
	SHA256  string    `json:"sha256"`
	Records int       `json:"records"`
	Fetched time.Time `json:"fetched"`
	Kind    string    `json:"kind"`
	Format  string    `json:"format"`
	URL     string    `json:"url"`
	License string    `json:"license,omitempty"`
}

type Bundle struct {
	Manifest
	fetch *Fetcher

	mu    sync.Mutex
	files map[string][]byte // prefetched, still gzipped
}

func ParseBundleKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("feeds: bundle key must be a base64 Ed25519 public key")
	}
	return b, nil
}

func ParseSigningKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("feeds: signing key must be a base64 Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// OpenBundle reads and verifies the manifest at src, a URL or a directory.
func OpenBundle(ctx context.Context, fetch *Fetcher, src string, key ed25519.PublicKey) (*Bundle, error) {
	src = strings.TrimSuffix(src, "/")
	m, err := readLoc(ctx, fetch, src+"/"+manifestName, false)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	sig, err := readLoc(ctx, fetch, src+"/"+signatureName, false)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, m, raw) {
		return nil, errors.New("manifest signature does not verify")
	}
	b := &Bundle{fetch: fetch}
	if err := json.Unmarshal(m, &b.Manifest); err != nil {
		return nil, err
	}
	if b.Version != bundleVersion {
		return nil, fmt.Errorf("bundle version %d, want %d", b.Version, bundleVersion)
	}
	if b.Base == "" {
		b.Base = src
	}
	return b, nil
}

// Prefetch downloads files in parallel: one by one, each through GitHub's
// redirect, a first install spends most of its time waiting.
func (b *Bundle) Prefetch(ctx context.Context, es []BundleFeed) {
	if !strings.HasPrefix(b.Base, "http") {
		return
	}
	b.mu.Lock()
	if b.files == nil {
		b.files = map[string][]byte{}
	}
	b.mu.Unlock()
	work := make(chan string)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for file := range work {
				got, err := b.fetch.get(ctx, b.url(file), "", "", "", "", false)
				if err == nil {
					b.mu.Lock()
					b.files[file] = got.Body
					b.mu.Unlock()
				}
			}
		}()
	}
	for _, e := range es {
		work <- e.File
	}
	close(work)
	wg.Wait()
}

func (b *Bundle) url(file string) string { return strings.TrimSuffix(b.Base, "/") + "/" + file }

func (b *Bundle) Result(ctx context.Context, e BundleFeed) (Result, error) {
	b.mu.Lock()
	gz, ok := b.files[e.File]
	delete(b.files, e.File)
	b.mu.Unlock()
	var body []byte
	var err error
	if ok {
		body, err = gunzip(gz)
	} else {
		body, err = readLoc(ctx, b.fetch, b.url(e.File), true)
	}
	if err != nil {
		return Result{}, err
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != e.SHA256 {
		return Result{}, fmt.Errorf("%s: hash does not match the manifest", e.File)
	}
	var res Result
	if err := json.Unmarshal(body, &res); err != nil {
		return Result{}, fmt.Errorf("%s: %w", e.File, err)
	}
	return res, nil
}

func readLoc(ctx context.Context, fetch *Fetcher, loc string, gz bool) ([]byte, error) {
	if strings.HasPrefix(loc, "https://") || strings.HasPrefix(loc, "http://") {
		got, err := fetch.Get(ctx, loc, "", "")
		return got.Body, err
	}
	b, err := os.ReadFile(filepath.FromSlash(loc))
	if err != nil || !gz {
		return b, err
	}
	return gunzip(b)
}

func gunzip(b []byte) ([]byte, error) {
	if len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		return b, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, maxBundleBytes))
}

// Exporter writes a bundle into Dir.
type Exporter struct {
	Dir  string
	Key  ed25519.PrivateKey
	Base string
	m    Manifest
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (x *Exporter) Add(f Feed, res Result, fetched time.Time) error {
	if x.m.Feeds == nil {
		x.m.Feeds = map[string]BundleFeed{}
	}
	body, err := json.Marshal(res)
	if err != nil {
		return err
	}
	file := unsafeName.ReplaceAllString(f.Name, "_") + ".json.gz"
	for n, e := range x.m.Feeds {
		if e.File == file && n != f.Name {
			return fmt.Errorf("feeds %s and %s share the file name %s", n, f.Name, file)
		}
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	zw.Write(body)
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(x.Dir, file), gz.Bytes(), 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	x.m.Feeds[f.Name] = BundleFeed{File: file, SHA256: hex.EncodeToString(sum[:]), Records: res.Count(),
		Fetched: fetched.UTC().Truncate(time.Second), Kind: f.Kind, Format: f.Format, URL: f.URL, License: f.License}
	return nil
}

func (x *Exporter) Has(name string) bool { _, ok := x.m.Feeds[name]; return ok }

func (x *Exporter) Len() int { return len(x.m.Feeds) }

// Finish writes the signed manifest and SOURCES.md, the attribution table.
func (x *Exporter) Finish(failed map[string]string) error {
	x.m.Version, x.m.Built, x.m.Base, x.m.Failed = bundleVersion, time.Now().UTC().Truncate(time.Second), x.Base, failed
	m, err := json.MarshalIndent(x.m, "", " ")
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(x.Key, m))
	if err := os.WriteFile(filepath.Join(x.Dir, manifestName), m, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(x.Dir, signatureName), []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(x.Dir, "SOURCES.md"), x.sources(), 0o644)
}

func (x *Exporter) sources() []byte {
	type row struct {
		name string
		BundleFeed
	}
	var rows []row
	total := 0
	for n, e := range x.m.Feeds {
		rows = append(rows, row{n, e})
		total += e.Records
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.name, b.name)) })
	var b strings.Builder
	fmt.Fprintf(&b, "# Sources\n\n%d feeds, %d records, built %s. Every list is public; each keeps its own license.\n\n",
		len(rows), total, x.m.Built.Format(time.RFC3339))
	b.WriteString("| Feed | Kind | Records | License | Source |\n|---|---|---:|---|---|\n")
	for _, r := range rows {
		src := r.URL
		if strings.HasPrefix(src, "http") {
			src = "[" + hostOf(src) + "](" + src + ")"
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s |\n", r.name, r.Kind, r.Records, cmp.Or(r.License, "not stated"), src)
	}
	if len(x.m.Failed) > 0 {
		b.WriteString("\nNot in this build (upstream failed, no earlier copy):\n\n")
		for _, n := range slices.Sorted(maps.Keys(x.m.Failed)) {
			fmt.Fprintf(&b, "- %s: %s\n", n, x.m.Failed[n])
		}
	}
	return []byte(b.String())
}

func hostOf(u string) string {
	u = u[strings.Index(u, "//")+2:]
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	return u
}
