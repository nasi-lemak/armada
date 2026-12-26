package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// A site cache keeps release files for the devices near it: each file
// crosses the site's internet link once. Files are named by their SHA-256,
// which devices learn only from their own update instructions; devices
// check every file against the release (size, SHA-256, signature), so the
// cache can't change an update, only delay it, and they fall back to the
// server when it fails.
//
// On a miss the cache fetches the file from the server (once, however many
// devices ask) and answers 503 with the progress so far; devices wait while
// it makes progress.

var siteCacheSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// siteCacheFailHold is how long a failed fetch is reported to devices
// before the cache tries again (they fall back to the server meanwhile).
var siteCacheFailHold = time.Minute

type siteCache struct {
	cfg    ArtifactCacheConfig
	dir    string
	max    int64
	client *client
	log    *slog.Logger

	mu      sync.Mutex
	filling map[string]*cacheFill
	failed  map[string]cacheFailure
	addr    string

	hits, fills, errs, served atomic.Int64
	lastErr                   atomic.Value // string
}

type cacheFill struct {
	done chan struct{}
	err  error
}

type cacheFailure struct {
	err string
	at  time.Time
}

func newSiteCache(cfg ArtifactCacheConfig, stateDir string, c *client, log *slog.Logger) *siteCache {
	sc := &siteCache{cfg: cfg, dir: cfg.Dir, max: cfg.MaxSizeMB << 20, client: c, log: log,
		filling: map[string]*cacheFill{}, failed: map[string]cacheFailure{}}
	if sc.dir == "" {
		sc.dir = filepath.Join(stateDir, "cache")
	}
	if sc.max <= 0 {
		sc.max = 20 << 30
	}
	sc.lastErr.Store("")
	return sc
}

// start listens and serves until ctx ends. A failure to listen is logged
// and reported to the server; the agent goes on without the cache.
func (sc *siteCache) start(ctx context.Context, wg *sync.WaitGroup) {
	if err := os.MkdirAll(sc.dir, 0o700); err != nil {
		sc.fail("cache folder: " + err.Error())
		return
	}
	ln, err := net.Listen("tcp", sc.cfg.Listen)
	if err != nil {
		sc.fail("listen: " + err.Error())
		return
	}
	if sc.cfg.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(sc.cfg.TLSCert, sc.cfg.TLSKey)
		if err != nil {
			ln.Close()
			sc.fail("tls: " + err.Error())
			return
		}
		ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	}
	sc.mu.Lock()
	sc.addr = ln.Addr().String()
	sc.mu.Unlock()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/artifacts/{sha256}", func(w http.ResponseWriter, r *http.Request) { sc.serveArtifact(ctx, w, r) })
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(sc.report())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	sc.log.Info("site cache listening", "addr", sc.addr, "dir", sc.dir)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			sc.fail("serve: " + err.Error())
		}
	}()
	go func() {
		defer wg.Done()
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
}

// CacheAddr is where this agent's site cache listens ("" if it runs none,
// or hasn't started).
func (a *Agent) CacheAddr() string {
	if a.cache == nil {
		return ""
	}
	return a.cache.Addr()
}

// Addr is where the cache listens ("" if it doesn't).
func (sc *siteCache) Addr() string {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.addr
}

func (sc *siteCache) fail(msg string) {
	sc.lastErr.Store(msg)
	sc.log.Error("site cache", "err", msg)
}

func (sc *siteCache) serveArtifact(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha256")
	if !siteCacheSHARe.MatchString(sha) {
		http.Error(w, "not a SHA-256", http.StatusBadRequest)
		return
	}
	if sc.serveFile(w, r, sha) {
		return
	}
	f, held := sc.startFill(ctx, sha)
	if held != "" {
		http.Error(w, "the cache could not get this file from the server: "+held, http.StatusBadGateway)
		return
	}
	// Small files arrive at once: wait a moment before telling the device
	// to come back.
	select {
	case <-f.done:
		if f.err == nil && sc.serveFile(w, r, sha) {
			return
		}
		if f.err != nil {
			http.Error(w, "the cache could not get this file from the server: "+f.err.Error(), http.StatusBadGateway)
			return
		}
	case <-time.After(2 * time.Second):
	case <-r.Context().Done():
		return
	}
	var have int64
	if st, err := os.Stat(filepath.Join(sc.dir, sha+".part")); err == nil {
		have = st.Size()
	}
	w.Header().Set("Retry-After", "2")
	w.Header().Set("X-Armada-Cache-Progress", strconv.FormatInt(have, 10))
	http.Error(w, "fetching from the server", http.StatusServiceUnavailable)
}

// serveFile serves a cached file, if there is one.
func (sc *siteCache) serveFile(w http.ResponseWriter, r *http.Request, sha string) bool {
	p := filepath.Join(sc.dir, sha)
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	now := time.Now()
	os.Chtimes(p, now, now) // most recently used: evicted last
	sc.hits.Add(1)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Armada-SHA256", sha)
	http.ServeContent(&servedCounter{ResponseWriter: w, n: &sc.served}, r, "", st.ModTime(), f)
	return true
}

type servedCounter struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (c *servedCounter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// startFill starts fetching sha from the server unless that is under way.
// held is set when a recent fetch failed: devices go to the server until
// it is tried again.
func (sc *siteCache) startFill(ctx context.Context, sha string) (f *cacheFill, held string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if fl, ok := sc.failed[sha]; ok {
		if time.Since(fl.at) < siteCacheFailHold {
			return nil, fl.err
		}
		delete(sc.failed, sha)
	}
	if f := sc.filling[sha]; f != nil {
		return f, ""
	}
	f = &cacheFill{done: make(chan struct{})}
	sc.filling[sha] = f
	go func() {
		err := sc.fetch(ctx, sha)
		sc.mu.Lock()
		delete(sc.filling, sha)
		if err != nil {
			sc.failed[sha] = cacheFailure{err: err.Error(), at: time.Now()}
		}
		sc.mu.Unlock()
		f.err = err
		close(f.done)
	}()
	return f, ""
}

func (sc *siteCache) fetch(ctx context.Context, sha string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	part := filepath.Join(sc.dir, sha+".part")
	err := sc.client.downloadTo(ctx, "/api/v1/agent/cache/artifacts/"+sha, part, 0)
	if err == nil {
		var sum string
		if sum, _, err = fileSHA256(part); err == nil && sum != sha {
			os.Remove(part)
			err = fmt.Errorf("the server sent a file with SHA-256 %s", sum)
		}
	}
	if err == nil {
		err = disk.Rename(part, filepath.Join(sc.dir, sha))
	}
	if err != nil {
		sc.errs.Add(1)
		sc.lastErr.Store(fmt.Sprintf("%s: %v", sha[:12], err))
		sc.log.Warn("site cache could not fetch a file", "sha256", sha, "err", err)
		return err
	}
	sc.fills.Add(1)
	sc.log.Info("site cache fetched a file", "sha256", sha)
	sc.evict(sha)
	return nil
}

type cachedFile struct {
	name string
	size int64
	used time.Time
}

func (sc *siteCache) files() []cachedFile {
	entries, _ := os.ReadDir(sc.dir)
	var out []cachedFile
	for _, e := range entries {
		if !siteCacheSHARe.MatchString(e.Name()) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			out = append(out, cachedFile{e.Name(), info.Size(), info.ModTime()})
		}
	}
	return out
}

// evict removes the least recently used files beyond the size limit,
// never keep (the file just fetched).
func (sc *siteCache) evict(keep string) {
	files := sc.files()
	var total int64
	for _, f := range files {
		total += f.size
	}
	slices.SortFunc(files, func(a, b cachedFile) int { return a.used.Compare(b.used) })
	for _, f := range files {
		if total <= sc.max {
			break
		}
		if f.name == keep {
			continue
		}
		if os.Remove(filepath.Join(sc.dir, f.name)) == nil {
			total -= f.size
			sc.log.Info("site cache evicted a file", "sha256", f.name, "bytes", f.size)
		}
	}
}

func (sc *siteCache) report() *api.CacheReport {
	r := &api.CacheReport{Listen: sc.Addr(), MaxBytes: sc.max, Hits: sc.hits.Load(), Fills: sc.fills.Load(),
		Errors: sc.errs.Load(), BytesServed: sc.served.Load(), LastError: sc.lastErr.Load().(string)}
	for _, f := range sc.files() {
		r.Files++
		r.Bytes += f.size
	}
	return r
}

// Fetching from a site cache (the device side).

// cacheStall is how long a device waits for a cache that makes no progress
// before going to the server.
var cacheStall = 2 * time.Minute

// fromCaches tries the update's site caches in order. It returns a note on
// how the file was fetched, and whether it is in dst (checked).
func (a *Agent) fromCaches(ctx context.Context, u api.UpdateInstruction, dst string) (string, bool) {
	var notes []string
	for i, base := range u.Caches {
		if i == 3 {
			break
		}
		host := base
		if pu, err := url.Parse(base); err == nil && pu.Host != "" {
			host = pu.Host
		}
		err := a.client.fromCache(ctx, base, u, dst)
		if err == nil {
			if sum, size, _ := fileSHA256(dst); size != u.Size || sum != u.SHA256 {
				err = fmt.Errorf("sent a file that doesn't match the release (SHA-256 %.12s…, %d bytes)", sum, size)
			}
		}
		if err == nil {
			a.log.Info("downloaded from the site cache", "cache", base, "package", u.Package, "version", u.Version)
			return "downloaded from the site cache " + host, true
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is in the note already
		}
		// Start over from the server: what the cache sent may be wrong.
		os.Remove(dst)
		a.log.Warn("site cache not used", "cache", base, "package", u.Package, "err", err)
		notes = append(notes, fmt.Sprintf("site cache %s: %v", host, err))
		if ctx.Err() != nil {
			break
		}
	}
	return strings.Join(notes, "; "), false
}

// fromCache downloads an update's file from one site cache, waiting while
// the cache fetches it and makes progress.
func (c *client) fromCache(ctx context.Context, base string, u api.UpdateInstruction, dst string) error {
	target := strings.TrimRight(base, "/") + "/v1/artifacts/" + u.SHA256
	progress, since := int64(-1), time.Now()
	for {
		var have int64
		if st, err := os.Stat(dst); err == nil {
			have = st.Size()
		}
		if have == u.Size {
			return nil
		}
		if have > u.Size {
			os.Remove(dst)
			have = 0
		}
		rctx, cancel := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			return err
		}
		// No device key: the cache doesn't need it, and mustn't see it.
		req.Header.Set("User-Agent", "armada-agent/"+Version)
		if have > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
		}
		resp, err := c.cache.Do(req)
		if err != nil {
			cancel()
			return err
		}
		if resp.StatusCode == http.StatusServiceUnavailable {
			p, _ := strconv.ParseInt(resp.Header.Get("X-Armada-Cache-Progress"), 10, 64)
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			resp.Body.Close()
			cancel()
			if p != progress {
				progress, since = p, time.Now()
			} else if time.Since(since) > cacheStall {
				return fmt.Errorf("made no progress fetching it for %s", cacheStall)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(min(max(wait, 1), 10)) * time.Second):
			}
			continue
		}
		// A transfer that stops for a minute is given up.
		idle := time.AfterFunc(time.Minute, cancel)
		resp.Body = &idleBody{ReadCloser: resp.Body, t: idle, d: time.Minute}
		err = saveBody(resp, dst, have, u.Size)
		idle.Stop()
		resp.Body.Close()
		cancel()
		var he *HTTPError
		if errors.As(err, &he) {
			return fmt.Errorf("answered %d: %s", he.Status, he.Message)
		}
		return err
	}
}

// idleBody restarts a timer on every read; the timer cancels the request.
type idleBody struct {
	io.ReadCloser
	t *time.Timer
	d time.Duration
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.t.Reset(b.d)
	}
	return n, err
}
