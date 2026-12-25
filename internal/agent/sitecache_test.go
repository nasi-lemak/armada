package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func shaOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeCentral serves files to a site cache as the server does, slowly if
// asked, and counts what it served.
type fakeCentral struct {
	files  map[string][]byte
	delay  time.Duration
	served atomic.Int64
	auth   atomic.Value // last Authorization header
	ts     *httptest.Server
}

func newFakeCentral(t *testing.T, files ...[]byte) *fakeCentral {
	fc := &fakeCentral{files: map[string][]byte{}}
	for _, f := range files {
		fc.files[shaOf(f)] = f
	}
	fc.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fc.auth.Store(r.Header.Get("Authorization"))
		sha := strings.TrimPrefix(r.URL.Path, "/api/v1/agent/cache/artifacts/")
		b, ok := fc.files[sha]
		if !ok {
			http.Error(w, `{"error":"this file was not offered to a device this cache serves"}`, http.StatusForbidden)
			return
		}
		time.Sleep(fc.delay)
		fc.served.Add(1)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	}))
	t.Cleanup(fc.ts.Close)
	return fc
}

func startTestCache(t *testing.T, central string, maxBytes int64) (*siteCache, string) {
	t.Helper()
	c, err := newClient(&Config{ServerURL: central}, func() string { return "dk_cache" })
	if err != nil {
		t.Fatal(err)
	}
	sc := newSiteCache(ArtifactCacheConfig{Listen: "127.0.0.1:0"}, t.TempDir(), c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if maxBytes > 0 {
		sc.max = maxBytes
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	sc.start(ctx, &wg)
	t.Cleanup(func() { cancel(); wg.Wait() })
	if sc.Addr() == "" {
		t.Fatalf("cache didn't start: %v", sc.lastErr.Load())
	}
	return sc, "http://" + sc.Addr()
}

func deviceClient(t *testing.T) *client {
	c, err := newClient(&Config{ServerURL: "http://127.0.0.1:1"}, func() string { return "dk_device" })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Many devices asking at once: one fetch from the server, which takes
// longer than the cache's first wait, so the devices wait on its progress.
func TestSiteCacheFetchesOnce(t *testing.T) {
	file := make([]byte, 3<<20)
	rand.New(rand.NewSource(1)).Read(file)
	fc := newFakeCentral(t, file)
	fc.delay = 3 * time.Second
	sc, url := startTestCache(t, fc.ts.URL, 0)
	u := api.UpdateInstruction{SHA256: shaOf(file), Size: int64(len(file))}

	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := filepath.Join(t.TempDir(), "f")
			if errs[i] = deviceClient(t).fromCache(context.Background(), url, u, dst); errs[i] == nil {
				if got, _ := os.ReadFile(dst); !bytes.Equal(got, file) {
					errs[i] = io.ErrUnexpectedEOF
				}
			}
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	if n := fc.served.Load(); n != 1 {
		t.Fatalf("the server was asked %d times", n)
	}
	if a := fc.auth.Load(); a != "Bearer dk_cache" {
		t.Fatalf("cache's request to the server carried %q", a)
	}
	r := sc.report()
	if r.Fills != 1 || r.Hits != 5 || r.Files != 1 || r.Bytes != int64(len(file)) || r.BytesServed != 5*int64(len(file)) || r.Errors != 0 {
		t.Fatalf("report %+v", r)
	}
	// Resuming a partial download from the cache.
	dst := filepath.Join(t.TempDir(), "f")
	os.WriteFile(dst, file[:1<<20], 0o600)
	if err := deviceClient(t).fromCache(context.Background(), url, u, dst); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, file) {
		t.Fatal("resumed download differs")
	}
}

// The server refuses: devices are told at once (502) and keep being told
// for a while, without asking the server each time.
func TestSiteCacheServerRefuses(t *testing.T) {
	fc := newFakeCentral(t)
	_, url := startTestCache(t, fc.ts.URL, 0)
	u := api.UpdateInstruction{SHA256: strings.Repeat("ab", 32), Size: 10}
	for range 2 {
		err := deviceClient(t).fromCache(context.Background(), url, u, filepath.Join(t.TempDir(), "f"))
		if err == nil || !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "not offered") {
			t.Fatalf("got %v", err)
		}
	}
	resp, err := http.Get(url + "/v1/artifacts/..%2f..%2fetc")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != 400 && resp.StatusCode != 404 {
			t.Fatalf("bad name: %d", resp.StatusCode)
		}
	}
}

// Least recently used files go when the cache is full.
func TestSiteCacheEvicts(t *testing.T) {
	var files [][]byte
	for i := range 3 {
		f := bytes.Repeat([]byte{byte(i + 1)}, 1<<20)
		files = append(files, f)
	}
	fc := newFakeCentral(t, files...)
	sc, url := startTestCache(t, fc.ts.URL, 2<<20+1000)
	for _, f := range files[:2] {
		if err := deviceClient(t).fromCache(context.Background(), url, api.UpdateInstruction{SHA256: shaOf(f), Size: 1 << 20}, filepath.Join(t.TempDir(), "f")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond) // distinct use times
	}
	// Use the first again: the second is now the least recently used.
	deviceClient(t).fromCache(context.Background(), url, api.UpdateInstruction{SHA256: shaOf(files[0]), Size: 1 << 20}, filepath.Join(t.TempDir(), "f"))
	time.Sleep(20 * time.Millisecond)
	if err := deviceClient(t).fromCache(context.Background(), url, api.UpdateInstruction{SHA256: shaOf(files[2]), Size: 1 << 20}, filepath.Join(t.TempDir(), "f")); err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, f := range sc.files() {
		have = append(have, f.name)
	}
	if len(have) != 2 || !contains(have, shaOf(files[0])) || !contains(have, shaOf(files[2])) {
		t.Fatalf("kept %v", have)
	}
}

// A cache that keeps saying "fetching" without progress is given up.
func TestSiteCacheStalls(t *testing.T) {
	old := cacheStall
	cacheStall = 1500 * time.Millisecond
	t.Cleanup(func() { cacheStall = old })
	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.Header().Set("X-Armada-Cache-Progress", "4096")
		http.Error(w, "fetching", http.StatusServiceUnavailable)
	}))
	defer stuck.Close()
	start := time.Now()
	err := deviceClient(t).fromCache(context.Background(), stuck.URL, api.UpdateInstruction{SHA256: strings.Repeat("ab", 32), Size: 10}, filepath.Join(t.TempDir(), "f"))
	if err == nil || !strings.Contains(err.Error(), "no progress") || time.Since(start) > 10*time.Second {
		t.Fatalf("got %v after %s", err, time.Since(start))
	}
}

// Real agents: a site cache, two devices it serves. Each device installs
// from the cache; the server sends the file once. Then the cache is down
// or wrong, and devices fall back to the server.
func TestSiteCacheEndToEnd(t *testing.T) {
	h := newHarness(t)
	var deviceRoute, cacheRoute atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifact"):
			deviceRoute.Add(1)
		case strings.HasPrefix(r.URL.Path, "/api/v1/agent/cache/artifacts/"):
			cacheRoute.Add(1)
		}
		h.srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() { proxy.CloseClientConnections(); proxy.Close() })
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	newAgent := func(cfg *Config) *Agent {
		cfg.ServerURL, cfg.EnrollmentToken, cfg.StateDir = proxy.URL, h.token(), t.TempDir()
		a, err := New(cfg, quiet)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Enroll(context.Background()); err != nil {
			t.Fatal(err)
		}
		return a
	}
	cacheAgent := newAgent(&Config{ArtifactCache: &ArtifactCacheConfig{Listen: "127.0.0.1:0"}})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	cacheAgent.cache.start(ctx, &wg)
	t.Cleanup(func() { cancel(); wg.Wait() })
	if cacheAgent.CacheAddr() == "" {
		t.Fatal("cache not listening")
	}

	appDir := t.TempDir()
	var tills []*Agent
	for i := range 2 {
		a := newAgent(&Config{Packages: map[string]PackageConfig{"app": {
			InstallCommand: []string{"/bin/sh", "-c", `cp "$ARMADA_ARTIFACT" "` + appDir + `/app-` + string(rune('a'+i)) + `"`},
		}}})
		h.admin("PATCH", "/api/v1/devices/"+a.DeviceID(), map[string]any{"set_labels": map[string]string{"role": "till"}}, nil)
		checkIn(t, a)
		tills = append(tills, a)
	}
	h.admin("POST", "/api/v1/artifact-caches", api.ArtifactCacheRequest{Name: "store", DeviceID: cacheAgent.DeviceID(),
		URL: "http://" + cacheAgent.CacheAddr(), Serves: map[string]string{"role": "till"}}, nil)

	v1 := make([]byte, 2<<20)
	rand.New(rand.NewSource(3)).Read(v1)
	rel := h.upload("app", "1.0.0", v1)
	h.admin("POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID,
		Selector: api.Selector{Labels: map[string]string{"role": "till"}}, Strategy: &api.Strategy{Stages: []int{100}}}, nil)
	for _, a := range tills {
		checkIn(t, a) // offered, installed
		checkIn(t, a) // result reported
	}
	for i, a := range tills {
		got, _ := os.ReadFile(filepath.Join(appDir, "app-"+string(rune('a'+i))))
		if !bytes.Equal(got, v1) {
			t.Fatalf("till %d: installed %d bytes", i, len(got))
		}
		if up := latestUpdate(h, a.DeviceID(), "1.0.0"); up.Status != api.UpdateSucceeded ||
			up.Message != "installed 1.0.0 (downloaded from the site cache "+cacheAgent.CacheAddr()+")" {
			t.Fatalf("till %d: %+v", i, up)
		}
	}
	if d, c := deviceRoute.Load(), cacheRoute.Load(); d != 0 || c != 1 {
		t.Fatalf("server sent the file %d times to devices and %d times to the cache", d, c)
	}
	checkIn(t, cacheAgent)
	var list []api.ArtifactCache
	h.admin("GET", "/api/v1/artifact-caches", nil, &list)
	if len(list) != 1 || list[0].Devices != 2 || list[0].Report == nil || list[0].Report.Fills != 1 || list[0].Report.Hits != 2 {
		t.Fatalf("caches: %+v", list)
	}

	// The cache is down: devices download from the server.
	cancel()
	wg.Wait()
	v2 := append(bytes.Clone(v1), "v2"...)
	rel2 := h.upload("app", "2.0.0", v2)
	h.admin("POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel2.ID,
		Selector: api.Selector{Labels: map[string]string{"role": "till"}}, Strategy: &api.Strategy{Stages: []int{100}}}, nil)
	checkIn(t, tills[0])
	checkIn(t, tills[0])
	if got, _ := os.ReadFile(filepath.Join(appDir, "app-a")); !bytes.Equal(got, v2) {
		t.Fatal("till 0 didn't install 2.0.0 from the server")
	}
	if deviceRoute.Load() != 1 {
		t.Fatalf("server downloads: %d", deviceRoute.Load())
	}
	if m := latestUpdate(h, tills[0].DeviceID(), "2.0.0").Message; !strings.Contains(m, "installed 2.0.0") || !strings.Contains(m, "connection refused") ||
		!strings.Contains(m, "site cache "+cacheAgent.CacheAddr()+": ") || strings.Contains(m, "Get \"") ||
		!strings.Contains(m, "downloaded from the server") && !strings.Contains(m, "delta update") {
		t.Fatalf("fallback message: %q", m)
	}

	// A cache that answers with the wrong bytes (and must not see the
	// device's key): the device checks, discards them and uses the server.
	var sawKey atomic.Bool
	liar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawKey.Store(true)
		}
		w.Write(bytes.Repeat([]byte{'x'}, len(v2)))
	}))
	defer liar.Close()
	var caches []api.ArtifactCache
	h.admin("GET", "/api/v1/artifact-caches", nil, &caches)
	h.admin("DELETE", "/api/v1/artifact-caches/"+caches[0].ID, nil, nil)
	h.admin("POST", "/api/v1/artifact-caches", api.ArtifactCacheRequest{Name: "liar", DeviceID: cacheAgent.DeviceID(),
		URL: liar.URL, Serves: map[string]string{"role": "till"}}, nil)
	checkIn(t, tills[1])
	checkIn(t, tills[1])
	if got, _ := os.ReadFile(filepath.Join(appDir, "app-b")); !bytes.Equal(got, v2) {
		t.Fatal("till 1 installed something other than 2.0.0")
	}
	if sawKey.Load() {
		t.Fatal("the device sent its key to the cache")
	}
	if deviceRoute.Load() != 2 {
		t.Fatalf("server downloads: %d", deviceRoute.Load())
	}
	if m := latestUpdate(h, tills[1].DeviceID(), "2.0.0").Message; !strings.Contains(m, "doesn't match the release") {
		t.Fatalf("message after a wrong file: %q", m)
	}
}

func latestUpdate(h *harness, deviceID, version string) api.DeviceUpdate {
	h.t.Helper()
	for _, u := range h.deviceUpdates(deviceID) {
		if u.Version == version {
			return *u
		}
	}
	h.t.Fatalf("no update to %s for %s", version, deviceID)
	return api.DeviceUpdate{}
}
