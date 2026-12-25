package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// endless is a JSON value that never ends.
type endless struct{ started bool }

func (e *endless) Read(p []byte) (int, error) {
	n := 0
	if !e.started {
		n = copy(p, `{"x":"`)
		e.started = true
	}
	for n < len(p) {
		n += copy(p[n:], filler)
	}
	return n, nil
}

var filler = bytes.Repeat([]byte("a"), 32<<10)

// TestServerResponsesAreBounded: a damaged or hostile server can't make
// the agent read without end, fill its disk, or take its key off TLS.
func TestServerResponsesAreBounded(t *testing.T) {
	var out map[string]any
	if err := decodeResponse(&endless{}, &out); !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("endless response: %v", err)
	}
	if err := decodeResponse(strings.NewReader(`{"ok":true}`), &out); err != nil || out["ok"] != true {
		t.Fatalf("small response: %v %v", err, out)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.Copy(w, io.LimitReader(&endless{}, maxResponse+1<<20))
	})
	mux.HandleFunc("/artifact", func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte("x"), 5000)) // more than announced
	})
	mux.HandleFunc("/partial", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=100-" {
			t.Errorf("range %q", r.Header.Get("Range"))
		}
		w.WriteHeader(http.StatusPartialContent)
		w.Write(bytes.Repeat([]byte("y"), 5000))
	})
	plain := httptest.NewServer(mux)
	defer plain.Close()
	c, err := newClient(&Config{ServerURL: plain.URL}, func() string { return "device-key" })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Scanning 32 MB under the race detector on a busy CI runner can take
	// longer than the client's 30s timeout; the bound is what's tested here.
	c.api.Timeout = 5 * time.Minute
	if err := c.do(ctx, "GET", "/api/v1/agent/whoami", nil, &out); !errors.Is(err, errResponseTooLarge) {
		t.Errorf("endless API response: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "artifact")
	if err := c.downloadTo(ctx, "/artifact", dst, 1000); err == nil || !strings.Contains(err.Error(), "more than the 1000 bytes") {
		t.Errorf("oversized download: %v", err)
	}
	if st, _ := os.Stat(dst); st == nil || st.Size() != 1000 {
		t.Errorf("kept %v", st)
	}
	os.WriteFile(dst, make([]byte, 100), 0o600)
	if err := c.downloadTo(ctx, "/partial", dst, 1000); err == nil || !strings.Contains(err.Error(), "more than the 900 bytes") {
		t.Errorf("oversized resumed download: %v", err)
	}
	if st, _ := os.Stat(dst); st == nil || st.Size() != 1000 {
		t.Errorf("kept %v", st)
	}

	// Redirects: never off TLS, and API calls only to the same server.
	var sawKey []string
	plainMux := http.NewServeMux()
	plainMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sawKey = append(sawKey, r.Header.Get("Authorization"))
		w.Write([]byte(`{}`))
	})
	other := httptest.NewServer(plainMux)
	defer other.Close()
	loops := 0
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/whoami": // to plain HTTP
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
		case "/api/v1/agent/same":
			http.Redirect(w, r, "/api/v1/agent/landing", http.StatusFound)
		case "/api/v1/agent/landing":
			w.Write([]byte(`{"ok":true}`))
		case "/download":
			http.Redirect(w, r, other.URL+"/file", http.StatusFound)
		case "/api/v1/agent/loop":
			loops++
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		}
	}))
	defer tlsSrv.Close()
	c, _ = newClient(&Config{ServerURL: tlsSrv.URL}, func() string { return "device-key" })
	tr := tlsSrv.Client().Transport.(*http.Transport).Clone()
	c.api.Transport, c.download.Transport = tr, tr
	if err := c.do(ctx, "GET", "/api/v1/agent/whoami", nil, &out); err == nil || !strings.Contains(err.Error(), "gives up TLS") {
		t.Errorf("redirect off TLS: %v", err)
	}
	if err := c.downloadTo(ctx, "/download", filepath.Join(t.TempDir(), "f"), 10); err == nil || !strings.Contains(err.Error(), "gives up TLS") {
		t.Errorf("download redirect off TLS: %v", err)
	}
	if len(sawKey) != 0 {
		t.Errorf("the plain-HTTP server was reached: %q", sawKey)
	}
	out = nil
	if err := c.do(ctx, "GET", "/api/v1/agent/same", nil, &out); err != nil || out["ok"] != true {
		t.Errorf("same-server redirect: %v %v", err, out)
	}
	if err := c.do(ctx, "GET", "/api/v1/agent/loop", nil, &out); err == nil || !strings.Contains(err.Error(), "too many redirects") || loops > 5 {
		t.Errorf("redirect loop: %v after %d requests", err, loops)
	}
	// Cross-server API redirect, both plain.
	jump := httptest.NewServer(http.RedirectHandler(other.URL+"/x", http.StatusFound))
	defer jump.Close()
	c, _ = newClient(&Config{ServerURL: jump.URL}, func() string { return "device-key" })
	if err := c.do(ctx, "GET", "/api/v1/agent/whoami", nil, &out); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Errorf("cross-server redirect: %v", err)
	}
}
