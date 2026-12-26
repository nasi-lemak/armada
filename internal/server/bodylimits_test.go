package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// endlessJSON is a JSON string that never ends.
type endlessJSON struct{ started bool }

func (e *endlessJSON) Read(p []byte) (int, error) {
	n := 0
	if !e.started {
		n = copy(p, `{"name":"`)
		e.started = true
	}
	for ; n < len(p); n++ {
		p[n] = 'a'
	}
	return n, nil
}

type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// writeRoutes lists every route that takes a body, from the router's
// source, so a new route is covered without editing this test.
func writeRoutes(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`"((?:POST|PUT|PATCH) /[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	if len(out) < 80 {
		t.Fatalf("found only %d write routes in server.go", len(out))
	}
	return out
}

// largeBodies are the routes allowed more than maxJSONBody, with their
// limit. Anything else reading more is a finding.
func largeBodies(s *Server) map[string]int64 {
	return map[string]int64{
		"POST /api/v1/releases":                     s.cfg.MaxArtifactBytes + 1<<20,
		"POST /api/v1/config-profiles":              4 * maxConfigBytes,
		"POST /api/v1/config-profiles/preview":      4 * maxConfigBytes,
		"PUT /api/v1/config-profiles/{id}":          4 * maxConfigBytes,
		"PUT /api/v1/agent/actions/{id}/attachment": maxAttachment,
		"POST /api/v1/registrations/import":         importMaxBytes,
		"POST /api/v1/sites/report":                 maxSnapshotBytes,
		"POST /api/v1/sites/{id}/import":            maxSnapshotBytes,
		"POST /api/v1/agent/heartbeat":              heartbeatMaxBody,   // package inventories
		"POST /api/v1/vulnerabilities/import":       vulnImportMaxBytes, // OSV zips, streamed to a temp file
	}
}

// TestRequestBodiesAreBounded sends every route that takes a body an
// endless one (plain, as multipart, and a gzip bomb) and checks, on the
// server's side, how much each handler read: no more than its limit, and
// never a server error.
func TestRequestBodiesAreBounded(t *testing.T) {
	e := setupAlerts(t)
	s := e.s
	s.cfg.MaxArtifactBytes = 1 << 20
	var scim api.SCIMToken
	if code := call(t, e.ts, admin, "POST", "/api/v1/scim/tokens", map[string]string{"name": "idp"}, &scim); code != 201 || scim.Token == "" {
		t.Fatalf("scim token: %d", code)
	}

	var mu sync.Mutex
	read := map[string]int64{}
	inner := s.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cb := &countingBody{ReadCloser: r.Body}
		r.Body = cb
		inner.ServeHTTP(w, r)
		mu.Lock()
		read[r.Header.Get("X-Test")] = cb.n.Load()
		mu.Unlock()
	}))
	defer ts.Close()
	client := &http.Client{Timeout: 20 * time.Second}

	// A 512 MB gzip bomb of JSON whitespace, about 500 KB compressed.
	var bomb bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&bomb, gzip.BestCompression)
	zw.Write([]byte(`{"name":`))
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for range 512 {
		zw.Write(chunk)
	}
	zw.Close()

	large := largeBodies(s)
	for _, rt := range writeRoutes(t) {
		_, path := fillPath(rt, e.devID)
		method, _, _ := strings.Cut(rt, " ")
		token := admin
		switch {
		case strings.HasPrefix(path, "/api/v1/agent/"):
			token = e.key
		case strings.HasPrefix(path, "/scim/"):
			token = scim.Token
		}
		limit := int64(maxJSONBody)
		if l, ok := large[rt]; ok {
			limit = l
		}
		for _, kind := range []string{"json", "multipart", "gzip"} {
			var body io.Reader = io.LimitReader(&endlessJSON{}, 64<<20)
			ctype := "application/json"
			switch kind {
			case "multipart":
				ctype = "multipart/form-data; boundary=xyz"
				body = io.MultiReader(strings.NewReader("--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n"), body)
			case "gzip":
				body = bytes.NewReader(bomb.Bytes())
			}
			req, _ := http.NewRequest(method, ts.URL+path, body)
			req.ContentLength = -1 // chunked: the server can't tell the size in advance
			req.Header.Set("Content-Type", ctype)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("X-Test", rt+" "+kind)
			if kind == "gzip" {
				req.Header.Set("Content-Encoding", "gzip")
			}
			started := time.Now()
			resp, err := client.Do(req)
			if err != nil {
				// The server may stop reading and close: that's fine.
				if !strings.Contains(err.Error(), "connection reset") && !strings.Contains(err.Error(), "broken pipe") {
					t.Errorf("%s (%s): %v", rt, kind, err)
				}
				continue
			}
			resp.Body.Close()
			mu.Lock()
			n := read[rt+" "+kind]
			mu.Unlock()
			if resp.StatusCode >= 500 {
				t.Errorf("%s (%s): HTTP %d", rt, kind, resp.StatusCode)
			}
			if n > limit+1 {
				t.Errorf("%s (%s): the handler read %s, more than its limit of %s", rt, kind, mb(n), mb(limit))
			}
			if d := time.Since(started); d > 5*time.Second {
				t.Errorf("%s (%s): took %s", rt, kind, d.Round(time.Millisecond))
			}
		}
	}
	// The limits listed are routes that exist.
	routes := writeRoutes(t)
	for rt := range large {
		if !slices.Contains(routes, rt) {
			t.Errorf("largeBodies lists %s, which isn't a route", rt)
		}
	}
}

func mb(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/(1<<20)) }

// TestUnknownIDsAreNotServerErrors calls every route, as an admin, with IDs
// that don't exist (a word and a number): never a server error.
func TestUnknownIDsAreNotServerErrors(t *testing.T) {
	_, ts := setup(t)
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, m := range regexp.MustCompile(`"((?:GET|POST|PUT|PATCH|DELETE) /api/v1/[^"]*\{[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		if !slices.Contains(routes, m[1]) {
			routes = append(routes, m[1])
		}
	}
	if len(routes) < 70 {
		t.Fatalf("found only %d routes with IDs", len(routes))
	}
	for _, rt := range routes {
		for _, id := range []string{"nonexistent", "987654321", "-1"} {
			method, path := fillPath(rt, id)
			var body any
			if method != "GET" && method != "DELETE" {
				body = map[string]any{}
			}
			if c, b := rawCall(t, ts.URL, admin, method, path, body); c >= 500 {
				t.Errorf("%s with ID %s: %d %s", rt, id, c, b)
			}
		}
	}
	// The inner ID of a nested route, under a parent that exists.
	var h api.EventHook
	if code := call(t, ts, admin, "POST", "/api/v1/event-hooks", api.EventHook{Name: "siem", URL: "https://siem.example/in", Enabled: true}, &h); code != 201 {
		t.Fatalf("create hook: %d", code)
	}
	var p api.ConfigProfile
	if code := call(t, ts, admin, "POST", "/api/v1/config-profiles", api.ConfigProfile{Name: "kiosk", Kind: api.ConfigAndroidApp, Target: "com.example.kiosk", Values: map[string]any{"a": "b"}}, &p); code != 201 {
		t.Fatalf("create profile: %d", code)
	}
	nested := map[string]string{"/api/v1/event-hooks/{id}/": fmt.Sprint(h.ID), "/api/v1/config-profiles/{id}/": fmt.Sprint(p.ID)}
	checked := 0
	for _, rt := range routes {
		for prefix, parent := range nested {
			_, rest, _ := strings.Cut(rt, " ")
			if !strings.HasPrefix(rest, prefix) || strings.Count(rest, "{") < 2 {
				continue
			}
			checked++
			for _, id := range []string{"nonexistent", "987654321", "-1"} {
				method, path, _ := strings.Cut(rt, " ")
				path = strings.Replace(path, "{id}", parent, 1)
				path = pathParam.ReplaceAllString(path, id)
				var body any
				if method != "GET" {
					body = map[string]any{}
				}
				if c, b := rawCall(t, ts.URL, admin, method, path, body); c >= 500 {
					t.Errorf("%s with inner ID %s: %d %s", rt, id, c, b)
				}
			}
		}
	}
	if checked < 5 {
		t.Errorf("checked only %d nested routes", checked)
	}
}

// TestOutboundRedirectsKeepTLS: the server's own requests (webhooks, site
// reports, the revocation list) don't follow a redirect off HTTPS.
func TestOutboundRedirectsKeepTLS(t *testing.T) {
	s, _ := setup(t)
	var reached int
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/x", http.StatusFound))
	defer tlsSrv.Close()
	cl := *s.notifyClient
	cl.Transport = tlsSrv.Client().Transport
	req, _ := http.NewRequest("POST", tlsSrv.URL, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer site-token")
	_, err := cl.Do(req)
	if err == nil || !strings.Contains(err.Error(), "gives up TLS") || reached != 0 {
		t.Errorf("redirect off TLS: %v (plain server reached %d times)", err, reached)
	}
}
