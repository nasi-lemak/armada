//go:build !windows

package chaostest

import (
	"bufio"
	"bytes"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// line is a device's connection to the server: an HTTP proxy that goes
// wrong. Which request meets which fault comes from its random source.
type line struct {
	addr   string
	target string
	calm   atomic.Bool

	mu    sync.Mutex
	rng   *rand.Rand
	seen  map[string]int
	total int
}

func newLine(t *testing.T, target string, rng *rand.Rand) *line {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &line{addr: l.Addr().String(), target: target, rng: rng, seen: map[string]int{}}
	s := &http.Server{Handler: ln}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return ln
}

func (l *line) count() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return maps.Clone(l.seen)
}

var faults = []string{"unreachable", "lost reply", "twice", "late copy", "slow", "cut off", "bad gateway", "login page", "logged out", "welcome page"}

// next is the fault for the next request; about 4 in 10 have one.
func (l *line) next() (fault string, pause time.Duration) {
	if l.calm.Load() {
		return "", 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	x, p := l.rng.IntN(100), time.Duration(l.rng.IntN(1500))*time.Millisecond
	if x < 40 {
		fault = faults[x%len(faults)]
		l.seen[fault]++
	}
	return fault, p
}

func (l *line) forward(r *http.Request, body []byte) (*http.Response, []byte, error) {
	req, err := http.NewRequest(r.Method, "http://"+l.target+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header = r.Header.Clone()
	resp, err := (&http.Transport{DisableKeepAlives: true, DisableCompression: true}).RoundTrip(req.WithContext(r.Context()))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

// drop closes the client's connection without an answer.
func drop(w http.ResponseWriter) {
	if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
		c.Close()
	}
}

func (l *line) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	fault, pause := l.next()
	switch fault {
	case "unreachable":
		drop(w)
		return
	case "slow":
		time.Sleep(pause)
	case "bad gateway":
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	case "login page": // the hotel's, or a proxy's
		http.Error(w, "<html>Please sign in to use this network</html>", http.StatusForbidden)
		return
	case "welcome page": // the same, answered with success
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>Welcome! Accept our terms to go online</html>")
		return
	case "logged out":
		w.Header().Set("Proxy-Authenticate", "Basic")
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	case "twice":
		l.forward(r, body)
	}
	resp, b, err := l.forward(r, body)
	if err != nil {
		drop(w)
		return
	}
	switch fault {
	case "lost reply":
		drop(w)
		return
	case "late copy": // a repeat that comes after later requests
		h := r.Clone(r.Context())
		go func() {
			time.Sleep(pause)
			req, _ := http.NewRequest(h.Method, "http://"+l.target+h.URL.RequestURI(), bytes.NewReader(body))
			req.Header = h.Header
			if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		}()
	case "cut off":
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			var buf bytes.Buffer
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			bw := bufio.NewWriter(&buf)
			resp.Write(bw)
			bw.Flush()
			c.Write(buf.Bytes()[:buf.Len()/2])
			c.Close()
		}
		return
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	w.Write(b)
}
