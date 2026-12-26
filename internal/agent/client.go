package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// HTTPError is a non-2xx response from the server.
type HTTPError struct {
	Status  int
	Message string
	// Proof is the server's api.ProofHeader: what it wants besides the
	// device key.
	Proof string
	// Server: Armada itself answered. Its errors are JSON; a proxy's, a
	// firewall's or a sign-in page's are not, and say nothing about the
	// request.
	Server bool
}

func (e *HTTPError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Status, e.Message) }

// IsStatus reports whether err is an HTTPError with the given status.
func IsStatus(err error, status int) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == status
}

// refused reports whether the server itself turned this request down for
// what it is: sending it again would get the same answer. A server that is
// busy, in trouble, or refuses the device for now (401, 403) hasn't, and
// neither has something else that answered in its place.
func refused(err error) bool {
	var he *HTTPError
	if !errors.As(err, &he) || !he.Server {
		return false
	}
	switch he.Status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusGone,
		http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// transferError is a download that broke off on the way.
type transferError struct{ err error }

func (e *transferError) Error() string { return e.err.Error() }
func (e *transferError) Unwrap() error { return e.err }

// interrupted reports whether err comes from the way to the server (or its
// being busy or in trouble), so that trying again may go better.
func interrupted(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		return !he.Server || he.Status >= 500 || he.Status == http.StatusTooManyRequests || he.Status == http.StatusRequestTimeout
	}
	var ue *url.Error
	var te *transferError
	return errors.As(err, &te) || errors.As(err, &ue) || errors.Is(err, errNotArmada)
}

// serverSaid reports whether Armada itself answered with status.
func serverSaid(err error, status int) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Server && he.Status == status
}

// errNotArmada: something answered with success in the server's place.
var errNotArmada = errors.New("the answer didn't come from an Armada server: a proxy or a network sign-in page may be in between")

// checkAnswer reads a success nobody needs the content of. It is only the
// server's if it is empty or JSON: a network's sign-in page also answers
// 200, and taking that for the server would lose what was sent.
func checkAnswer(r io.Reader) error {
	b := make([]byte, 512)
	n, err := io.ReadFull(r, b)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	if b := bytes.TrimSpace(b[:n]); len(b) > 0 && b[0] != '{' && b[0] != '[' {
		return errNotArmada
	}
	_, err = io.Copy(io.Discard, r)
	return err
}

type client struct {
	base     string
	key      func() string
	api      *http.Client
	download *http.Client
	// cache fetches from site caches: no redirects, and an answer within
	// 30 seconds (a cache still fetching a file says so at once).
	cache *http.Client
	// tls is the TLS setup the transport started from, kept apart from it:
	// the transport changes its own copy on first use (HTTP/2 setup), so
	// reading that one from another goroutine races.
	tls *tls.Config
	// tr is the transport itself, and prover adds what a hardware-bound
	// device needs to its requests (nil: nothing).
	tr     *http.Transport
	prover *prover
	// gzipBodies: the server said it accepts compressed request bodies.
	// Check-ins are mostly health results that compress to well under
	// half, which matters on metered links.
	gzipBodies atomic.Bool
}

// gzipMinBody is the smallest body worth compressing.
const gzipMinBody = 512

func newClient(cfg *Config, key func() string) (*client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACert != "" {
		pem := cfg.caPEM
		if pem == nil {
			var err error
			if pem, err = os.ReadFile(cfg.CACert); err != nil {
				return nil, fmt.Errorf("read ca_cert: %w", err)
			}
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_cert contains no certificates")
		}
		tlsConf.RootCAs = pool
		tr.TLSClientConfig = tlsConf.Clone()
	}
	cacheTr := tr.Clone()
	cacheTr.ResponseHeaderTimeout = 30 * time.Second
	c := &client{
		base:  cfg.ServerURL,
		tls:   tlsConf,
		tr:    tr,
		key:   key,
		cache: &http.Client{Transport: cacheTr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	proving := &provingTransport{base: tr, c: c}
	c.api = &http.Client{Transport: proving, Timeout: 30 * time.Second, CheckRedirect: redirectPolicy(true)}
	c.download = &http.Client{Transport: proving, CheckRedirect: redirectPolicy(false)} // bounded by context instead
	return c, nil
}

// plain is do with the device key alone: the requests that get a session.
func (c *client) plain(ctx context.Context, method, path string, in, out any) error {
	p := &client{base: c.base, key: c.key, api: &http.Client{Transport: c.tr, Timeout: 30 * time.Second, CheckRedirect: redirectPolicy(true)}}
	return p.do(ctx, method, path, in, out)
}

// maxResponse bounds a JSON response from the server: a damaged or hostile
// server can't make the agent run out of memory.
const maxResponse = 32 << 20

var errResponseTooLarge = fmt.Errorf("the server's response is larger than %d MB", maxResponse>>20)

// decodeResponse decodes at most maxResponse bytes of JSON.
func decodeResponse(r io.Reader, out any) error {
	lr := &io.LimitedReader{R: r, N: maxResponse + 1}
	if err := json.NewDecoder(lr).Decode(out); err != nil {
		if lr.N <= 0 {
			return errResponseTooLarge
		}
		if se := (*json.SyntaxError)(nil); errors.As(err, &se) {
			return fmt.Errorf("%w (%v)", errNotArmada, err)
		}
		return err
	}
	return nil
}

// redirectPolicy follows at most 5 redirects, never from HTTPS to plain
// HTTP (the device key would go in the clear), and for API calls only on
// the same server.
func redirectPolicy(sameHost bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		first := via[0].URL
		if first.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect from %s to %s: it gives up TLS", first.Host, req.URL.Redacted())
		}
		if sameHost && req.URL.Host != first.Host {
			return fmt.Errorf("refusing a redirect from %s to another server (%s)", first.Host, req.URL.Host)
		}
		return nil
	}
}

func (c *client) do(ctx context.Context, method, path string, in, out any) error {
	var raw []byte
	if in != nil {
		var err error
		if raw, err = json.Marshal(in); err != nil {
			return err
		}
	}
	compress := c.gzipBodies.Load() && len(raw) >= gzipMinBody
	resp, err := c.send(ctx, method, path, raw, in != nil, compress)
	if err != nil {
		return err
	}
	if compress && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnsupportedMediaType) {
		// The server took that back (e.g. an older version was restored):
		// send it plain, and keep sending plain until it says otherwise.
		resp.Body.Close()
		c.gzipBodies.Store(false)
		if resp, err = c.send(ctx, method, path, raw, true, false); err != nil {
			return err
		}
	}
	defer resp.Body.Close()
	if strings.Contains(resp.Header.Get("X-Armada-Accept-Encoding"), "gzip") {
		c.gzipBodies.Store(true)
	}
	if resp.StatusCode >= 300 {
		return readHTTPError(resp)
	}
	if out == nil {
		return checkAnswer(resp.Body)
	}
	return decodeResponse(resp.Body, out)
}

func (c *client) send(ctx context.Context, method, path string, raw []byte, isJSON, compress bool) (*http.Response, error) {
	var body io.Reader
	if isJSON {
		if compress {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			zw.Write(raw)
			zw.Close()
			body = &buf
		} else {
			body = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if isJSON {
		req.Header.Set("Content-Type", "application/json")
		if compress {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	if k := c.key(); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	req.Header.Set("User-Agent", "armada-agent/"+Version)
	return c.api.Do(req)
}

// put sends a raw body (e.g. an image) to path.
func (c *client) put(ctx context.Context, path, contentType string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if k := c.key(); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	req.Header.Set("User-Agent", "armada-agent/"+Version)
	resp, err := c.download.Do(req) // no fixed timeout: bounded by ctx
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return readHTTPError(resp)
	}
	return checkAnswer(resp.Body)
}

func readHTTPError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var er api.ErrorResponse
	msg := strings.TrimSpace(string(b))
	server := json.Unmarshal(b, &er) == nil && er.Error != ""
	if server {
		msg = er.Error
	}
	return &HTTPError{Server: server, Status: resp.StatusCode, Message: msg, Proof: resp.Header.Get(api.ProofHeader)}
}

// downloadTo fetches path into dst, resuming a partial download if dst
// already holds a prefix of the file.
func (c *client) downloadTo(ctx context.Context, path, dst string, size int64) error {
	var have int64
	if st, err := os.Stat(dst); err == nil {
		have = st.Size()
	}
	if size > 0 && have == size {
		return nil
	}
	if size > 0 && have > size {
		have = 0
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key())
	req.Header.Set("User-Agent", "armada-agent/"+Version)
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := c.download.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return saveBody(resp, dst, have, size)
}

// saveBody writes a download's response to dst: appended to the have bytes
// already there for a 206, from the start for a 200.
func saveBody(resp *http.Response, dst string, have, size int64) error {
	flags := os.O_WRONLY | os.O_CREATE
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && resp.StatusCode < 300 {
		return errNotArmada // a sign-in page; keep what there is of the file
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
		// Written at offset have, not with O_APPEND: on Windows an
		// append-only file can't be truncated back below.
	case http.StatusOK:
		flags |= os.O_TRUNC
		have = 0
	default:
		return readHTTPError(resp)
	}
	// Never more than the file's size (or, unknown, maxDownload): a
	// damaged or hostile server can't fill the disk.
	limit := int64(maxDownload)
	if size > 0 {
		limit = size - have
	}
	f, err := os.OpenFile(dst, flags, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Seek(have, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, limit+1))
	if pe := (*os.PathError)(nil); err != nil && !errors.As(err, &pe) {
		err = &transferError{err} // reading, not writing the file
	}
	if err == nil && n > limit {
		err = fmt.Errorf("sent more than the %d bytes expected", limit)
		if terr := f.Truncate(have + limit); terr != nil {
			err = fmt.Errorf("%w; and the extra couldn't be cut off: %v", err, terr)
		}
	}
	if err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// maxDownload bounds a download whose size isn't known in advance.
const maxDownload = 4 << 30
