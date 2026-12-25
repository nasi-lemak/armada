package ws

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// echo returns every message it gets and records how the client closed.
func echoServer(t *testing.T, tls bool) (*httptest.Server, chan string) {
	t.Helper()
	closed := make(chan string, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"device key required"}`)
			return
		}
		c, err := Accept(w, r)
		if err != nil {
			return
		}
		for {
			op, msg, err := c.ReadMessage()
			if err != nil {
				code, reason := c.CloseReason()
				closed <- strings.TrimSpace(strings.Join([]string{strconv.Itoa(code), reason, errString(err)}, " "))
				return
			}
			if err := c.WriteMessage(op, msg); err != nil {
				return
			}
		}
	})
	var ts *httptest.Server
	if tls {
		ts = httptest.NewUnstartedServer(h)
		ts.EnableHTTP2 = true // the client must still get HTTP/1.1
		ts.StartTLS()
	} else {
		ts = httptest.NewServer(h)
	}
	t.Cleanup(ts.Close)
	return ts, closed
}

func errString(err error) string {
	if errors.Is(err, io.EOF) {
		return "EOF"
	}
	return err.Error()
}

func dial(t *testing.T, ts *httptest.Server) *Conn {
	t.Helper()
	var tr *http.Transport
	if c := ts.Client(); c != nil {
		tr, _ = c.Transport.(*http.Transport)
	}
	c, err := Dial(context.Background(), tr, ts.URL, http.Header{"Authorization": {"Bearer secret"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEcho(t *testing.T) {
	for _, tls := range []bool{false, true} {
		ts, closed := echoServer(t, tls)
		c := dial(t, ts)
		for _, n := range []int{0, 1, 125, 126, 200, 65535, 65536, 70000} {
			msg := bytes.Repeat([]byte{byte(n)}, n)
			if err := c.WriteMessage(OpBinary, msg); err != nil {
				t.Fatal(err)
			}
			op, got, err := c.ReadMessage()
			if err != nil || op != OpBinary || !bytes.Equal(got, msg) {
				t.Fatalf("tls=%v n=%d: op %d, %d bytes, %v", tls, n, op, len(got), err)
			}
		}
		if err := c.WriteMessage(OpText, []byte("dial c1")); err != nil {
			t.Fatal(err)
		}
		if op, got, _ := c.ReadMessage(); op != OpText || string(got) != "dial c1" {
			t.Fatalf("text: %d %q", op, got)
		}
		if err := c.Ping(); err != nil { // answered by the server's reader
			t.Fatal(err)
		}
		c.Close(4000, "tunnel closed")
		select {
		case got := <-closed:
			if got != "4000 tunnel closed EOF" {
				t.Errorf("server saw %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("server didn't see the close")
		}
		if err := c.WriteMessage(OpBinary, []byte("x")); !errors.Is(err, ErrClosed) {
			t.Errorf("write after close: %v", err)
		}
	}
}

func TestHandshakeRefused(t *testing.T) {
	ts, _ := echoServer(t, false)
	_, err := Dial(context.Background(), nil, ts.URL, nil)
	var he *HandshakeError
	if !errors.As(err, &he) || he.Status != 401 || err.Error() != "401: device key required" {
		t.Fatalf("got %v", err)
	}
	// A plain GET (no upgrade) gets a clear error, not a hang.
	resp, err := http.Get(ts.URL)
	if err == nil {
		resp.Body.Close()
	}
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { Accept(w, r) }))
	defer ok.Close()
	resp, err = http.Get(ok.URL)
	if err != nil || resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("plain GET: %v %v", resp, err)
	}
	resp.Body.Close()
}

// Raw frames from a misbehaving client: fragments are reassembled, and
// unmasked or oversized frames close the connection.
func TestFrames(t *testing.T) {
	got := make(chan string, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r)
		if err != nil {
			return
		}
		// Only the first outcome per connection counts.
		_, msg, err := c.ReadMessage()
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		got <- "message: " + string(msg)
		c.Close(1000, "")
	}))
	defer ts.Close()
	raw := func(frames ...[]byte) string {
		c := dial(t, ts)
		w := c.w
		for _, f := range frames {
			w.Write(f)
		}
		select {
		case s := <-got:
			c.Close(1000, "")
			return s
		case <-time.After(5 * time.Second):
			return "timeout"
		}
	}
	masked := func(first byte, payload string) []byte {
		key := []byte{1, 2, 3, 4}
		b := []byte{first, 0x80 | byte(len(payload))}
		b = append(b, key...)
		for i := range payload {
			b = append(b, payload[i]^key[i&3])
		}
		return b
	}
	if s := raw(masked(0x02, "hel"), masked(0x00, "lo "), masked(0x80, "world")); s != "message: hello world" {
		t.Errorf("fragments: %s", s)
	}
	if s := raw([]byte{0x82, 0x03, 'a', 'b', 'c'}); !strings.Contains(s, "wrong masking") {
		t.Errorf("unmasked: %s", s)
	}
	big := []byte{0x82, 0x80 | 127}
	big = binary.BigEndian.AppendUint64(big, MaxMessage+1)
	if s := raw(append(big, 0, 0, 0, 0)); !strings.Contains(s, "too large") {
		t.Errorf("oversized: %s", s)
	}
}

// The other end gets the close frame even when the closing side hasn't read
// everything it was sent: closing a socket with unread data resets the
// connection, which can make the other end lose the frame.
func TestCloseFrameArrivesWithUnreadData(t *testing.T) {
	for _, tls := range []bool{false, true} {
		got := make(chan string, 1)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := Accept(w, r)
			if err != nil {
				return
			}
			// Send the client more than it will read, then read only after
			// it has closed.
			for i := 0; i < 64; i++ {
				c.WriteMessage(OpBinary, bytes.Repeat([]byte{1}, 4096))
			}
			time.Sleep(200 * time.Millisecond)
			_, _, err = c.ReadMessage()
			code, reason := c.CloseReason()
			got <- strings.TrimSpace(strconv.Itoa(code) + " " + reason + " " + errString(err))
		})
		var ts *httptest.Server
		if tls {
			ts = httptest.NewTLSServer(h)
		} else {
			ts = httptest.NewServer(h)
		}
		c := dial(t, ts)
		time.Sleep(100 * time.Millisecond) // the server's messages are waiting, unread
		c.Close(4000, "tunnel closed")
		select {
		case s := <-got:
			if s != "4000 tunnel closed EOF" {
				t.Errorf("tls=%v: server saw %q", tls, s)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("tls=%v: server didn't see the close", tls)
		}
		ts.Close()
	}
}
