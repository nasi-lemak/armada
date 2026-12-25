// Package ws is a small WebSocket (RFC 6455) implementation for Armada's
// own two ends: remote support tunnels between the server, agents and
// armadactl. It carries binary messages, answers pings and closes cleanly.
// It uses WebSocket rather than a bare HTTP upgrade so tunnels pass through
// the reverse proxies that already carry the dashboard (nginx, Caddy,
// Cloudflare) when those allow WebSockets.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Opcodes.
const (
	OpText   = 1
	OpBinary = 2
	opClose  = 8
	opPing   = 9
	opPong   = 10
)

// MaxMessage is the largest message accepted (larger ones close the
// connection). Tunnels send at most 32 KiB at a time.
const MaxMessage = 1 << 20

const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// After sending its close frame a connection reads what the other end still
// sends for this long (and at most this much) before closing the socket.
const (
	closeDrain    = time.Second
	closeDrainMax = 1 << 20
)

// ErrClosed is returned after the connection is closed.
var ErrClosed = errors.New("websocket closed")

// Conn is one WebSocket connection. ReadMessage must be called from one
// goroutine at a time; WriteMessage, Ping and Close may be called from any.
type Conn struct {
	br     *bufio.Reader
	w      io.Writer
	closer io.Closer
	client bool // clients mask what they send
	netc   net.Conn

	wmu       sync.Mutex
	rmu       sync.Mutex // held by ReadMessage, and by the read after a close
	closeOnce sync.Once
	closed    chan struct{}
	// What the other end sent with its close frame.
	closeCode   int
	closeReason string
}

func newConn(rw io.ReadWriteCloser, br *bufio.Reader, client bool) *Conn {
	if br == nil {
		br = bufio.NewReaderSize(rw, 32<<10)
	}
	c := &Conn{br: br, w: rw, closer: rw, client: client, closed: make(chan struct{})}
	if nc, ok := rw.(net.Conn); ok {
		c.netc = nc
	}
	return c
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// IsUpgrade reports whether r asks for a WebSocket.
func IsUpgrade(r *http.Request) bool {
	return headerHas(r.Header, "Connection", "upgrade") && headerHas(r.Header, "Upgrade", "websocket")
}

// Accept completes the handshake for a server handler. On error it has
// already written a response.
func Accept(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || !IsUpgrade(r) || key == "" {
		http.Error(w, "this endpoint needs a WebSocket connection", http.StatusUpgradeRequired)
		return nil, errors.New("not a websocket request")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported WebSocket version", http.StatusUpgradeRequired)
		return nil, errors.New("unsupported websocket version")
	}
	nc, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "this connection can't be upgraded (HTTP/2 or a proxy that doesn't pass WebSockets)", http.StatusInternalServerError)
		return nil, err
	}
	// The server's own timeouts must not cut a long-lived tunnel.
	nc.SetDeadline(time.Time{})
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n"
	if _, err := brw.WriteString(resp); err != nil {
		nc.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return newConn(nc, brw.Reader, false), nil
}

// Dial opens a WebSocket to url ("http(s)://…", upgraded) with header, using
// a copy of base forced to HTTP/1.1 (an upgrade can't go over HTTP/2). A
// refused handshake returns *HandshakeError with the server's status and
// message.
func Dial(ctx context.Context, base *http.Transport, url string, header http.Header) (*Conn, error) {
	var t *http.Transport
	if base == nil {
		t = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		t = base.Clone()
	}
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if t.TLSClientConfig != nil {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
		t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	kb := make([]byte, 16)
	rand.Read(kb)
	key := base64.StdEncoding.EncodeToString(kb)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	resp, err := (&http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &HandshakeError{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return nil, errors.New("websocket: the connection can't be upgraded")
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		rwc.Close()
		return nil, errors.New("websocket: bad Sec-WebSocket-Accept from the server (a proxy in the way?)")
	}
	return newConn(rwc, nil, true), nil
}

// HandshakeError is a refused WebSocket handshake.
type HandshakeError struct {
	Status int
	Body   string
}

func (e *HandshakeError) Error() string {
	msg := e.Body
	// The server's errors are JSON: {"error": "..."}.
	if i := strings.Index(msg, `"error":"`); i >= 0 {
		rest := msg[i+len(`"error":"`):]
		if j := strings.Index(rest, `"`); j >= 0 {
			msg = rest[:j]
		}
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%d: %s", e.Status, msg)
}

// WriteMessage sends one message (OpText or OpBinary).
func (c *Conn) WriteMessage(op int, data []byte) error {
	return c.writeFrame(op, data)
}

// Ping sends a ping; the other end answers on its own.
func (c *Conn) Ping() error { return c.writeFrame(opPing, nil) }

func (c *Conn) writeFrame(op int, data []byte) error {
	select {
	case <-c.closed:
		return ErrClosed
	default:
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeFrameLocked(op, data)
}

func (c *Conn) writeFrameLocked(op int, data []byte) error {
	hdr := make([]byte, 2, 14)
	hdr[0] = 0x80 | byte(op) // FIN
	n := len(data)
	var mask byte
	if c.client {
		mask = 0x80
	}
	switch {
	case n < 126:
		hdr[1] = mask | byte(n)
	case n <= 0xffff:
		hdr[1] = mask | 126
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr[1] = mask | 127
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	payload := data
	if c.client {
		var key [4]byte
		rand.Read(key[:])
		hdr = append(hdr, key[:]...)
		payload = make([]byte, n)
		for i := range data {
			payload[i] = data[i] ^ key[i&3]
		}
	}
	if c.netc != nil {
		// A peer that stops reading must not hold a writer forever.
		c.netc.SetWriteDeadline(time.Now().Add(time.Minute))
	}
	if _, err := c.w.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

// ReadMessage returns the next text or binary message. Pings are answered
// and pongs skipped. After the other end closes it returns io.EOF.
func (c *Conn) ReadMessage() (int, []byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var msg []byte
	op := 0
	for {
		fin, fop, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch fop {
		case opPing:
			c.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			if len(payload) >= 2 {
				c.closeCode = int(binary.BigEndian.Uint16(payload))
				c.closeReason = string(payload[2:])
			}
			c.closeWith(1000, "")
			return 0, nil, io.EOF
		case 0: // continuation
			if op == 0 {
				return 0, nil, c.fail("continuation frame without a message")
			}
		case OpText, OpBinary:
			if op != 0 {
				return 0, nil, c.fail("new message inside a fragmented one")
			}
			op = fop
		default:
			return 0, nil, c.fail(fmt.Sprintf("unknown opcode %d", fop))
		}
		if len(msg)+len(payload) > MaxMessage {
			return 0, nil, c.fail("message too large")
		}
		msg = append(msg, payload...)
		if fin {
			return op, msg, nil
		}
	}
}

func (c *Conn) readFrame() (fin bool, op int, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	if h[0]&0x70 != 0 {
		return false, 0, nil, c.fail("reserved bits set")
	}
	op = int(h[0] & 0x0f)
	masked := h[1]&0x80 != 0
	if masked == c.client {
		// Clients must mask; servers must not.
		return false, 0, nil, c.fail("wrong masking")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= opClose && (n > 125 || !fin) {
		return false, 0, nil, c.fail("bad control frame")
	}
	if n > MaxMessage {
		return false, 0, nil, c.fail("frame too large")
	}
	var key [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, key[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i&3]
		}
	}
	return
}

func (c *Conn) fail(why string) error {
	c.closeWith(1002, why)
	return errors.New("websocket: " + why)
}

// Close sends a close frame with code and reason and closes the connection.
func (c *Conn) Close(code int, reason string) error {
	c.closeWith(code, reason)
	return nil
}

func (c *Conn) closeWith(code int, reason string) {
	c.closeOnce.Do(func() {
		if len(reason) > 120 {
			reason = reason[:120]
		}
		c.wmu.Lock()
		if c.netc != nil {
			c.netc.SetWriteDeadline(time.Now().Add(2 * time.Second))
		}
		c.writeFrameLocked(opClose, append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...))
		c.wmu.Unlock()
		close(c.closed)
		// Closing a socket with unread data in it resets the connection, and
		// the other end can then lose what it hadn't read yet: our close
		// frame (Windows does this). So say we're done writing where we can,
		// and read what is still coming (the other end's close frame, then
		// its end of the connection) for up to a second before closing. The
		// read waits for a ReadMessage under way, which may be the one that
		// got the other end's close frame; the timer ends both.
		if cw, ok := c.netc.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		go func() {
			timer := time.AfterFunc(closeDrain, func() { c.closer.Close() })
			c.rmu.Lock()
			io.Copy(io.Discard, io.LimitReader(c.br, closeDrainMax))
			c.rmu.Unlock()
			timer.Stop()
			c.closer.Close()
		}()
	})
}

// CloseReason is the code and reason the other end closed with, if any.
func (c *Conn) CloseReason() (int, string) { return c.closeCode, c.closeReason }

// Done is closed once the connection is closed.
func (c *Conn) Done() <-chan struct{} { return c.closed }

// RelayChunk is the most Relay reads from the TCP side per message.
const RelayChunk = 32 << 10

// Relay copies between a TCP connection and a WebSocket (binary
// messages) until either side ends, then closes both. It returns the bytes
// that went each way: in from the WebSocket to tcp, out from tcp to it.
func Relay(tcp net.Conn, c *Conn) (in, out int64) {
	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, RelayChunk)
		for {
			n, err := tcp.Read(buf)
			if n > 0 {
				if c.WriteMessage(OpBinary, buf[:n]) != nil {
					break
				}
				atomic.AddInt64(&out, int64(n))
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				break
			}
			if _, err := tcp.Write(msg); err != nil {
				break
			}
			atomic.AddInt64(&in, int64(len(msg)))
		}
		done <- struct{}{}
	}()
	<-done
	tcp.Close()
	c.Close(1000, "")
	<-done
	return atomic.LoadInt64(&in), atomic.LoadInt64(&out)
}
