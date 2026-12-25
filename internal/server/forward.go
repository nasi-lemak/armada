package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/eventchain"
)

// Syslog forwarding sends every activity-log event, in order, to a syslog
// collector (a SIEM) as RFC 5424 messages over TCP, with TLS (RFC 5425) or
// without, framed by octet counting. The message is the event as JSON,
// hash included, so the collector holds a copy of the chain; checkpoints
// are events too. The last event sent is kept in the database: after a
// restart or a lost connection, sending resumes from there, so an event can
// arrive twice (drop repeats by "id") but isn't skipped, except that TCP
// can't confirm that the last messages written before a connection broke
// reached the collector. Event webhooks, which the receiver acknowledges,
// don't have that gap.

const (
	forwarderSyslog = "syslog"
	forwardBatch    = 500
	forwardTimeout  = 30 * time.Second
	forwardMaxWait  = 5 * time.Minute
	syslogFacility  = 13 // log audit
)

// SyslogConfig configures syslog forwarding.
type SyslogConfig struct {
	// URL is tls://host:port (RFC 5425, usually port 6514) or tcp://host:port.
	URL string
	// CA is a PEM file of CA certificates for the collector, instead of the
	// system's.
	CA string
	// Hostname is the HOSTNAME field (default: this machine's name).
	Hostname string
}

type forwardState struct {
	q        outboxState
	network  string // "tls" or "tcp"
	addr     string
	tls      *tls.Config
	hostname string

	// Only the outbox loop touches these (stopForwarder waits for it).
	conn    net.Conn
	nextTry time.Time
	wait    time.Duration

	statusMu sync.Mutex // lastErr, read by metrics and the setup check
	lastErr  string

	sent   atomic.Int64
	errors atomic.Int64
}

func (s *Server) startForwarder() error {
	c := s.cfg.Syslog
	if c.URL == "" {
		return nil
	}
	f := &s.forward
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "tls" && u.Scheme != "tcp") || u.Host == "" || u.Port() == "" || u.Path != "" {
		return fmt.Errorf("-audit-syslog must be tls://host:port or tcp://host:port, not %q", c.URL)
	}
	f.network, f.addr = u.Scheme, u.Host
	if u.Scheme == "tls" {
		f.tls = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if c.CA != "" {
			pem, err := os.ReadFile(c.CA)
			if err != nil {
				return fmt.Errorf("-audit-syslog-ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return fmt.Errorf("-audit-syslog-ca: no certificates in %s", c.CA)
			}
			f.tls.RootCAs = pool
		}
	} else if c.CA != "" {
		return errors.New("-audit-syslog-ca needs a tls:// collector")
	}
	f.hostname = syslogHostname(c.Hostname)
	f.q.start(s.forwardTick)
	return nil
}

func (s *Server) stopForwarder() {
	f := &s.forward
	f.q.shutdown()
	if f.conn != nil {
		f.conn.Close()
		f.conn = nil
	}
}

func (s *Server) wakeForward() {
	if s.forward.q.wake != nil {
		s.forward.q.poke()
	}
}

// syslogHostname makes a HOSTNAME field: printable ASCII, no spaces.
func syslogHostname(h string) string {
	if h == "" {
		h, _ = os.Hostname()
	}
	h = strings.Map(func(r rune) rune {
		if r > 32 && r < 127 {
			return r
		}
		return -1
	}, h)
	if len(h) > 255 {
		h = h[:255]
	}
	if h == "" {
		return "-"
	}
	return h
}

// syslogMessage formats one event as an RFC 5424 message.
func syslogMessage(hostname string, e *eventchain.Event) []byte {
	sev := 5 // notice
	switch e.Type {
	case "activity_log.broken", "device.identity_suspect", "device.hardware_key_refused":
		sev = 4 // warning
	}
	msgid := e.Type
	if len(msgid) > 32 {
		msgid = msgid[:32]
	}
	if msgid == "" {
		msgid = "-"
	}
	body, _ := json.Marshal(e)
	return fmt.Appendf(nil, "<%d>1 %s %s armada - %s - %s", syslogFacility*8+sev, e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), hostname, msgid, body)
}

// alive reports whether a connection is still open: collectors don't send
// anything, so a read that times out means it is, and one that returns
// means the collector closed it (writing would seem to succeed and be lost).
func alive(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var b [1]byte
	_, err := c.Read(b[:])
	c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (s *Server) forwardDial(ctx context.Context) (net.Conn, error) {
	f := &s.forward
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: time.Minute}
	if f.network == "tls" {
		return (&tls.Dialer{NetDialer: d, Config: f.tls}).DialContext(ctx, "tcp", f.addr)
	}
	return d.DialContext(ctx, "tcp", f.addr)
}

// forwardTick sends the events the collector hasn't had.
func (s *Server) forwardTick() {
	f := &s.forward
	if time.Now().Before(f.nextTry) {
		return
	}
	ctx := f.q.ctx
	fail := func(err error) {
		if ctx.Err() != nil {
			return
		}
		if f.conn != nil {
			f.conn.Close()
			f.conn = nil
		}
		f.errors.Add(1)
		f.wait = min(max(2*f.wait, time.Second), forwardMaxWait)
		f.nextTry = time.Now().Add(f.wait)
		f.statusMu.Lock()
		defer f.statusMu.Unlock()
		if msg := err.Error(); msg != f.lastErr {
			s.log.Error("forwarding events to syslog failed; retrying", "collector", f.addr, "err", err)
			f.lastErr = msg
		}
	}
	pos, err := s.store.ForwarderPosition(ctx, forwarderSyslog)
	if err != nil {
		fail(err)
		return
	}
	for ctx.Err() == nil {
		evs, err := s.store.ChainEvents(ctx, pos, forwardBatch)
		if err != nil {
			fail(err)
			return
		}
		if len(evs) == 0 {
			break
		}
		if f.conn != nil && !alive(f.conn) {
			f.conn.Close()
			f.conn = nil
		}
		if f.conn == nil {
			if f.conn, err = s.forwardDial(ctx); err != nil {
				fail(err)
				return
			}
		}
		var buf bytes.Buffer
		for i := range evs {
			m := syslogMessage(f.hostname, &evs[i])
			buf.WriteString(strconv.Itoa(len(m)))
			buf.WriteByte(' ')
			buf.Write(m)
		}
		f.conn.SetWriteDeadline(time.Now().Add(forwardTimeout))
		if _, err := f.conn.Write(buf.Bytes()); err != nil {
			fail(err)
			return
		}
		pos = evs[len(evs)-1].ID
		// Written: record it even if the server is stopping, or the batch
		// is sent again after the restart.
		if err := s.store.SetForwarderPosition(context.WithoutCancel(ctx), forwarderSyslog, pos); err != nil {
			fail(err)
			return
		}
		f.sent.Add(int64(len(evs)))
	}
	if ctx.Err() != nil {
		return
	}
	f.wait = 0
	f.statusMu.Lock()
	if f.lastErr != "" {
		s.log.Info("forwarding events to syslog again", "collector", f.addr)
	}
	f.lastErr = ""
	f.statusMu.Unlock()
}

// forwardStatus reports the forwarder's last error, if any.
func (s *Server) forwardStatus() (on bool, lastErr string) {
	f := &s.forward
	if f.network == "" {
		return false, ""
	}
	f.statusMu.Lock()
	defer f.statusMu.Unlock()
	return true, f.lastErr
}
