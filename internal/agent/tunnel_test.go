package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/ws"
)

// echoService is the "SSH server" on the device: it echoes what it gets.
func echoService(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func (h *harness) tunnel(id string) api.Tunnel {
	h.t.Helper()
	var tun api.Tunnel
	h.admin("GET", "/api/v1/tunnels/"+id, nil, &tun)
	return tun
}

func (h *harness) connect(id string) (*ws.Conn, error) {
	return ws.Dial(context.Background(), nil, h.ts.URL+"/api/v1/tunnels/"+id+"/connect", http.Header{"Authorization": {"Bearer " + adminToken}})
}

// TestTunnelEndToEnd: a real server and agent; operator connections go
// through the server and the agent to a TCP service on the device and
// back, several at once, and closing the tunnel ends them.
func TestTunnelEndToEnd(t *testing.T) {
	h := startHarness(t, func(c *server.Config) { c.Tunnels = true }) // no shell needed: runs on Windows too
	target := echoService(t)
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), TunnelTargets: []string{target}})
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	dev := devs[0].ID

	var tun api.Tunnel
	h.admin("POST", "/api/v1/devices/"+dev+"/tunnels", api.CreateTunnelRequest{Target: target, Reason: "ticket 4711: kiosk app stuck"}, &tun)
	if tun.Status != api.TunnelWaiting || tun.OpenedBy == "" {
		t.Fatalf("created: %+v", tun)
	}
	if _, err := h.connect(tun.ID); err == nil || !strings.Contains(err.Error(), "hasn't connected the tunnel yet") {
		t.Fatalf("connect before the device: %v", err)
	}
	checkIn(t, a) // picks up the tunnel action
	if got := h.tunnel(tun.ID); got.Status != api.TunnelOpen || got.OpenedAt == nil {
		t.Fatalf("after check-in: %+v", got)
	}

	// Four connections at once, each with its own data both ways.
	var wg sync.WaitGroup
	var sent int64
	errs := make(chan error, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := h.connect(tun.ID)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close(1000, "")
			msg := make([]byte, 100_000+i)
			rand.Read(msg)
			for off := 0; off < len(msg); off += 30_000 {
				if err := c.WriteMessage(ws.OpBinary, msg[off:min(off+30_000, len(msg))]); err != nil {
					errs <- err
					return
				}
			}
			var got []byte
			for len(got) < len(msg) {
				_, b, err := c.ReadMessage()
				if err != nil {
					errs <- fmt.Errorf("connection %d: %v after %d bytes", i, err, len(got))
					return
				}
				got = append(got, b...)
			}
			if !bytes.Equal(got, msg) {
				errs <- fmt.Errorf("connection %d: echo differs", i)
			}
		}()
		sent += int64(100_000 + i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	waitUntil(t, "the connections to end", func() bool { return h.tunnel(tun.ID).Connections == 0 })
	got := h.tunnel(tun.ID)
	if got.TotalConnections != 4 || got.BytesToDevice != sent || got.BytesFromDevice != sent {
		t.Errorf("counters: %d connections, %d bytes to the device and %d back; want 4 and %d", got.TotalConnections, got.BytesToDevice, got.BytesFromDevice, sent)
	}

	// An open connection ends when the tunnel is closed.
	c, err := h.connect(tun.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.WriteMessage(ws.OpBinary, []byte("ping"))
	if _, b, err := c.ReadMessage(); err != nil || string(b) != "ping" {
		t.Fatalf("echo: %q %v", b, err)
	}
	h.admin("DELETE", "/api/v1/tunnels/"+tun.ID, nil, &got)
	if got.Status != api.TunnelClosed || !strings.HasPrefix(got.Message, "closed by ") {
		t.Fatalf("closed: %+v", got)
	}
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("connection still open after the tunnel closed")
	}
	if _, err := h.connect(tun.ID); err == nil || !strings.Contains(err.Error(), "this tunnel is closed") {
		t.Fatalf("connect after close: %v", err)
	}

	// The activity log has who, why, and what went through.
	var evs []api.Event
	h.admin("GET", "/api/v1/events?limit=50", nil, &evs)
	var log []string
	for _, e := range evs {
		if strings.HasPrefix(e.Type, "tunnel.") {
			log = append(log, e.Type+": "+e.Message)
		}
	}
	joined := strings.Join(log, "\n")
	for _, want := range []string{"ticket 4711: kiosk app stuck", "tunnel.opened", "5 connections", "closed by"} {
		if !strings.Contains(joined, want) {
			t.Errorf("activity log lacks %q:\n%s", want, joined)
		}
	}
}

// TestTunnelRefusedByDevice: the agent only connects to tunnel_targets,
// and says so when nothing listens.
func TestTunnelRefusedByDevice(t *testing.T) {
	h := startHarness(t, func(c *server.Config) { c.Tunnels = true }) // no shell needed: runs on Windows too
	target := echoService(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), TunnelTargets: []string{target, closed}})
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	dev := devs[0].ID

	for _, c := range []struct{ target, want string }{
		{"127.0.0.1:1", "the device refused: 127.0.0.1:1 isn't in this device's tunnel_targets"},
		{closed, "the device refused: nothing to connect to at " + closed},
	} {
		var tun api.Tunnel
		h.admin("POST", "/api/v1/devices/"+dev+"/tunnels", api.CreateTunnelRequest{Target: c.target, Reason: "test"}, &tun)
		checkIn(t, a)
		if got := h.tunnel(tun.ID); got.Status != api.TunnelClosed || !strings.HasPrefix(got.Message, c.want) {
			t.Errorf("%s: %s %q", c.target, got.Status, got.Message)
		}
	}

	// No tunnel_targets at all: tunnels are off on the device.
	b := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir()})
	if err := b.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, b)
	var tun api.Tunnel
	h.admin("POST", "/api/v1/devices/"+b.DeviceID()+"/tunnels", api.CreateTunnelRequest{Target: target, Reason: "test"}, &tun)
	checkIn(t, b)
	if got := h.tunnel(tun.ID); got.Status != api.TunnelClosed || !strings.Contains(got.Message, "tunnels are disabled on this device") {
		t.Errorf("no targets: %s %q", got.Status, got.Message)
	}
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
