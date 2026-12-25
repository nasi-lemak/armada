package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// syncBuffer is a bytes.Buffer safe for a command writing it while the
// test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestTunnelCommand runs armadactl tunnel against a real server and a real
// agent: a local port reaches a TCP service on the device, several
// connections at once; Ctrl-C closes the tunnel; and a tunnel closed on the
// server ends the command with the reason.
func TestTunnelCommand(t *testing.T) {
	const token = "test-admin-token"
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{token}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.Tunnels = true
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close(); srv.Close() })
	newCLI := func() (*cli, *syncBuffer, *syncBuffer) {
		out, errOut := &syncBuffer{}, &syncBuffer{}
		return &cli{server: ts.URL, token: token, out: out, errOut: errOut}, out, errOut
	}
	admin, _, _ := newCLI()

	// The "SSH server" on the device echoes what it gets.
	svc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	go func() {
		for {
			c, err := svc.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	target := svc.Addr().String()

	var tok api.EnrollmentToken
	if err := admin.do("POST", "/api/v1/tokens", api.CreateTokenRequest{Channel: "stable"}, &tok); err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(&agent.Config{ServerURL: ts.URL, EnrollmentToken: tok.Token, StateDir: t.TempDir(),
		TunnelTargets: []string{target}, Health: agent.HealthConfig{Disabled: true}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, stopAgent := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() { defer close(agentDone); a.Run(actx) }()
	t.Cleanup(func() { stopAgent(); <-agentDone })
	eventually(t, "enrollment", func() bool { return a.DeviceID() != "" })
	dev := a.DeviceID()

	// Refused before anything reaches the server.
	for _, bad := range [][]string{
		{"--reason", "x"}, // no --to
		{"--to", target},  // no reason
		{"--to", target, "--reason", "x", "extra"},
	} {
		c, _, _ := newCLI()
		if err := c.openTunnel(context.Background(), dev, bad); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	var list []api.Tunnel
	admin.do("GET", "/api/v1/tunnels", nil, &list)
	if len(list) != 0 {
		t.Fatalf("invalid commands opened tunnels: %+v", list)
	}

	// Open a tunnel and use it.
	listen := freeAddr(t)
	c, out, errOut := newCLI()
	ctx, interrupt := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.openTunnel(ctx, dev, []string{"--to", target, "--reason", "ticket 4711", "--listen", listen, "--for", "30m"})
	}()
	eventually(t, "the tunnel to open", func() bool { return strings.Contains(out.String(), "Ctrl-C closes the tunnel") })
	if !strings.Contains(out.String(), "Connect to "+listen) || !strings.Contains(errOut.String(), "Waiting for") {
		t.Fatalf("output: %q / %q", out.String(), errOut.String())
	}
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", listen)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			msg := make([]byte, 200_000+i)
			rand.Read(msg)
			go conn.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Errorf("connection %d: %v", i, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("connection %d: data changed in transit", i)
			}
		}()
	}
	wg.Wait()
	admin.do("GET", "/api/v1/tunnels", nil, &list)
	if len(list) != 1 || list[0].Status != api.TunnelOpen || list[0].Reason != "ticket 4711" || list[0].BytesToDevice < 600_000 {
		t.Fatalf("tunnel on the server: %+v", list)
	}
	if ttl := list[0].ExpiresAt.Sub(list[0].CreatedAt); ttl != 30*time.Minute {
		t.Errorf("--for 30m gave %s", ttl)
	}
	eventually(t, "connection summaries", func() bool { return strings.Count(errOut.String(), "ended:") == 3 })

	// tunnel list shows it.
	lc, lout, _ := newCLI()
	if err := lc.run([]string{"tunnel", "list", "--device", dev}); err != nil || !strings.Contains(lout.String(), "ticket 4711") {
		t.Fatalf("list: %v %q", err, lout.String())
	}

	// Ctrl-C closes the tunnel on the server.
	interrupt()
	if err := <-done; err != nil {
		t.Fatalf("after Ctrl-C: %v", err)
	}
	var tun api.Tunnel
	admin.do("GET", "/api/v1/tunnels/"+list[0].ID, nil, &tun)
	if tun.Status != api.TunnelClosed || !strings.Contains(tun.Message, "closed by") {
		t.Fatalf("after Ctrl-C: %+v", tun)
	}
	if _, err := net.Dial("tcp", listen); err == nil {
		t.Fatal("local port still open after Ctrl-C")
	}

	// Closed on the server (here by armadactl tunnel close): the command
	// ends and says why.
	tunnelPoll = 50 * time.Millisecond
	defer func() { tunnelPoll = 5 * time.Second }()
	c, out, _ = newCLI()
	done = make(chan error, 1)
	go func() {
		done <- c.openTunnel(context.Background(), dev, []string{"--to", target, "--reason", "second look", "--listen", freeAddr(t)})
	}()
	eventually(t, "the second tunnel to open", func() bool { return strings.Contains(out.String(), "Ctrl-C closes the tunnel") })
	admin.do("GET", "/api/v1/tunnels?device_id="+dev, nil, &list)
	var id string
	for _, l := range list {
		if l.Status == api.TunnelOpen {
			id = l.ID
		}
	}
	cc, cout, _ := newCLI()
	if err := cc.run([]string{"tunnel", "close", id}); err != nil || !strings.Contains(cout.String(), "Closed tunnel "+id) {
		t.Fatalf("tunnel close: %v %q", err, cout.String())
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "closed by") {
			t.Fatalf("closed on the server: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("command kept running after the server closed the tunnel")
	}

	// A target the device doesn't allow: the command says what the device said.
	c, _, _ = newCLI()
	err = c.openTunnel(context.Background(), dev, []string{"--to", "127.0.0.1:1", "--reason", "x", "--listen", freeAddr(t)})
	if err == nil || !strings.Contains(err.Error(), "tunnel_targets") {
		t.Fatalf("refused target: %v", err)
	}
}
