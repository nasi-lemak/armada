package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/ws"
)

// tunnelPoll is how often a running `armadactl tunnel` checks whether the
// server has closed the tunnel (expired, idle, closed by someone else).
var tunnelPoll = 5 * time.Second

// tunnels: list, close, or open one and serve it on a local port.
//
//	armadactl tunnel list [--device ID]
//	armadactl tunnel close TUNNEL_ID
//	armadactl tunnel DEVICE_ID --to HOST:PORT --reason TEXT [--listen ADDR] [--for 1h]
func (c *cli) tunnels(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		return c.listTunnels(args)
	case "close", "rm":
		if len(args) != 1 {
			return errors.New("usage: armadactl tunnel close TUNNEL_ID")
		}
		var t api.Tunnel
		if err := c.do("DELETE", "/api/v1/tunnels/"+args[0], nil, &t); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(t)
		}
		fmt.Fprintf(c.out, "Closed tunnel %s to %s on %s.\n", t.ID, t.Target, t.DeviceName)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return c.openTunnel(ctx, verb, args)
}

func (c *cli) listTunnels(args []string) error {
	fs := flag.NewFlagSet("tunnel list", flag.ContinueOnError)
	device := fs.String("device", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	path := "/api/v1/tunnels"
	if *device != "" {
		path += "?device_id=" + *device
	}
	var list []api.Tunnel
	if err := c.do("GET", path, nil, &list); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.out, "No tunnels.")
		return nil
	}
	rows := [][]string{}
	for _, t := range list {
		state := t.Status
		switch t.Status {
		case api.TunnelOpen:
			state = fmt.Sprintf("open, %s", plural(t.Connections, "connection"))
		case api.TunnelClosed:
			state = "closed: " + t.Message
		}
		rows = append(rows, []string{t.ID, t.DeviceName, t.Target, t.OpenedBy, ago(t.CreatedAt), state, t.Reason})
	}
	c.table("ID\tDEVICE\tTARGET\tOPENED BY\tCREATED\tSTATE\tREASON", rows)
	return nil
}

// openTunnel asks the server for a tunnel to target on the device, waits
// for the device to connect it, then accepts local connections and carries
// each over its own WebSocket until ctx ends or the server closes the
// tunnel. It closes the tunnel on the way out.
func (c *cli) openTunnel(ctx context.Context, device string, args []string) error {
	fs := flag.NewFlagSet("tunnel", flag.ContinueOnError)
	to := fs.String("to", "", "")
	reason := fs.String("reason", "", "")
	listen := fs.String("listen", "127.0.0.1:0", "")
	ttl := fs.Duration("for", 0, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || strings.HasPrefix(device, "-") {
		return errors.New("usage: armadactl tunnel DEVICE_ID --to HOST:PORT --reason TEXT [--listen ADDR] [--for 1h]")
	}
	if *to == "" {
		return errors.New("--to HOST:PORT is required: the address on the device to reach, e.g. --to 127.0.0.1:22")
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("--reason is required: it goes in the activity log (e.g. --reason \"ticket 4711\")")
	}
	// Listen first: a busy port fails before anything happens on the device.
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listen, err)
	}
	defer l.Close()

	var t api.Tunnel
	req := api.CreateTunnelRequest{Target: *to, Reason: *reason, TTLSeconds: int(ttl.Seconds())}
	if err := c.do("POST", "/api/v1/devices/"+device+"/tunnels", req, &t); err != nil {
		return err
	}
	closeOnExit := true
	defer func() {
		if closeOnExit {
			// Best effort: the server also closes idle and expired tunnels.
			_ = c.do("DELETE", "/api/v1/tunnels/"+t.ID, nil, nil)
			fmt.Fprintf(c.stderr(), "Closed tunnel %s.\n", t.ID)
		}
	}()
	fmt.Fprintf(c.stderr(), "Waiting for %s to connect tunnel %s...\n", t.DeviceName, t.ID)
	for t.Status == api.TunnelWaiting {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
		if err := c.do("GET", "/api/v1/tunnels/"+t.ID, nil, &t); err != nil {
			return err
		}
	}
	if t.Status == api.TunnelClosed {
		closeOnExit = false
		return fmt.Errorf("tunnel not opened: %s", t.Message)
	}
	addr := l.Addr().String()
	fmt.Fprintf(c.out, "Tunnel %s open to %s on %s until %s.\n", t.ID, t.Target, t.DeviceName, t.ExpiresAt.Local().Format("15:04"))
	fmt.Fprintf(c.out, "Connect to %s%s. Ctrl-C closes the tunnel.\n", addr, connectHint(t.Target, addr))

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	poll := tunnelPoll
	var mu sync.Mutex
	ended := "" // why the server closed the tunnel
	go func() {
		// Watch for the server closing the tunnel.
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(poll):
			}
			var cur api.Tunnel
			if err := c.do("GET", "/api/v1/tunnels/"+t.ID, nil, &cur); err != nil {
				continue // the server may be restarting; keep going
			}
			if cur.Status == api.TunnelClosed {
				mu.Lock()
				ended = cur.Message
				mu.Unlock()
				cancel()
				return
			}
		}
	}()
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	url := c.server + "/api/v1/tunnels/" + t.ID + "/connect"
	hdr := http.Header{"Authorization": {"Bearer " + c.token}}
	var n atomic.Int64
	var wg sync.WaitGroup
	for {
		conn, err := l.Accept()
		if err != nil {
			break
		}
		id := n.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			wsc, err := ws.Dial(ctx, nil, url, hdr)
			if err != nil {
				conn.Close()
				var he *ws.HandshakeError
				if errors.As(err, &he) && he.Status == http.StatusGone {
					mu.Lock()
					ended = he.Error()
					mu.Unlock()
					cancel()
					return
				}
				fmt.Fprintf(c.stderr(), "connection %d: %v\n", id, err)
				return
			}
			stopOnEnd := context.AfterFunc(ctx, func() { wsc.Close(1001, "tunnel closed") })
			defer stopOnEnd()
			in, out := ws.Relay(conn, wsc)
			msg := fmt.Sprintf("connection %d from %s ended: %s sent, %s received", id, conn.RemoteAddr(), bytesH(uint64(out)), bytesH(uint64(in)))
			if code, why := wsc.CloseReason(); code >= 4000 && why != "" {
				msg += " (" + why + ")"
			}
			fmt.Fprintln(c.stderr(), msg)
		}()
	}
	cancel()
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if ended != "" {
		closeOnExit = false
		return fmt.Errorf("the server closed the tunnel: %s", ended)
	}
	return nil
}

// connectHint suggests the client command for well-known ports.
func connectHint(target, addr string) string {
	_, port, _ := net.SplitHostPort(target)
	_, local, _ := net.SplitHostPort(addr)
	switch port {
	case "22":
		return fmt.Sprintf(" (e.g. ssh -p %s user@127.0.0.1)", local)
	case "3389":
		return fmt.Sprintf(" (e.g. mstsc /v:127.0.0.1:%s)", local)
	case "5900":
		return fmt.Sprintf(" (a VNC viewer on 127.0.0.1::%s)", local)
	}
	return ""
}
