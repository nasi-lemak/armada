package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/ws"
)

// Remote support tunnels: the server asks (a "tunnel" action) for a
// tunnel to one of tunnel_targets; the agent keeps a control WebSocket to
// the server for it and, for each connection the operator makes, dials the
// target and relays it over a data WebSocket. Everything is outbound from
// the device; the agent connects nowhere it isn't configured to.

const (
	maxAgentTunnelConns = 16
	tunnelTargetDial    = 10 * time.Second
)

// tunnelAllowed reports whether target is in tunnel_targets.
func (a *Agent) tunnelAllowed(target string) bool {
	for _, t := range a.cfg.TunnelTargets {
		if strings.EqualFold(t, target) {
			return true
		}
	}
	return false
}

// wsTransport is a fresh transport with the agent's TLS settings (the API
// transport's own copy can't be read safely from another goroutine).
func (c *client) wsTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = c.tls.Clone()
	return tr
}

func (c *client) dialWS(ctx context.Context, path string) (*ws.Conn, error) {
	h := http.Header{"Authorization": {"Bearer " + c.key()}}
	if s, err := c.prover.proof(ctx, ""); err != nil {
		return nil, err
	} else if s != "" {
		h.Set(api.SessionHeader, s)
	}
	return ws.Dial(ctx, c.wsTransport(), c.base+path, h)
}

// openTunnel runs the tunnel action: it returns once the control
// connection is up (or failed); the tunnel then runs until the server
// closes it.
func (a *Agent) openTunnel(ctx context.Context, args []string) (status, out string) {
	if len(args) != 2 {
		return api.ActionRejected, "a tunnel action needs the tunnel ID and target"
	}
	id, target := args[0], args[1]
	if len(a.cfg.TunnelTargets) == 0 {
		return api.ActionRejected, "tunnels are disabled on this device (no tunnel_targets in the agent config)"
	}
	if !a.tunnelAllowed(target) {
		return api.ActionRejected, fmt.Sprintf("%s isn't in this device's tunnel_targets (%s)", target, strings.Join(a.cfg.TunnelTargets, ", "))
	}
	// Say so now if nothing is listening, rather than on every connection.
	if c, err := net.DialTimeout("tcp", target, tunnelTargetDial); err != nil {
		return api.ActionFailed, "nothing to connect to at " + target + ": " + err.Error()
	} else {
		c.Close()
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctrl, err := a.client.dialWS(cctx, "/api/v1/agent/tunnels/"+id)
	if err != nil {
		return api.ActionFailed, "could not connect the tunnel to the server: " + err.Error()
	}
	a.log.Info("remote support tunnel open", "tunnel", id, "target", target)
	go a.serveTunnel(context.WithoutCancel(ctx), id, target, ctrl)
	return api.ActionSucceeded, "tunnel to " + target + " connected"
}

// serveTunnel answers the server's "dial" requests until it closes the
// control connection.
func (a *Agent) serveTunnel(ctx context.Context, id, target string, ctrl *ws.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	conns := map[io.Closer]bool{}
	defer func() {
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	sem := make(chan struct{}, maxAgentTunnelConns)
	for {
		op, msg, err := ctrl.ReadMessage()
		if err != nil {
			code, why := ctrl.CloseReason()
			a.log.Info("remote support tunnel closed", "tunnel", id, "code", code, "reason", why)
			return
		}
		connID, ok := strings.CutPrefix(string(msg), "dial ")
		if op != ws.OpText || !ok || connID == "" {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			ctrl.WriteMessage(ws.OpText, []byte("fail "+connID+" too many connections through this tunnel"))
			continue
		}
		go func() {
			defer func() { <-sem }()
			tcp, err := net.DialTimeout("tcp", target, tunnelTargetDial)
			if err != nil {
				ctrl.WriteMessage(ws.OpText, []byte("fail "+connID+" "+err.Error()))
				return
			}
			dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
			data, err := a.client.dialWS(dctx, "/api/v1/agent/tunnels/"+id+"/conns/"+connID)
			dcancel()
			if err != nil {
				tcp.Close()
				a.log.Warn("tunnel connection to the server failed", "tunnel", id, "err", err)
				return
			}
			mu.Lock()
			conns[tcp] = true
			mu.Unlock()
			ws.Relay(tcp, data)
			mu.Lock()
			delete(conns, tcp)
			mu.Unlock()
		}()
	}
}
