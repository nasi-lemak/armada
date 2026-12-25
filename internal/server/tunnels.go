package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/ws"
)

// Remote support tunnels relay TCP connections from an operator's machine
// (armadactl tunnel) to a host:port a device's agent allows, through the
// server: nothing listens on the device and no inbound port is opened.
//
//   - The server must be started with -tunnels, and the device's agent
//     config must list the target in tunnel_targets: the device owner
//     decides what can be reached, the server can't widen it.
//   - Opening one needs the operator role on the whole fleet and the
//     tunnels permission (like exec: a shell on the device is a vendor
//     power), a recent sign-in, and a reason, recorded in the activity log
//     with who, where, how long and how much was sent.
//   - Only the person who opened it can connect through it, with an API
//     token (not a browser session, so a web page can't use it).
//   - It ends when it expires (1 hour by default, at most 8), after 15
//     minutes without traffic, when closed, or when either end disconnects.
//
// The agent keeps a control WebSocket open for the tunnel; for each
// operator connection the server asks it to dial the target ("dial ID"),
// and the agent opens a data WebSocket for that connection, which the
// server splices to the operator's.

const (
	tunnelDefaultTTL    = time.Hour
	tunnelMaxTTL        = 8 * time.Hour
	tunnelIdle          = 15 * time.Minute
	tunnelConnectWait   = 2 * time.Minute // for the device to pick it up
	tunnelDialWait      = 20 * time.Second
	tunnelPing          = 25 * time.Second
	tunnelKeepClosed    = time.Hour // closed tunnels stay listed this long
	maxTunnelsPerDevice = 2
	maxTunnels          = 200
	maxTunnelConns      = 16
	maxTunnelReason     = 500
)

type tunnelHub struct {
	mu      sync.Mutex
	tunnels map[string]*tunnel
}

type tunnel struct {
	info    api.Tunnel // guarded by the hub's mu
	creator string     // who may connect through it
	ctrl    *ws.Conn
	pending map[string]chan tunnelDial
	conns   map[*ws.Conn]bool // both ends of every relayed connection
	nextID  int
}

// tunnelDial is the agent's answer to "dial": its data connection, or why
// it couldn't connect to the target.
type tunnelDial struct {
	conn *ws.Conn
	err  string
}

func newTunnelHub() *tunnelHub { return &tunnelHub{tunnels: map[string]*tunnel{}} }

func principalKeyOf(p *principal) string {
	if p == nil {
		return "admin"
	}
	if p.user != nil {
		return "user:" + p.user.ID
	}
	return "name:" + p.name
}

// validTunnelTarget checks host:port.
func validTunnelTarget(t string) error {
	host, port, err := net.SplitHostPort(t)
	if err != nil || host == "" || len(t) > 255 {
		return errors.New("target must be host:port, e.g. 127.0.0.1:22")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("target port must be 1-65535")
	}
	return nil
}

func (s *Server) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok || !needDeviceRole(w, r, d, api.RoleOperator) || !notRetired(w, d) {
		return
	}
	if !s.cfg.Tunnels {
		writeError(w, http.StatusForbidden, "remote support tunnels are turned off on this server (start it with -tunnels)")
		return
	}
	var req api.CreateTunnelRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Target, req.Reason = strings.TrimSpace(req.Target), strings.TrimSpace(req.Reason)
	if err := validTunnelTarget(req.Target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Reason == "" || len(req.Reason) > maxTunnelReason {
		writeError(w, http.StatusBadRequest, "reason is required (up to 500 characters); it goes in the activity log")
		return
	}
	ttl := tunnelDefaultTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl < time.Minute || ttl > tunnelMaxTTL {
			writeError(w, http.StatusBadRequest, "ttl_seconds must be between 60 and 28800 (8 hours)")
			return
		}
	}
	switch {
	case d.ParentID != "":
		writeError(w, http.StatusBadRequest, "peripherals run no agent; open the tunnel to their gateway")
		return
	case strings.EqualFold(d.Info.OS, "android"):
		writeError(w, http.StatusBadRequest, "the Android agent doesn't support tunnels")
		return
	}
	p := principalFrom(r.Context())
	if !s.requireStepUp(w, r, "open a remote support tunnel") {
		return
	}

	now := s.now()
	t := &tunnel{creator: principalKeyOf(p), pending: map[string]chan tunnelDial{}, conns: map[*ws.Conn]bool{},
		info: api.Tunnel{ID: newID("tun"), DeviceID: d.ID, DeviceName: d.Name, Target: req.Target, Reason: req.Reason,
			OpenedBy: actorName(p), Status: api.TunnelWaiting, CreatedAt: now, ExpiresAt: now.Add(ttl), LastActivityAt: now}}
	h := s.tunnels
	h.mu.Lock()
	open, perDevice := 0, 0
	for _, x := range h.tunnels {
		if x.info.Status != api.TunnelClosed {
			open++
			if x.info.DeviceID == d.ID {
				perDevice++
			}
		}
	}
	if open >= maxTunnels || perDevice >= maxTunnelsPerDevice {
		h.mu.Unlock()
		writeError(w, http.StatusConflict, fmt.Sprintf("too many open tunnels (at most %d per device and %d in all); close one first", maxTunnelsPerDevice, maxTunnels))
		return
	}
	h.tunnels[t.info.ID] = t // before the device can ask for it
	h.mu.Unlock()

	a, err := s.queueAction(r.Context(), d, api.CreateActionRequest{Type: api.ActionTunnel, Args: []string{t.info.ID, req.Target},
		ExpiresInSeconds: int64(tunnelConnectWait / time.Second)}, "")
	if err != nil {
		h.mu.Lock()
		delete(h.tunnels, t.info.ID)
		h.mu.Unlock()
		s.internalError(w, err)
		return
	}
	h.mu.Lock()
	t.info.ActionID = a.ID
	info := t.info
	h.mu.Unlock()
	s.event(r.Context(), "tunnel.requested", d.ID, "", fmt.Sprintf("%s asked for a remote support tunnel to %s on %s for %s: %s",
		info.OpenedBy, req.Target, d.Name, spanText(ttl), req.Reason))
	s.push.wake(d.ID)
	writeJSON(w, http.StatusCreated, info)
}

func actorName(p *principal) string {
	if p == nil || p.name == "" {
		return "admin"
	}
	return p.name
}

// visibleTunnel finds a tunnel the principal may see (its device is in
// scope).
func (s *Server) visibleTunnel(r *http.Request, id string) (*tunnel, *api.Device, bool) {
	s.tunnels.mu.Lock()
	t := s.tunnels.tunnels[id]
	s.tunnels.mu.Unlock()
	if t == nil {
		return nil, nil, false
	}
	d, err := s.store.GetDevice(r.Context(), t.info.DeviceID)
	if err != nil || !principalFrom(r.Context()).sees(d) {
		return nil, nil, false
	}
	return t, d, true
}

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	dev := r.URL.Query().Get("device_id")
	s.tunnels.mu.Lock()
	var list []api.Tunnel
	for _, t := range s.tunnels.tunnels {
		if dev == "" || t.info.DeviceID == dev {
			list = append(list, t.info)
		}
	}
	s.tunnels.mu.Unlock()
	out := []api.Tunnel{}
	for _, t := range list {
		if d, err := s.store.GetDevice(r.Context(), t.DeviceID); err == nil && p.sees(d) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetTunnel(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.visibleTunnel(r, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	s.tunnels.mu.Lock()
	info := t.info
	s.tunnels.mu.Unlock()
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleCloseTunnel(w http.ResponseWriter, r *http.Request) {
	t, d, ok := s.visibleTunnel(r, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	p := principalFrom(r.Context())
	// Whoever opened it, or an operator on the device, can close it.
	if principalKeyOf(p) != t.creator && !needDeviceRole(w, r, d, api.RoleOperator) {
		return
	}
	s.closeTunnel(r.Context(), t, "closed by "+actorName(p))
	s.tunnels.mu.Lock()
	info := t.info
	s.tunnels.mu.Unlock()
	writeJSON(w, http.StatusOK, info)
}

// closeTunnel ends a tunnel and every connection through it.
func (s *Server) closeTunnel(ctx context.Context, t *tunnel, why string) {
	h := s.tunnels
	h.mu.Lock()
	if t.info.Status == api.TunnelClosed {
		h.mu.Unlock()
		return
	}
	now := s.now()
	wasOpen := t.info.Status == api.TunnelOpen
	t.info.Status, t.info.Message, t.info.ClosedAt = api.TunnelClosed, why, &now
	ctrl, conns := t.ctrl, t.conns
	t.ctrl, t.conns, t.info.Connections = nil, map[*ws.Conn]bool{}, 0
	for id, ch := range t.pending {
		close(ch)
		delete(t.pending, id)
	}
	info := t.info
	h.mu.Unlock()
	if ctrl != nil {
		ctrl.Close(4000, why)
	}
	for c := range conns {
		c.Close(4000, why)
	}
	msg := fmt.Sprintf("remote support tunnel to %s on %s closed (%s)", info.Target, info.DeviceName, why)
	if wasOpen {
		msg += fmt.Sprintf(": open for %s, %s, %s sent to the device and %s back", spanText(now.Sub(*info.OpenedAt)),
			countOf(info.TotalConnections, "connection", "connections"), byteSize(info.BytesToDevice), byteSize(info.BytesFromDevice))
	}
	s.event(context.WithoutCancel(ctx), "tunnel.closed", info.DeviceID, "", msg)
}

func byteSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d bytes", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	case n < 1<<30:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
}

// sweepTunnels ends tunnels the device never picked up, expired ones and
// idle ones, and forgets old closed ones.
func (s *Server) sweepTunnels(ctx context.Context, now time.Time) {
	type ending struct {
		t   *tunnel
		why string
	}
	var end []ending
	h := s.tunnels
	h.mu.Lock()
	for id, t := range h.tunnels {
		i := t.info
		switch {
		case i.Status == api.TunnelClosed:
			if now.Sub(*i.ClosedAt) > tunnelKeepClosed {
				delete(h.tunnels, id)
			}
		case !now.Before(i.ExpiresAt):
			end = append(end, ending{t, "expired"})
		case i.Status == api.TunnelWaiting && now.Sub(i.CreatedAt) > tunnelConnectWait:
			end = append(end, ending{t, "the device didn't connect within " + spanText(tunnelConnectWait) +
				" (is it online, and does its agent config list " + i.Target + " in tunnel_targets?)"})
		case i.Status == api.TunnelOpen && len(t.conns) == 0 && now.Sub(i.LastActivityAt) > tunnelIdle:
			end = append(end, ending{t, "no traffic for " + spanText(tunnelIdle)})
		}
	}
	h.mu.Unlock()
	for _, e := range end {
		s.closeTunnel(ctx, e.t, e.why)
	}
}

// closeAllTunnels runs when the server stops.
func (s *Server) closeAllTunnels() {
	s.tunnels.mu.Lock()
	var all []*tunnel
	for _, t := range s.tunnels.tunnels {
		all = append(all, t)
	}
	s.tunnels.mu.Unlock()
	for _, t := range all {
		s.closeTunnel(context.Background(), t, "the server stopped")
	}
}

// tunnelActionResult closes a tunnel whose action the agent refused or
// failed (target not allowed, nothing listening).
func (s *Server) tunnelActionResult(ctx context.Context, a *api.Action, res api.ActionResult) {
	if res.Status == api.ActionSucceeded || len(a.Args) == 0 {
		return
	}
	s.tunnels.mu.Lock()
	t := s.tunnels.tunnels[a.Args[0]]
	s.tunnels.mu.Unlock()
	if t != nil {
		s.closeTunnel(ctx, t, "the device refused: "+truncate(res.Output, 300))
	}
}

// ---- the agent's side ----

func (s *Server) agentTunnel(w http.ResponseWriter, r *http.Request, dev *api.Device) (*tunnel, bool) {
	s.tunnels.mu.Lock()
	t := s.tunnels.tunnels[r.PathValue("id")]
	s.tunnels.mu.Unlock()
	if t == nil || t.info.DeviceID != dev.ID {
		writeError(w, http.StatusNotFound, "tunnel not found (it may have closed or the server restarted)")
		return nil, false
	}
	return t, true
}

// handleAgentTunnel is the agent's control connection for a tunnel.
func (s *Server) handleAgentTunnel(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	t, ok := s.agentTunnel(w, r, dev)
	if !ok {
		return
	}
	h := s.tunnels
	h.mu.Lock()
	if t.info.Status != api.TunnelWaiting {
		h.mu.Unlock()
		writeError(w, http.StatusConflict, "this tunnel is "+t.info.Status)
		return
	}
	h.mu.Unlock()
	c, err := ws.Accept(w, r)
	if err != nil {
		return
	}
	now := s.now()
	h.mu.Lock()
	if t.info.Status != api.TunnelWaiting { // closed meanwhile
		h.mu.Unlock()
		c.Close(4000, "tunnel closed")
		return
	}
	t.ctrl, t.info.Status, t.info.OpenedAt, t.info.LastActivityAt = c, api.TunnelOpen, &now, now
	info := t.info
	h.mu.Unlock()
	s.event(context.WithoutCancel(r.Context()), "tunnel.opened", dev.ID, "", fmt.Sprintf("%s connected the remote support tunnel to %s for %s",
		dev.Name, info.Target, info.OpenedBy))

	stop := make(chan struct{})
	go func() { // keep proxies from timing out a quiet tunnel
		tk := time.NewTicker(tunnelPing)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if c.Ping() != nil {
					return
				}
			}
		}
	}()
	defer close(stop)
	for {
		op, msg, err := c.ReadMessage()
		if err != nil {
			s.closeTunnel(context.WithoutCancel(r.Context()), t, "the device disconnected")
			return
		}
		// "fail ID reason": the agent couldn't reach the target for one connection.
		if op == ws.OpText && strings.HasPrefix(string(msg), "fail ") {
			id, why, _ := strings.Cut(strings.TrimPrefix(string(msg), "fail "), " ")
			h.mu.Lock()
			if ch := t.pending[id]; ch != nil {
				delete(t.pending, id)
				ch <- tunnelDial{err: truncate(why, 300)}
			}
			h.mu.Unlock()
		}
	}
}

// handleAgentTunnelConn is the agent's data connection for one operator
// connection.
func (s *Server) handleAgentTunnelConn(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	t, ok := s.agentTunnel(w, r, dev)
	if !ok {
		return
	}
	h := s.tunnels
	h.mu.Lock()
	ch := t.pending[r.PathValue("conn")]
	delete(t.pending, r.PathValue("conn"))
	h.mu.Unlock()
	if ch == nil {
		writeError(w, http.StatusNotFound, "no connection is waiting for this")
		return
	}
	c, err := ws.Accept(w, r)
	if err != nil {
		ch <- tunnelDial{err: "the device's connection failed"}
		return
	}
	ch <- tunnelDial{conn: c} // buffered: never blocks
}

// ---- the operator's side ----

// handleTunnelConnect relays one TCP connection from armadactl.
func (s *Server) handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.visibleTunnel(r, r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	p := principalFrom(r.Context())
	if p != nil && p.viaCookie {
		writeError(w, http.StatusForbidden, "connect with an API token (armadactl tunnel), not a browser session")
		return
	}
	if principalKeyOf(p) != t.creator {
		writeError(w, http.StatusForbidden, "only the person who opened this tunnel can connect through it")
		return
	}
	h := s.tunnels
	h.mu.Lock()
	switch {
	case t.info.Status != api.TunnelOpen:
		status, msg := t.info.Status, t.info.Message
		h.mu.Unlock()
		if status == api.TunnelWaiting {
			writeError(w, http.StatusConflict, "the device hasn't connected the tunnel yet")
		} else {
			writeError(w, http.StatusGone, "this tunnel is closed: "+msg)
		}
		return
	case len(t.conns)/2+len(t.pending) >= maxTunnelConns:
		h.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("at most %d connections at a time through one tunnel", maxTunnelConns))
		return
	}
	h.mu.Unlock()

	op, err := ws.Accept(w, r)
	if err != nil {
		return
	}
	h.mu.Lock()
	if t.info.Status != api.TunnelOpen {
		h.mu.Unlock()
		op.Close(4000, "tunnel closed")
		return
	}
	t.nextID++
	id := strconv.Itoa(t.nextID)
	ch := make(chan tunnelDial, 1)
	t.pending[id] = ch
	ctrl := t.ctrl
	h.mu.Unlock()

	var dial tunnelDial
	if ctrl.WriteMessage(ws.OpText, []byte("dial "+id)) != nil {
		dial.err = "the device disconnected"
	} else {
		select {
		case d, ok := <-ch:
			if !ok {
				d.err = "tunnel closed"
			}
			dial = d
		case <-time.After(tunnelDialWait):
			dial.err = "the device didn't answer within " + spanText(tunnelDialWait)
		case <-op.Done():
			dial.err = "cancelled"
		}
	}
	h.mu.Lock()
	delete(t.pending, id)
	ok = dial.conn != nil && t.info.Status == api.TunnelOpen
	if ok {
		t.conns[op], t.conns[dial.conn] = true, true
		t.info.Connections++
		t.info.TotalConnections++
		t.info.LastActivityAt = s.now()
	}
	h.mu.Unlock()
	if !ok {
		if dial.conn != nil {
			dial.conn.Close(4000, "tunnel closed")
		} else {
			// The device's connection may still arrive after we gave up.
			go func() {
				select {
				case d, ok := <-ch:
					if ok && d.conn != nil {
						d.conn.Close(4000, "gave up waiting")
					}
				case <-time.After(tunnelDialWait):
				}
			}()
		}
		if dial.err == "" {
			dial.err = "tunnel closed"
		}
		op.Close(4004, dial.err)
		return
	}
	s.relayTunnel(t, op, dial.conn)
}

// relayTunnel copies messages both ways until either side ends.
func (s *Server) relayTunnel(t *tunnel, op, dev *ws.Conn) {
	h := s.tunnels
	copyMsgs := func(from, to *ws.Conn, toDevice bool) {
		defer func() {
			from.Close(1000, "")
			to.Close(1000, "")
		}()
		for {
			kind, msg, err := from.ReadMessage()
			if err != nil {
				return
			}
			if err := to.WriteMessage(kind, msg); err != nil {
				return
			}
			h.mu.Lock()
			if toDevice {
				t.info.BytesToDevice += int64(len(msg))
			} else {
				t.info.BytesFromDevice += int64(len(msg))
			}
			t.info.LastActivityAt = s.now()
			h.mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyMsgs(op, dev, true) }()
	go func() { defer wg.Done(); copyMsgs(dev, op, false) }()
	wg.Wait()
	h.mu.Lock()
	if t.conns[op] {
		delete(t.conns, op)
		delete(t.conns, dev)
		t.info.Connections--
	}
	h.mu.Unlock()
}

// spanText writes a tunnel's durations: "under a minute", "15 minutes",
// "1 hour 30 minutes".
func spanText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return plural(int(d.Minutes()), "minute")
	}
	s := plural(int(d.Hours()), "hour")
	if m := int(d.Minutes()) % 60; m > 0 {
		s += " " + plural(m, "minute")
	}
	return s
}
