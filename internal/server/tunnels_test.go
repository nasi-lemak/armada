package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/ws"
)

type tunnelRig struct {
	t      *testing.T
	s      *Server
	ts     *httptest.Server
	clock  time.Time
	dev    string
	devKey string
}

func newTunnelRig(t *testing.T, on bool) *tunnelRig {
	s, ts := setupWith(t, func(c *Config) { c.Tunnels = on })
	r := &tunnelRig{t: t, s: s, ts: ts, clock: time.Now().UTC()}
	s.now = func() time.Time { return r.clock }
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "kiosk-1", Info: api.DeviceInfo{OS: "linux"}}, &er)
	r.dev, r.devKey = er.DeviceID, er.DeviceKey
	return r
}

func (r *tunnelRig) user(email string, grants ...api.Grant) string {
	r.t.Helper()
	if c := call(r.t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: email, Password: "tunnel-password-1", Grants: grants}, nil); c != 201 {
		r.t.Fatalf("create %s: %d", email, c)
	}
	var lr api.LoginResponse
	call(r.t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "tunnel-password-1"}, &lr)
	return lr.Token
}

func (r *tunnelRig) open(tok string, req api.CreateTunnelRequest) (int, api.Tunnel, string) {
	r.t.Helper()
	var out struct {
		api.Tunnel
		Error string `json:"error"`
	}
	c := callAny(r.t, r.ts, tok, "POST", "/api/v1/devices/"+r.dev+"/tunnels", req, &out)
	return c, out.Tunnel, out.Error
}

// agent connects the device's control connection, as the agent would.
func (r *tunnelRig) agent(id, key string) (*ws.Conn, error) {
	return ws.Dial(context.Background(), nil, r.ts.URL+"/api/v1/agent/tunnels/"+id, http.Header{"Authorization": {"Bearer " + key}})
}

func (r *tunnelRig) connect(id, tok string, hdr http.Header) (*ws.Conn, error) {
	if hdr == nil {
		hdr = http.Header{}
	}
	if tok != "" {
		hdr.Set("Authorization", "Bearer "+tok)
	}
	return ws.Dial(context.Background(), nil, r.ts.URL+"/api/v1/tunnels/"+id+"/connect", hdr)
}

func (r *tunnelRig) get(id string) api.Tunnel {
	var t api.Tunnel
	call(r.t, r.ts, admin, "GET", "/api/v1/tunnels/"+id, nil, &t)
	return t
}

func TestTunnelsOffByDefault(t *testing.T) {
	r := newTunnelRig(t, false)
	if c, _, msg := r.open(admin, api.CreateTunnelRequest{Target: "127.0.0.1:22", Reason: "x"}); c != 403 || !strings.Contains(msg, "start it with -tunnels") {
		t.Fatalf("%d %s", c, msg)
	}
	var me api.Me
	call(t, r.ts, admin, "GET", "/api/v1/me", nil, &me)
	if me.Features.Tunnels {
		t.Error("features say tunnels are on")
	}
}

func TestTunnelAccess(t *testing.T) {
	r := newTunnelRig(t, true)
	acme := api.Selector{Labels: map[string]string{"customer": "acme"}}
	viewer := r.user("viewer@vendor.com", api.Grant{Role: api.RoleViewer})
	support := r.user("support@vendor.com", api.Grant{Role: api.RoleSupport})
	acmeOp := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acme})
	noPerm := r.user("deployer@vendor.com", api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermActions, api.PermDeploy}})
	ana := r.user("ana@vendor.com", api.Grant{Role: api.RoleOperator})
	bob := r.user("bob@vendor.com", api.Grant{Role: api.RoleOperator})
	ok := api.CreateTunnelRequest{Target: "127.0.0.1:22", Reason: "ticket 12"}

	for _, c := range []struct {
		name, tok string
		req       api.CreateTunnelRequest
		code      int
		msg       string
	}{
		{"viewer", viewer, ok, 403, ""},
		{"support", support, ok, 403, ""},
		{"customer's own operator", acmeOp, ok, 403, ""},
		{"operator without the tunnels permission", noPerm, ok, 403, "tunnels permission"},
		{"no reason", ana, api.CreateTunnelRequest{Target: "127.0.0.1:22"}, 400, "reason is required"},
		{"not host:port", ana, api.CreateTunnelRequest{Target: "ssh", Reason: "x"}, 400, "host:port"},
		{"bad port", ana, api.CreateTunnelRequest{Target: "127.0.0.1:70000", Reason: "x"}, 400, "1-65535"},
		{"too long", ana, api.CreateTunnelRequest{Target: "127.0.0.1:22", Reason: "x", TTLSeconds: 9 * 3600}, 400, "8 hours"},
	} {
		code, _, msg := r.open(c.tok, c.req)
		if code != c.code || !strings.Contains(msg, c.msg) {
			t.Errorf("%s: %d %q", c.name, code, msg)
		}
	}

	code, tun, msg := r.open(ana, ok)
	if code != 201 || tun.Status != api.TunnelWaiting || tun.OpenedBy != "ana@vendor.com" || tun.ActionID == "" {
		t.Fatalf("ana opens: %d %s %+v", code, msg, tun)
	}
	var acts []api.Action
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.dev+"/actions", nil, &acts)
	if len(acts) != 1 || acts[0].Type != api.ActionTunnel || strings.Join(acts[0].Args, " ") != tun.ID+" 127.0.0.1:22" || acts[0].ExpiresAt == nil {
		t.Fatalf("queued action: %+v", acts)
	}
	// The action can't be sent through the generic actions endpoint.
	if c := callAny(t, r.ts, admin, "POST", "/api/v1/devices/"+r.dev+"/actions", api.CreateActionRequest{Type: api.ActionTunnel, Args: []string{"x", "y"}}, nil); c != 400 {
		t.Errorf("tunnel action through /actions: %d", c)
	}

	// Another device's key can't take the tunnel.
	var tok api.EnrollmentToken
	call(t, r.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var other api.EnrollResponse
	call(t, r.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "other", Info: api.DeviceInfo{OS: "linux"}}, &other)
	if _, err := r.agent(tun.ID, other.DeviceKey); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("other device: %v", err)
	}
	ctrl, err := r.agent(tun.ID, r.devKey)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close(1000, "")
	waitFor(t, "tunnel open", func() bool { return r.get(tun.ID).Status == api.TunnelOpen })
	if _, err := r.agent(tun.ID, r.devKey); err == nil || !strings.Contains(err.Error(), "409") {
		t.Errorf("second control connection: %v", err)
	}

	// Only Ana, with a token rather than a browser session, can connect.
	if _, err := r.connect(tun.ID, bob, nil); err == nil || !strings.Contains(err.Error(), "only the person who opened this tunnel") {
		t.Errorf("bob: %v", err)
	}
	if _, err := r.connect(tun.ID, viewer, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("viewer: %v", err)
	}
	if _, err := r.connect(tun.ID, acmeOp, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("acme operator: %v", err)
	}
	cookie, _ := cookieLogin(t, r.ts, "ana@vendor.com", "tunnel-password-1", nil)
	if _, err := r.connect(tun.ID, "", http.Header{"Cookie": {cookie.String()}}); err == nil || !strings.Contains(err.Error(), "not a browser session") {
		t.Errorf("cookie session: %v", err)
	}
	// Ana connects: the server asks the device to dial; the device says it can't.
	go func() {
		_, msg, err := ctrl.ReadMessage()
		if err == nil {
			ctrl.WriteMessage(ws.OpText, []byte("fail "+strings.TrimPrefix(string(msg), "dial ")+" connection refused"))
		}
	}()
	c, err := r.connect(tun.ID, ana, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("connection stayed open")
	}
	if code, why := c.CloseReason(); code != 4004 || why != "connection refused" {
		t.Errorf("closed with %d %q", code, why)
	}

	// Lists show it to those who see the device; Bob may close it (operator).
	var list []api.Tunnel
	call(t, r.ts, viewer, "GET", "/api/v1/tunnels?device_id="+r.dev, nil, &list)
	if len(list) != 1 || list[0].ID != tun.ID {
		t.Errorf("viewer's list: %+v", list)
	}
	globex := r.user("it@globex.com", api.Grant{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	list = nil
	call(t, r.ts, globex, "GET", "/api/v1/tunnels", nil, &list)
	if len(list) != 0 {
		t.Errorf("another customer sees %+v", list)
	}
	if c := callAny(t, r.ts, globex, "GET", "/api/v1/tunnels/"+tun.ID, nil, nil); c != 404 {
		t.Errorf("another customer gets it: %d", c)
	}
	if c := callAny(t, r.ts, viewer, "DELETE", "/api/v1/tunnels/"+tun.ID, nil, nil); c != 403 {
		t.Errorf("viewer closes: %d", c)
	}
	var closed api.Tunnel
	if c := callAny(t, r.ts, bob, "DELETE", "/api/v1/tunnels/"+tun.ID, nil, &closed); c != 200 || closed.Message != "closed by bob@vendor.com" {
		t.Errorf("bob closes: %d %+v", c, closed)
	}
	if _, _, err := ctrl.ReadMessage(); err == nil {
		t.Error("the device's control connection stayed open")
	}

	// A session older than the step-up window must confirm first.
	r.clock = r.clock.Add(11 * time.Minute)
	var su api.StepUpRequired
	if c := callAny(t, r.ts, ana, "POST", "/api/v1/devices/"+r.dev+"/tunnels", ok, &su); c != 403 || !su.StepUpRequired {
		t.Errorf("stale session: %d %+v", c, su)
	}

	var evs []api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?limit=100", nil, &evs)
	var log []string
	for _, e := range evs {
		if strings.HasPrefix(e.Type, "tunnel.") {
			log = append(log, e.Type+" "+e.Actor+": "+e.Message)
		}
	}
	all := strings.Join(log, "\n")
	for _, want := range []string{"tunnel.requested ana@vendor.com: ana@vendor.com asked for a remote support tunnel to 127.0.0.1:22 on kiosk-1 for 1 hour: ticket 12",
		"tunnel.opened", "tunnel.closed bob@vendor.com: remote support tunnel to 127.0.0.1:22 on kiosk-1 closed (closed by bob@vendor.com)"} {
		if !strings.Contains(all, want) {
			t.Errorf("activity log lacks %q:\n%s", want, all)
		}
	}
}

func TestTunnelLimitsAndTimeouts(t *testing.T) {
	r := newTunnelRig(t, true)
	req := api.CreateTunnelRequest{Target: "127.0.0.1:22", Reason: "x"}
	_, never, _ := r.open(admin, req)
	_, idle, _ := r.open(admin, req)
	if c, _, msg := r.open(admin, req); c != 409 || !strings.Contains(msg, "at most 2 per device") {
		t.Fatalf("third: %d %s", c, msg)
	}
	ctrl, err := r.agent(idle.ID, r.devKey)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close(1000, "")
	waitFor(t, "idle open", func() bool { return r.get(idle.ID).Status == api.TunnelOpen })

	tick := func() {
		if err := r.s.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	r.clock = r.clock.Add(3 * time.Minute)
	tick()
	if got := r.get(never.ID); got.Status != api.TunnelClosed || !strings.Contains(got.Message, "the device didn't connect within 2 minutes") {
		t.Errorf("never picked up: %+v", got)
	}
	if got := r.get(idle.ID); got.Status != api.TunnelOpen {
		t.Errorf("open tunnel closed early: %+v", got)
	}
	r.clock = r.clock.Add(13 * time.Minute)
	tick()
	if got := r.get(idle.ID); got.Status != api.TunnelClosed || got.Message != "no traffic for 15 minutes" {
		t.Errorf("idle: %+v", got)
	}

	// Expiry, and the device disconnecting, end a tunnel too.
	_, short, _ := r.open(admin, api.CreateTunnelRequest{Target: "127.0.0.1:22", Reason: "x", TTLSeconds: 60})
	c2, err := r.agent(short.ID, r.devKey)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "short open", func() bool { return r.get(short.ID).Status == api.TunnelOpen })
	r.clock = r.clock.Add(61 * time.Second)
	tick()
	if got := r.get(short.ID); got.Status != api.TunnelClosed || got.Message != "expired" {
		t.Errorf("expiry: %+v", got)
	}
	c2.Close(1000, "")
	_, gone, _ := r.open(admin, req)
	c3, err := r.agent(gone.ID, r.devKey)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "gone open", func() bool { return r.get(gone.ID).Status == api.TunnelOpen })
	c3.Close(1000, "")
	waitFor(t, "device disconnected", func() bool {
		g := r.get(gone.ID)
		return g.Status == api.TunnelClosed && g.Message == "the device disconnected"
	})

	// Closed tunnels are listed for an hour, then forgotten.
	r.clock = r.clock.Add(61 * time.Minute)
	tick()
	if c := callAny(t, r.ts, admin, "GET", "/api/v1/tunnels/"+never.ID, nil, nil); c != 404 {
		t.Errorf("old closed tunnel: %d", c)
	}
}
