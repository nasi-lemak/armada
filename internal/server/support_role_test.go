package server

import (
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestSupportRole(t *testing.T) {
	_, ts := setup(t)
	enroll := func(name, customer string) api.EnrollResponse {
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux"}}, &er)
		return er
	}
	acme, globex := enroll("acme-1", "acme"), enroll("globex-1", "globex")
	login := func(email string, req api.CreateUserRequest) string {
		req.Email, req.Password = email, "support-password-1"
		if code := call(t, ts, admin, "POST", "/api/v1/users", req, nil); code != 201 {
			t.Fatalf("create %s: %d", email, code)
		}
		var lr api.LoginResponse
		call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "support-password-1"}, &lr)
		return lr.Token
	}
	helpdesk := login("l1@vendor.com", api.CreateUserRequest{Role: api.RoleSupport})
	acmeL1 := login("l1@acme.com", api.CreateUserRequest{Role: api.RoleSupport, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}})

	act := func(tok, dev, typ string, args ...string) int {
		return call(t, ts, tok, "POST", "/api/v1/devices/"+dev+"/actions", api.CreateActionRequest{Type: typ, Args: args}, nil)
	}
	for _, typ := range []string{"reboot", "restart-agent", "netcheck"} {
		if code := act(helpdesk, acme.DeviceID, typ); code != 201 {
			t.Errorf("support %s: %d", typ, code)
		}
	}
	if code := act(helpdesk, acme.DeviceID, "logs", "journal", "lines=50"); code != 201 {
		t.Errorf("support logs: %d", code)
	}
	if code := call(t, ts, helpdesk, "POST", "/api/v1/devices/"+acme.DeviceID+"/wake", nil, nil); code != 200 {
		t.Errorf("support check in now: %d", code)
	}
	for _, typ := range []string{"exec", "lock", "wipe"} {
		if code := act(helpdesk, acme.DeviceID, typ, "true"); code != 403 {
			t.Errorf("support %s: %d, want 403", typ, code)
		}
	}
	// Not the operator's work: rollouts, enrollment, settings, maintenance.
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/tokens"}, {"POST", "/api/v1/deployments"}, {"POST", "/api/v1/maintenance"},
		{"PATCH", "/api/v1/devices/" + acme.DeviceID}, {"POST", "/api/v1/bulk"}, {"POST", "/api/v1/scheduled-actions"},
	} {
		if code := call(t, ts, helpdesk, c.method, c.path, map[string]any{}, nil); code != 403 {
			t.Errorf("support %s %s: %d, want 403", c.method, c.path, code)
		}
	}
	// A customer's L1 only on that customer's devices.
	if code := act(acmeL1, acme.DeviceID, "restart-agent"); code != 201 {
		t.Errorf("acme support on acme: %d", code)
	}
	if code := act(acmeL1, globex.DeviceID, "restart-agent"); code != 404 && code != 403 {
		t.Errorf("acme support on globex: %d", code)
	}
	// Viewers still can't act.
	viewer := login("audit@vendor.com", api.CreateUserRequest{Role: api.RoleViewer})
	if code := act(viewer, acme.DeviceID, "reboot"); code != 403 {
		t.Errorf("viewer reboot: %d", code)
	}
	var me api.Me
	call(t, ts, helpdesk, "GET", "/api/v1/me", nil, &me)
	if me.Role != api.RoleSupport {
		t.Errorf("me: %+v", me)
	}
}
