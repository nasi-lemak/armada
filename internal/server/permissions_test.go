package server

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// permRig is a server with an acme and a globex device and users made from
// grants.
type permRig struct {
	t            *testing.T
	s            *Server
	ts           *httptest.Server
	acme, globex string
}

func newPermRig(t *testing.T) *permRig {
	s, ts := setupWith(t, func(c *Config) {
		c.Screenshots = true
		// Scheduled reports need a relay to be created; nothing is sent in these tests.
		c.SMTPRelay = api.EmailConfig{Host: "127.0.0.1", Port: 9, From: "fleet@vendor.example"}
	})
	r := &permRig{t: t, s: s, ts: ts}
	r.acme, r.globex = r.enroll("acme-1", "acme", "linux"), r.enroll("globex-1", "globex", "linux")
	return r
}

func (r *permRig) enroll(name, customer, os string) string {
	r.t.Helper()
	var tok api.EnrollmentToken
	call(r.t, r.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
	var er api.EnrollResponse
	call(r.t, r.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: os}}, &er)
	return er.DeviceID
}

func (r *permRig) do(tok, method, path string, in, out any) int {
	r.t.Helper()
	return callAny(r.t, r.ts, tok, method, path, in, out)
}

// user creates a user with grants and returns a fresh session token.
func (r *permRig) user(email string, grants ...api.Grant) string {
	r.t.Helper()
	if c := r.do(admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: email, Password: "permissions-pass-1", Grants: grants}, nil); c != 201 {
		r.t.Fatalf("create %s: %d", email, c)
	}
	var lr api.LoginResponse
	call(r.t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "permissions-pass-1"}, &lr)
	return lr.Token
}

func (r *permRig) act(tok, dev, typ string, args ...string) int {
	r.t.Helper()
	return r.do(tok, "POST", "/api/v1/devices/"+dev+"/actions", api.CreateActionRequest{Type: typ, Args: args}, nil)
}

var acmeScope = api.Selector{Labels: map[string]string{"customer": "acme"}}

func TestPermissionGrantsValidated(t *testing.T) {
	r := newPermRig(t)
	for _, c := range []struct {
		grant api.Grant
		want  string
	}{
		{api.Grant{Role: api.RoleOperator, Permissions: []string{"teleport"}}, "unknown permission teleport"},
		{api.Grant{Role: api.RoleSupport, Permissions: []string{api.PermExec}}, "exec permission needs the operator role"},
		{api.Grant{Role: api.RoleViewer, Permissions: []string{api.PermLogs}}, "logs permission needs the support role"},
		{api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermAccess}}, "access permission needs the admin role"},
	} {
		var e struct{ Error string }
		if code := r.do(admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "x@vendor.com", Password: "permissions-pass-1", Grants: []api.Grant{c.grant}}, &e); code != 400 || !strings.Contains(e.Error, c.want) {
			t.Errorf("%+v: %d %q, want 400 %q", c.grant, code, e.Error, c.want)
		}
	}
	// Stored in catalog order without repeats, and the change is in the activity log.
	var u api.User
	call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "ops@vendor.com", Password: "permissions-pass-1",
		Grants: []api.Grant{{Role: api.RoleOperator, Permissions: []string{api.PermDeploy, api.PermActions, api.PermDeploy}}}}, &u)
	if len(u.Grants) != 1 || !slices.Equal(u.Grants[0].Permissions, []string{api.PermActions, api.PermDeploy}) {
		t.Fatalf("grants: %+v", u.Grants)
	}
	call(t, r.ts, admin, "PATCH", "/api/v1/users/"+u.ID, map[string]any{"grants": []api.Grant{{Role: api.RoleOperator, Permissions: []string{api.PermLogs}}}}, &u)
	var evs []*api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?type=user.updated", nil, &evs)
	if len(evs) == 0 || !strings.Contains(evs[0].Message, "operator on the whole fleet (only logs)") {
		t.Fatalf("audit: %+v", evs)
	}
	// A restricted fleet-wide grant doesn't swallow a per-customer one.
	call(t, r.ts, admin, "PATCH", "/api/v1/users/"+u.ID, map[string]any{"grants": []api.Grant{
		{Role: api.RoleOperator, Permissions: []string{api.PermDeploy}}, {Role: api.RoleOperator, Scope: acmeScope}}}, &u)
	if len(u.Grants) != 2 {
		t.Fatalf("restricted fleet grant dropped the customer grant: %+v", u.Grants)
	}
	// An unrestricted one does.
	call(t, r.ts, admin, "PATCH", "/api/v1/users/"+u.ID, map[string]any{"grants": []api.Grant{
		{Role: api.RoleOperator}, {Role: api.RoleOperator, Scope: acmeScope}}}, &u)
	if len(u.Grants) != 1 {
		t.Fatalf("grants: %+v", u.Grants)
	}
}

// An operator limited to some permissions can do those and nothing else
// that needs a permission; everyday work without one is unaffected.
func TestPermissionsLimitAnOperator(t *testing.T) {
	r := newPermRig(t)
	ops := r.user("l2@vendor.com", api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermActions, api.PermLogs}})
	var me api.Me
	call(t, r.ts, ops, "GET", "/api/v1/me", nil, &me)
	if !slices.Equal(me.Permissions, []string{api.PermActions, api.PermLogs}) {
		t.Fatalf("me.permissions: %v", me.Permissions)
	}
	if c := r.act(ops, r.acme, "reboot"); c != 201 {
		t.Errorf("reboot: %d", c)
	}
	if c := r.act(ops, r.acme, "logs", "journal", "lines=10"); c != 201 {
		t.Errorf("logs: %d", c)
	}
	if c := r.do(ops, "GET", "/api/v1/devices/"+r.acme+"/support-bundle", nil, nil); c != 200 {
		t.Errorf("support bundle: %d", c)
	}
	for _, typ := range []string{"exec", "screenshot"} {
		var e struct{ Error string }
		if c := r.do(ops, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: typ, Args: []string{"true"}}, &e); c != 403 || !strings.Contains(e.Error, "permission") {
			t.Errorf("%s: %d %q, want 403 for the permission", typ, c, e.Error)
		}
	}
	// Routes with a permission: refused before the request is even read.
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/releases"}, {"DELETE", "/api/v1/releases/rel_x"}, {"GET", "/api/v1/releases/rel_x/artifact"},
		{"POST", "/api/v1/deployments"}, {"POST", "/api/v1/deployments/preview"}, {"POST", "/api/v1/deployments/dep_x/pause"},
		{"POST", "/api/v1/deployments/dep_x/approve"}, {"POST", "/api/v1/freezes"},
		{"POST", "/api/v1/certificates/renew"}, {"POST", "/api/v1/cert-policies"},
		{"POST", "/api/v1/config-profiles"}, {"PUT", "/api/v1/config-profiles/cfg_x"},
		{"GET", "/api/v1/events"}, {"GET", "/api/v1/events/types"},
	} {
		var e struct{ Error string }
		if code := r.do(ops, c.method, c.path, map[string]any{}, &e); code != 403 || !strings.Contains(e.Error, "permission") {
			t.Errorf("%s %s: %d %q, want 403 for a permission", c.method, c.path, code, e.Error)
		}
	}
	// Commands by every other road.
	var e struct{ Error string }
	if c := r.do(ops, "POST", "/api/v1/bulk", api.BulkRequest{Operation: "exec", Args: []string{"true"}, Selector: api.Selector{DeviceIDs: []string{r.acme}}}, &e); c != 403 || !strings.Contains(e.Error, "exec permission") {
		t.Errorf("bulk exec: %d %q", c, e.Error)
	}
	if c := r.do(ops, "POST", "/api/v1/scheduled-actions", map[string]any{"name": "x", "operation": "exec", "args": []string{"true"}, "at": "03:00", "all": true}, &e); c != 403 || !strings.Contains(e.Error, "exec permission") {
		t.Errorf("scheduled exec: %d %q", c, e.Error)
	}
	if c := r.do(ops, "POST", "/api/v1/self-healing", api.SelfHealingRule{Name: "x", Check: "service x", Fix: api.SelfHealingAct{Type: api.FixCommand, Command: []string{"true"}}}, &e); c != 403 || !strings.Contains(e.Error, "exec permission") {
		t.Errorf("command fix: %d %q", c, e.Error)
	}
	// Restarting a service is an ordinary action.
	if c := r.do(ops, "POST", "/api/v1/self-healing", api.SelfHealingRule{Name: "x", Check: "service x", Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "x"}}, nil); c != 201 {
		t.Errorf("restart fix: %d", c)
	}
	// Work no permission covers is still the role's: labels, maintenance.
	if c := r.do(ops, "PATCH", "/api/v1/devices/"+r.acme, map[string]any{"set_labels": map[string]string{"site": "sg"}}, nil); c != 200 {
		t.Errorf("relabel: %d", c)
	}
	// Bulk wake checks per device: allowed here, skipped for someone without actions.
	wake := api.BulkRequest{Operation: api.BulkWake, Selector: api.Selector{DeviceIDs: []string{r.acme}}, DryRun: true}
	var b api.BulkOperation
	if c := r.do(ops, "POST", "/api/v1/bulk", wake, &b); c != 200 || len(b.Applied) != 1 {
		t.Errorf("bulk wake: %d %+v", c, b)
	}
	cfg := r.user("cfg@vendor.com", api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermConfig}})
	b = api.BulkOperation{}
	if c := r.do(cfg, "POST", "/api/v1/bulk", wake, &b); c != 200 || len(b.Applied) != 0 || len(b.Skipped) != 1 || !strings.Contains(b.Skipped[0].Reason, "actions permission") {
		t.Errorf("bulk wake without actions: %d %+v", c, b)
	}
	if c := r.do(cfg, "POST", "/api/v1/devices/"+r.acme+"/wake", nil, nil); c != 403 {
		t.Errorf("wake without actions: %d", c)
	}
}

// Release managers deploy but don't approve; approvers approve but don't
// start rollouts: two people, not two hats.
func TestPermissionsSplitDeployAndApprove(t *testing.T) {
	r := newPermRig(t)
	rm := r.user("rm@vendor.com", api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermReleases, api.PermDeploy}})
	ap := r.user("cab@vendor.com", api.Grant{Role: api.RoleOperator, Permissions: []string{api.PermApprove}})
	// With the permission the request gets as far as the handler (404 for
	// a deployment that doesn't exist); without, 403.
	for _, c := range []struct {
		tok, op string
		want    int
	}{{rm, "pause", 404}, {rm, "approve", 403}, {ap, "approve", 404}, {ap, "pause", 403}} {
		if code := r.do(c.tok, "POST", "/api/v1/deployments/dep_missing/"+c.op, nil, nil); code != c.want {
			t.Errorf("%s: %d, want %d", c.op, code, c.want)
		}
	}
	if c := r.do(ap, "POST", "/api/v1/deployments/preview", map[string]any{}, nil); c != 403 {
		t.Errorf("approver preview: %d", c)
	}
	if c := r.do(rm, "POST", "/api/v1/deployments/preview", map[string]any{}, nil); c == 403 {
		t.Errorf("release manager preview: 403")
	}
}

// Permissions follow the grant that gives the role on a device.
func TestPermissionsPerCustomer(t *testing.T) {
	r := newPermRig(t)
	// Operator on acme limited to actions; a full support grant on globex.
	u := r.user("it@partner.com",
		api.Grant{Role: api.RoleOperator, Scope: acmeScope, Permissions: []string{api.PermActions}},
		api.Grant{Role: api.RoleSupport, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	if c := r.act(u, r.acme, "reboot"); c != 201 {
		t.Errorf("acme reboot: %d", c)
	}
	if c := r.act(u, r.acme, "logs", "journal", "lines=10"); c != 403 {
		t.Errorf("acme logs: %d, want 403", c)
	}
	if c := r.act(u, r.globex, "logs", "journal", "lines=10"); c != 201 {
		t.Errorf("globex logs: %d", c)
	}
	if c := r.do(u, "GET", "/api/v1/devices/"+r.acme+"/support-bundle", nil, nil); c != 403 {
		t.Errorf("acme bundle: %d, want 403", c)
	}
	// A screenshot taken by someone allowed is hidden from this user on acme.
	var a api.Action
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "screenshot"}, &a)
	if c := r.do(u, "GET", "/api/v1/actions/"+a.ID+"/attachment", nil, nil); c != 403 {
		t.Errorf("acme screenshot: %d, want 403", c)
	}
	// Grants don't add up: support's screenshots plus an operator grant
	// without them doesn't open screenshots, which need the operator role.
	mix := r.user("mix@partner.com",
		api.Grant{Role: api.RoleOperator, Scope: acmeScope, Permissions: []string{api.PermConfig}},
		api.Grant{Role: api.RoleSupport, Scope: acmeScope})
	if c := r.act(mix, r.acme, "reboot"); c != 201 {
		t.Errorf("mixed grants, support action: %d", c)
	}
	if c := r.do(mix, "GET", "/api/v1/actions/"+a.ID+"/attachment", nil, nil); c != 403 {
		t.Errorf("mixed grants, screenshot: %d, want 403", c)
	}
	// Audit needs the permission on any grant: a viewer has it by default.
	if c := r.do(u, "GET", "/api/v1/events", nil, nil); c != 200 {
		t.Errorf("events: %d", c)
	}
}

// An admin without the access permission runs the fleet but can't change
// who has access.
func TestPermissionsAdminWithoutAccess(t *testing.T) {
	r := newPermRig(t)
	perms := []string{}
	for _, p := range api.Permissions {
		if p != api.PermAccess {
			perms = append(perms, p)
		}
	}
	adm := r.user("fleet-admin@vendor.com", api.Grant{Role: api.RoleAdmin, Permissions: perms})
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"POST", "/api/v1/group-mappings"},
		{"POST", "/api/v1/scim/tokens"}, {"POST", "/api/v1/sites"}, {"POST", "/api/v1/offboarding"},
	} {
		if code := r.do(adm, c.method, c.path, map[string]any{}, nil); code != 403 {
			t.Errorf("%s %s: %d, want 403", c.method, c.path, code)
		}
	}
	if c := r.do(adm, "GET", "/api/v1/backup/status", nil, nil); c != 200 {
		t.Errorf("backup status: %d", c)
	}
	if c := r.act(adm, r.acme, "exec", "true"); c != 201 {
		t.Errorf("exec: %d", c)
	}
}

// Group mappings carry permissions to their members.
func TestPermissionsFromGroupMappings(t *testing.T) {
	r := newPermRig(t)
	var e struct{ Error string }
	if c := r.do(admin, "POST", "/api/v1/group-mappings", api.GroupMapping{Group: "l1", Role: api.RoleSupport, Permissions: []string{api.PermWipe}}, &e); c != 400 {
		t.Fatalf("mapping with a permission above its role: %d %q", c, e.Error)
	}
	var m api.GroupMapping
	call(t, r.ts, admin, "POST", "/api/v1/group-mappings", api.GroupMapping{Group: "l1", Role: api.RoleSupport, Permissions: []string{api.PermLogs, api.PermActions}}, &m)
	if !slices.Equal(m.Permissions, []string{api.PermActions, api.PermLogs}) {
		t.Fatalf("mapping: %+v", m)
	}
	u := &api.User{Provisioned: true, Groups: []string{"L1"}}
	applyGroupAccess(u, []*api.GroupMapping{&m}, "")
	if len(u.Grants) != 1 || !slices.Equal(u.Grants[0].Permissions, m.Permissions) {
		t.Fatalf("grants from the mapping: %+v", u.Grants)
	}
}

// The API description says which routes need a permission.
func TestPermissionsInOpenAPI(t *testing.T) {
	r := newPermRig(t)
	var doc struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	call(t, r.ts, admin, "GET", "/api/v1/openapi.json", nil, &doc)
	if got := doc.Paths["/api/v1/releases"]["post"]["x-armada-permission"]; got != api.PermReleases {
		t.Fatalf("POST /releases permission: %v", got)
	}
	if _, ok := doc.Paths["/api/v1/devices"]["get"]["x-armada-permission"]; ok {
		t.Fatal("GET /devices should need no permission")
	}
	// Every route in the table exists, so a renamed route can't silently
	// lose its permission.
	have := map[string]bool{}
	for _, rt := range r.s.apiRoutes {
		have[rt.pattern] = true
	}
	for pattern := range routePermissions {
		if !have[pattern] {
			t.Errorf("routePermissions has %q, which is not a route", pattern)
		}
	}
}
