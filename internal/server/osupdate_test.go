package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// allow reports a heartbeat from a device that lets the server update its
// packages.
func (r *vulnRig) allow(dev string, inv api.SoftwareInventory) []api.Action {
	r.t.Helper()
	var resp api.HeartbeatResponse
	if c := call(r.t, r.ts, r.keys[dev], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{
		Info: api.DeviceInfo{OS: "linux", OSUpdates: true}, SoftwareHash: inv.Hash(), Software: &inv}, &resp); c != 200 {
		r.t.Fatalf("heartbeat: %d", c)
	}
	return resp.Actions
}

func (r *vulnRig) update(tok, dev string, args ...string) (int, api.Action, string) {
	r.t.Helper()
	var e struct {
		api.Action
		Error string `json:"error"`
	}
	code := callAny(r.t, r.ts, tok, "POST", "/api/v1/devices/"+dev+"/actions", api.CreateActionRequest{Type: api.ActionOSUpdate, Args: args}, &e)
	return code, e.Action, e.Error
}

func osUpdateInv() api.SoftwareInventory {
	inv := debianInv
	inv.Packages = []api.OSPackage{
		{Name: "bash", Version: "5.1"},
		{Name: "libssl3", Version: "3.0.1", Source: "openssl"},
		{Name: "openssl", Version: "3.0.1"},
		{Name: "libssl-old", Version: "1.0", Source: "openssl", SourceVersion: "3.0.9"}, // same source, already fixed
		{Name: "curl", Version: "7.0"},
		{Name: "vim", Version: "9.0"},
	}
	return inv
}

func (r *vulnRig) osUpdateRecords() {
	r.t.Helper()
	recs := []string{
		osvRec("DEBIAN-CVE-2026-1", "2026-12-01T00:00:00Z", "openssl", "3.0.3", cvssCritical),
		osvRec("DEBIAN-CVE-2026-2", "2026-12-01T00:00:00Z", "bash", "5.2", cvssMedium),
		osvRec("DEBIAN-CVE-2026-3", "2026-12-01T00:00:00Z", "curl", "", cvssCritical), // no fix yet
	}
	if code, _, msg := r.importBody(admin, "x.json", []byte("["+strings.Join(recs, ",")+"]")); code != 200 {
		r.t.Fatalf("import: %d %s", code, msg)
	}
}

func TestOSUpdateResolvesPackages(t *testing.T) {
	r := newVulnRig(t)
	dev := r.enroll("web-1", "acme")
	r.osUpdateRecords()
	refuse := func(why string, code int, want string, args ...string) {
		t.Helper()
		if c, _, msg := r.update(admin, dev, args...); c != code || !strings.Contains(msg, want) {
			t.Errorf("%s: %d %s", why, c, msg)
		}
	}
	r.beat(dev, osUpdateInv(), true)
	refuse("not allowed by the device", 409, "allow_os_updates")
	r.allow(dev, osUpdateInv())
	refuse("an unknown severity", 400, "severity=critical", "severity=urgent")
	refuse("two severities", 400, "severity=critical", "severity=high", "severity=low")
	refuse("an option for the package manager", 400, "package=NAME", "package=-oFoo=bar")
	refuse("something else", 400, "os-update doesn't take", "vim")
	refuse("a package that has nothing to fix", 409, "no known vulnerability on this device that an update fixes, in vim", "package=vim")
	refuse("no fix published", 409, "critical only, in curl", "severity=critical", "package=curl")

	run := func(want string, args ...string) {
		t.Helper()
		code, a, msg := r.update(admin, dev, args...)
		if code != 201 && code != 200 && code != 202 || strings.Join(a.Args, " ") != want {
			t.Fatalf("%q: %d %s: %q, want %q", args, code, msg, a.Args, want)
		}
		refuse("a second one meanwhile", 409, "already under way")
		var got api.Action
		for _, x := range r.allow(dev, osUpdateInv()) {
			if x.ID == a.ID {
				got = x
			}
		}
		if !slices.Equal(got.Args, a.Args) {
			t.Errorf("the device was sent %+v", got)
		}
		if c := call(t, r.ts, r.keys[dev], "POST", "/api/v1/agent/actions/"+a.ID+"/result", api.ActionResult{Status: api.ActionSucceeded}, nil); c >= 300 {
			t.Fatalf("result: %d", c)
		}
	}
	run("package=bash package=libssl3 package=openssl")
	run("package=libssl3 package=openssl", "severity=critical")
	run("package=libssl3 package=openssl", "severity=high")
	run("package=bash package=libssl3 package=openssl", "severity=low")
	run("package=bash", "package=bash", "package=vim")

	// A viewer can't; nor while a freeze covers the device.
	call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "v@example.com", Role: api.RoleViewer, Password: "long-password-1"}, nil)
	var lr api.LoginResponse
	call(t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "v@example.com", Password: "long-password-1"}, &lr)
	if c, _, _ := r.update(lr.Token, dev); c != 403 {
		t.Errorf("viewer: %d", c)
	}
	var f api.RolloutFreeze
	call(t, r.ts, admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "peak trading"}, &f)
	refuse("in a freeze", 409, "peak trading")
	call(t, r.ts, admin, "POST", "/api/v1/freezes/"+f.ID+"/lift", nil, nil)
	run("package=bash", "package=bash")
}

func TestOSUpdateBulkAndSchedule(t *testing.T) {
	r := newVulnRig(t)
	a, b, c := r.enroll("web-1", "acme"), r.enroll("web-2", "acme"), r.enroll("web-3", "acme")
	r.osUpdateRecords()
	r.allow(a, osUpdateInv())
	r.beat(b, osUpdateInv(), true) // doesn't allow it
	fixed := osUpdateInv()
	fixed.Packages = []api.OSPackage{{Name: "bash", Version: "5.1"}, {Name: "openssl", Version: "3.0.9"}}
	r.allow(c, fixed)

	req := api.BulkRequest{All: true, Operation: api.ActionOSUpdate, Args: []string{"severity=high"}, DryRun: true}
	var op api.BulkOperation
	if code := call(t, r.ts, admin, "POST", "/api/v1/bulk", req, &op); code != 200 {
		t.Fatalf("preview: %d", code)
	}
	reasons := map[string]string{}
	for _, s := range op.Skipped {
		reasons[s.Name] = s.Reason
	}
	if op.Summary != "security updates, high or worse" || len(op.Applied) != 1 || op.Applied[0].Name != "web-1" ||
		!strings.Contains(reasons["web-2"], "allow_os_updates") || !strings.Contains(reasons["web-3"], "no known vulnerability") {
		t.Errorf("preview: %+v", op)
	}
	req.Args = []string{"reboot"}
	if code := callAny(t, r.ts, admin, "POST", "/api/v1/bulk", req, nil); code != 400 {
		t.Errorf("bad args: %d", code)
	}
	sa := api.ScheduledAction{Name: "Patch night", Operation: api.ActionOSUpdate, Args: []string{"severity=urgent"}, All: true, At: "02:10", Enabled: true}
	if code := callAny(t, r.ts, admin, "POST", "/api/v1/scheduled-actions", sa, nil); code != 400 {
		t.Errorf("bad schedule: %d", code)
	}
	sa.Args = []string{"severity=high"}
	if code := call(t, r.ts, admin, "POST", "/api/v1/scheduled-actions", sa, &sa); code >= 300 {
		t.Fatalf("schedule: %d", code)
	}
	var run api.ScheduledAction
	if code := call(t, r.ts, admin, "POST", "/api/v1/scheduled-actions/"+sa.ID+"/run", nil, &run); code >= 300 {
		t.Fatalf("run: %d", code)
	}
	acts, err := r.s.store.ListActions(context.Background(), a, 10)
	if err != nil || len(acts) != 1 || strings.Join(acts[0].Args, " ") != "package=libssl3 package=openssl" {
		t.Errorf("queued: %+v, %v", acts, err)
	}
}

func TestFixable(t *testing.T) {
	// rpm records name either the source or the binary package.
	inv := &api.SoftwareInventory{Format: "rpm", Packages: []api.OSPackage{
		{Name: "openssl-libs", Version: "1", Source: "openssl"}, {Name: "kernel-core", Version: "2", Source: "kernel"},
		{Name: "kernel-core", Version: "3", Source: "kernel"}, {Name: "zlib", Version: "1"}}}
	got := vuln.Fixable(inv, []api.VulnFinding{{Package: "openssl-libs", Installed: "1", Fixed: "2"}, {Package: "kernel", Installed: "2", Fixed: "3"}, {Package: "zlib", Installed: "1"}})
	if !slices.Equal(got, []string{"kernel-core", "openssl-libs"}) {
		t.Errorf("rpm: %q", got)
	}
	// The same fix needed only by another version.
	inv.Format = "dpkg"
	if got := vuln.Fixable(inv, []api.VulnFinding{{Package: "kernel", Installed: "9", Fixed: "10"}, {Package: "openssl-libs", Installed: "1", Fixed: "2"}}); len(got) != 0 {
		t.Errorf("dpkg: %q", got)
	}
}
