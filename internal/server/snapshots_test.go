package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/certs"
)

// snapDevice is an enrolled device that reports packages, a managed
// certificate and its OS packages.
type snapDevice struct {
	id, key string
}

func TestSnapshotReplaceAndRestore(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	info := api.DeviceInfo{OS: "linux", Arch: "amd64"}

	enroll := func(name string, labels map[string]string) snapDevice {
		t.Helper()
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: labels}, &tok)
		var er api.EnrollResponse
		if c := call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: info}, &er); c != 200 {
			t.Fatalf("enroll %s: %d", name, c)
		}
		return snapDevice{er.DeviceID, er.DeviceKey}
	}
	ca := newAuthority(t, "Acme CA", nil)
	certFor := func(cn string, dns ...string) *api.CertInfo {
		k, _ := certs.GenerateKey("ecdsa-p256")
		in := certs.Describe(ca.issue(t, k.Public(), cn, dns, nil, clock.Add(-time.Hour), clock.Add(300*24*time.Hour)))
		in.KeyMatches = true
		return &in
	}
	os := func(pkgs ...string) *api.SoftwareInventory {
		inv := &api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg"}
		for _, p := range pkgs {
			n, v, _ := strings.Cut(p, "=")
			inv.Packages = append(inv.Packages, api.OSPackage{Name: n, Version: v, Arch: "amd64"})
		}
		inv.Normalize()
		return inv
	}
	beat := func(d snapDevice, pkgs map[string]string, cert *api.CertInfo, inv *api.SoftwareInventory) api.HeartbeatResponse {
		t.Helper()
		req := api.HeartbeatRequest{Info: info, Packages: pkgs}
		if cert != nil {
			req.Certs = []api.CertReport{{Target: "mqtt", Info: cert}}
		}
		if inv != nil {
			req.SoftwareHash, req.Software = inv.Hash(), inv
		}
		var hr api.HeartbeatResponse
		if c := call(t, ts, d.key, "POST", "/api/v1/agent/heartbeat", req, &hr); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		return hr
	}

	// The device in the field: two packages, a broker certificate, a place.
	old := enroll("till-3", map[string]string{"customer": "acme", "site": "orchard"})
	oldCert := certFor("till-3.acme.example", "till-3.acme.example", "mqtt.orchard.acme.example")
	oldOS := os("openssl=3.0.15-1~deb12u1", "libc6=2.36-9+deb12u9", "curl=7.88.1-10+deb12u8")
	beat(old, map[string]string{"app": "1.2.0", "tool": "3.0"}, oldCert, oldOS)
	call(t, ts, admin, "PATCH", "/api/v1/devices/"+old.id, map[string]any{"inventory": api.Inventory{AssetTag: "A-100", Location: "Orchard, till 3", Contact: "Store manager", Notes: "screen scratched"}}, nil)

	app120 := uploadFor(t, ts, "app", "1.2.0", "linux", "amd64")
	clock = clock.Add(time.Second)
	uploadFor(t, ts, "app", "1.2.0", "linux", "arm64") // newer, but the wrong platform: never picked
	app130 := uploadFor(t, ts, "app", "1.3.0", "linux", "amd64")
	// An earlier rollout of 1.3.0 for the customer, created before the
	// restore: the restore must not block it for good.
	var rollout api.Deployment
	if c := call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: app130.ID,
		Selector: api.Selector{Labels: map[string]string{"site": "elsewhere"}}, Strategy: &api.Strategy{Stages: []int{100}}}, &rollout); c != 201 {
		t.Fatalf("rollout: %d", c)
	}

	// A client operator can take and list snapshots of their device, not restore.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Role: api.RoleOperator,
		Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}, Password: "long-password-1"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "long-password-1"}, &lr)
	client := lr.Token
	var manual api.DeviceSnapshotSummary
	if c := call(t, ts, client, "POST", "/api/v1/devices/"+old.id+"/snapshots", api.SnapshotRequest{Note: "before the move"}, &manual); c != 201 {
		t.Fatalf("client snapshot: %d", c)
	}
	if manual.Packages != 2 || manual.Certs != 1 || manual.OSPackages != 3 || manual.Reason != api.SnapshotManual || manual.TakenBy != "it@acme.com" {
		t.Fatalf("manual snapshot: %+v", manual)
	}
	var full api.DeviceSnapshot
	call(t, ts, client, "GET", "/api/v1/devices/"+old.id+"/snapshots/"+manual.ID, nil, &full)
	if full.Packages["app"] != "1.2.0" || full.Certs[0].Subject.CommonName != "till-3.acme.example" || full.Inventory.Location != "Orchard, till 3" ||
		full.Labels["site"] != "orchard" || full.Software.Packages[0].Name != "curl" {
		t.Fatalf("snapshot contents: %+v", full)
	}

	// The spare: older app, no tool, an extra package, a factory certificate.
	spare := enroll("stock-0042", nil)
	beat(spare, map[string]string{"app": "1.0.0", "extra": "1"}, certFor("factory"), os("openssl=3.0.15-1~deb12u1", "libc6=2.36-9+deb12u7", "vim=9.0"))
	var repl api.Device
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+old.id+"/replace", api.ReplaceRequest{ReplacementID: spare.id, Note: "RMA 9"}, &repl); c != 200 {
		t.Fatalf("replace: %d", c)
	}
	snapID := repl.LifecycleInfo.Snapshot
	if snapID == "" || getDeviceIn(t, ts, old.id).LifecycleInfo.Snapshot != snapID {
		t.Fatalf("replacement snapshot not linked: %+v", repl.LifecycleInfo)
	}
	var list []api.DeviceSnapshotSummary
	call(t, ts, admin, "GET", "/api/v1/devices/"+old.id+"/snapshots", nil, &list)
	if len(list) != 2 || list[0].ID != snapID || list[0].Reason != api.SnapshotReplacement || list[0].Note != "RMA 9" || list[0].DeviceName != "till-3" {
		t.Fatalf("snapshots: %+v", list)
	}
	// Snapshots are reached through their own device only.
	if c := call(t, ts, admin, "GET", "/api/v1/devices/"+spare.id+"/snapshots/"+snapID, nil, nil); c != 404 {
		t.Fatalf("snapshot through another device: %d", c)
	}
	if c := call(t, ts, client, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: snapID, DryRun: true}, nil); c != 403 {
		t.Fatalf("client restore: %d", c)
	}

	// The plan, with everything asked for.
	all := api.RestoreRequest{SnapshotID: snapID, Packages: true, Certificates: true, Inventory: true}
	dry := all
	dry.DryRun = true
	var plan api.RestorePlan
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", dry, &plan); c != 200 {
		t.Fatalf("dry run: %d", c)
	}
	steps := func(p api.RestorePlan) map[string]string {
		out := map[string]string{}
		for _, x := range p.Packages {
			out["pkg "+x.Package] = x.Step
		}
		for _, x := range p.Certificates {
			out["cert "+x.Target] = x.Step
		}
		for _, x := range p.Inventory {
			out["inv "+x.Field] = x.Step
		}
		return out
	}
	want := map[string]string{"pkg app": "install", "pkg tool": "skip", "pkg extra": "info", "cert mqtt": "renew",
		"inv location": "copy", "inv contact": "copy", "inv asset tag": "info", "inv notes": "info"}
	if got := steps(plan); !mapsEqual(got, want) {
		t.Fatalf("plan steps %v, want %v", got, want)
	}
	if plan.Packages[0].ReleaseID != app120.ID || !strings.Contains(plan.Packages[1].Reason, "no release of tool 3.0") || len(plan.Identity) != 0 {
		t.Fatalf("plan details: %+v %+v", plan.Packages, plan.Identity)
	}
	if d := plan.OSPackages; d.Same != 1 || d.DifferentCount != 1 || d.Different[0].Name != "libc6" || d.Different[0].Want != "2.36-9+deb12u9" ||
		d.MissingCount != 1 || d.Missing[0].Name != "curl" || d.ExtraCount != 1 || d.Extra[0].Name != "vim" || d.Note != "" {
		t.Fatalf("OS package diff: %+v", d)
	}
	// Nothing changed by the dry run.
	var deps []api.Deployment
	call(t, ts, admin, "GET", "/api/v1/deployments", nil, &deps)
	if len(deps) != 1 {
		t.Fatalf("dry run created deployments: %d", len(deps))
	}

	// Only what's asked for is done.
	call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: snapID, Inventory: true}, &plan)
	if got := steps(plan); got["pkg app"] != "skip" || got["cert mqtt"] != "skip" || got["inv location"] != "copy" || plan.DryRun {
		t.Fatalf("inventory-only restore: %v", got)
	}
	if inv := getDeviceIn(t, ts, spare.id).Inventory; inv == nil || inv.Location != "Orchard, till 3" || inv.Contact != "Store manager" || inv.AssetTag != "" {
		t.Fatalf("inventory after restore: %+v", inv)
	}

	// Now versions and certificates (later than the rollout: the newest
	// deployment for a package decides).
	clock = clock.Add(time.Second)
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", all, &plan); c != 200 {
		t.Fatalf("restore: %d", c)
	}
	depID := plan.Packages[0].DeploymentID
	if depID == "" || plan.Certificates[0].RenewalID == "" || len(plan.Inventory) != 2 /* asset tag and notes only */ {
		t.Fatalf("restore result: %+v %+v %+v", plan.Packages, plan.Certificates, plan.Inventory)
	}
	var dep deploymentDetail
	call(t, ts, admin, "GET", "/api/v1/deployments/"+depID, nil, &dep)
	if d := dep.Deployment; d.Version != "1.2.0" || len(d.Selector.DeviceIDs) != 1 || d.Selector.DeviceIDs[0] != spare.id ||
		!d.Strategy.CompleteWhenFinished || d.Status != api.DeploymentRunning {
		t.Fatalf("restore deployment: %+v", d)
	}
	// Running it again doesn't start the same things twice.
	call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", dry, &plan)
	if p := plan.Packages[0]; p.Step != "skip" || p.DeploymentID != depID || !strings.Contains(p.Reason, "already installing") {
		t.Fatalf("second plan, package: %+v", p)
	}
	if c := plan.Certificates[0]; c.Step != "skip" || !strings.Contains(c.Reason, "already in progress") {
		t.Fatalf("second plan, certificate: %+v", c)
	}

	// The device gets exactly 1.2.0 (not the rollout's 1.3.0, which it now
	// also matches) and a CSR for the old certificate's names.
	call(t, ts, admin, "PATCH", "/api/v1/devices/"+spare.id, map[string]any{"set_labels": map[string]string{"site": "elsewhere"}}, nil)
	hr := beat(spare, map[string]string{"app": "1.0.0", "extra": "1"}, certFor("factory"), nil)
	if hr.Update == nil || hr.Update.Version != "1.2.0" || hr.Update.ReleaseID != app120.ID {
		t.Fatalf("offer: %+v", hr.Update)
	}
	var spec api.CertCSRSpec
	for _, a := range hr.Actions {
		if a.Type == api.ActionCertCSR {
			json.Unmarshal([]byte(a.Args[0]), &spec)
		}
	}
	if spec.Subject != oldCert.Fields || strings.Join(spec.DNSNames, ",") != "till-3.acme.example,mqtt.orchard.acme.example" || spec.KeyType != "ecdsa-p256" {
		t.Fatalf("CSR spec: %+v (old %+v)", spec, oldCert.Fields)
	}

	// Installed: the restore deployment completes by itself, and the
	// customer's rollout takes the device on to 1.3.0.
	beat(spare, map[string]string{"app": "1.2.0", "extra": "1"}, nil, nil)
	clock = clock.Add(time.Minute)
	if err := s.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	call(t, ts, admin, "GET", "/api/v1/deployments/"+depID, nil, &dep)
	if dep.Deployment.Status != api.DeploymentCompleted || !strings.Contains(dep.Deployment.StatusReason, "1 verified") {
		t.Fatalf("restore deployment after install: %s %q", dep.Deployment.Status, dep.Deployment.StatusReason)
	}
	hr = beat(spare, map[string]string{"app": "1.2.0", "extra": "1"}, nil, nil)
	if hr.Update == nil || hr.Update.Version != "1.3.0" {
		t.Fatalf("the customer's rollout didn't resume: %+v", hr.Update)
	}
	beat(spare, map[string]string{"app": "1.3.0", "extra": "1"}, nil, nil)

	// A newer version is kept unless a downgrade is asked for.
	call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: snapID, Packages: true, DryRun: true}, &plan)
	if p := plan.Packages[0]; p.Step != "skip" || !strings.Contains(p.Reason, "newer version") {
		t.Fatalf("newer kept: %+v", p)
	}
	call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: snapID, Packages: true, AllowDowngrade: true, DryRun: true}, &plan)
	if p := plan.Packages[0]; p.Step != "install" {
		t.Fatalf("downgrade: %+v", p)
	}
	// A restore that fails on the device completes too (with the failure
	// recorded), rather than holding the package for the device.
	clock = clock.Add(time.Second)
	call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: snapID, Packages: true, AllowDowngrade: true}, &plan)
	down := plan.Packages[0].DeploymentID
	hr = beat(spare, map[string]string{"app": "1.3.0", "extra": "1"}, nil, nil)
	if hr.Update == nil || hr.Update.DeploymentID != down || hr.Update.Version != "1.2.0" {
		t.Fatalf("downgrade offer: %+v", hr.Update)
	}
	call(t, ts, spare.key, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: down, ReleaseID: app120.ID, Status: api.UpdateFailed, Message: "disk full"}, nil)
	if err := s.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	call(t, ts, admin, "GET", "/api/v1/deployments/"+down, nil, &dep)
	if dep.Deployment.Status != api.DeploymentCompleted || !strings.Contains(dep.Deployment.StatusReason, "1 failed") {
		t.Fatalf("failed restore: %s %q", dep.Deployment.Status, dep.Deployment.StatusReason)
	}

	// Another customer's device can't take this snapshot.
	globex := enroll("globex-1", map[string]string{"customer": "globex"})
	beat(globex, nil, nil, nil)
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+globex.id+"/restore", dry, nil); c != 409 {
		t.Fatalf("cross-customer restore: %d", c)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+spare.id+"/restore", api.RestoreRequest{SnapshotID: "snap_nope"}, nil); c != 400 {
		t.Fatalf("unknown snapshot: %d", c)
	}

	// The activity log says what was done.
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?device_id="+spare.id, nil, &evs)
	found := false
	for _, e := range evs {
		if e.Type == "device.restored" && strings.Contains(e.Message, "app 1.2.0, certificate mqtt") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no restore event: %+v", evs)
	}

	// Snapshots go with their device, and can be deleted one by one.
	if c := call(t, ts, client, "DELETE", "/api/v1/devices/"+spare.id+"/snapshots/"+snapID, nil, nil); c != 404 {
		t.Fatalf("delete through another device: %d", c)
	}
	if c := call(t, ts, admin, "DELETE", "/api/v1/devices/"+old.id+"/snapshots/"+manual.ID, nil, nil); c != 204 {
		t.Fatalf("delete: %d", c)
	}
	call(t, ts, admin, "GET", "/api/v1/devices/"+old.id+"/snapshots", nil, &list)
	if len(list) != 1 || list[0].ID != snapID {
		t.Fatalf("after delete: %+v", list)
	}
}

func getDeviceIn(t *testing.T, ts *httptest.Server, id string) api.Device {
	t.Helper()
	var det struct{ Device api.Device }
	call(t, ts, admin, "GET", "/api/v1/devices/"+id, nil, &det)
	return det.Device
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
