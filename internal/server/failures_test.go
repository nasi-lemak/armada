package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestFailureReason(t *testing.T) {
	for in, want := range map[string]string{
		`download: Get "https://fleet.example.com/api/v1/agent/artifacts/rel_8f3k2": dial tcp 10.0.0.5:443: connect: connection refused`: `download: Get "<url>": dial tcp <addr>: connect: connection refused`,
		`dial tcp [fd00::12]:8443: i/o timeout`:                          `dial tcp <addr>: i/o timeout`,
		`checksum mismatch: want 9f86d081884c7d65, got e3b0c44298fc1c14`: `checksum mismatch: want <hex>, got <hex>`,
		`postinst exited 1 after 12.5s`:                                  `postinst exited N after Ns`,
		`device dev_Q2x9 lock 3f2a1c9e-1b2c-4d5e-8f90-a1b2c3d4e5f6`:      `device <id> lock <id>`,
		// Words that only look a bit like hex, and architectures, stay.
		`no space left on device for arm64 (decade facade)`: `no space left on device for arm64 (decade facade)`,
		"":    "(no message)",
		"   ": "(no message)",
	} {
		if got := failureReason(in); got != want {
			t.Errorf("failureReason(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// A deployment's failures grouped by reason, with what the devices in a
// group share.
func TestDeploymentFailureGroups(t *testing.T) {
	_, ts := setup(t)
	type dev struct{ id, key string }
	enroll := func(customer, arch string) dev {
		t.Helper()
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
		var er api.EnrollResponse
		if c := call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: arch}}, &er); c != 200 {
			t.Fatalf("enroll: %d", c)
		}
		return dev{er.DeviceID, er.DeviceKey}
	}
	beat := func(d dev, arch, v string) *api.UpdateInstruction {
		t.Helper()
		var hr api.HeartbeatResponse
		if c := call(t, ts, d.key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: arch}, Packages: map[string]string{"app": v}}, &hr); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		return hr.Update
	}
	var devs []dev
	for i := range 5 {
		arch := "amd64"
		if i == 2 {
			arch = "arm64"
		}
		cust := "acme"
		if i >= 3 {
			cust = "globex"
		}
		d := enroll(cust, arch)
		beat(d, arch, "1.0")
		devs = append(devs, d)
	}
	rel := upload(t, ts, "app", "2.0.0")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{100}, MaxFailureRate: 1, MinSamples: 100}}, &d)
	for i, dv := range devs {
		arch := "amd64"
		if i == 2 {
			arch = "arm64"
		}
		if beat(dv, arch, "1.0") == nil {
			t.Fatalf("device %d wasn't offered the update", i)
		}
	}
	report := func(dv dev, status, msg string) {
		t.Helper()
		if c := call(t, ts, dv.key, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: status, Message: msg}, nil); c/100 != 2 {
			t.Fatalf("report: %d", c)
		}
	}
	// Three can't reach the server for the artifact (each with its own
	// address and URL), one rolls back, one succeeds.
	for i := range 3 {
		report(devs[i], api.UpdateFailed, fmt.Sprintf(`download: Get "https://fleet.example.com/artifacts/%s": dial tcp 10.0.%d.5:443: connect: connection refused`, rel.ID, i))
	}
	report(devs[3], api.UpdateRolledBack, `health check "app" failed after the update: exit status 3`)
	report(devs[4], api.UpdateSucceeded, "")

	var det deploymentDetail
	if c := call(t, ts, admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det); c != 200 {
		t.Fatalf("get: %d", c)
	}
	if len(det.Failures) != 2 {
		t.Fatalf("%d failure groups, want 2: %+v", len(det.Failures), det.Failures)
	}
	g := det.Failures[0]
	if g.Count != 3 || g.Reason != `download: Get "<url>": dial tcp <addr>: connect: connection refused` || g.Statuses[api.UpdateFailed] != 3 ||
		len(g.Devices) != 3 || g.FromVersions["1.0"] != 3 || g.Platforms["linux/amd64"] != 2 || g.Platforms["linux/arm64"] != 1 ||
		g.Customers["acme"] != 3 || g.LastAt.IsZero() {
		t.Errorf("download failures: %+v", g)
	}
	if !strings.Contains(g.Example, `dial tcp 10.0.`) {
		t.Errorf("example %q isn't one device's message", g.Example)
	}
	g = det.Failures[1]
	if g.Count != 1 || g.Statuses[api.UpdateRolledBack] != 1 || g.Devices[0] != devs[3].id || g.Customers["globex"] != 1 ||
		g.Reason != `health check "app" failed after the update: exit status N` {
		t.Errorf("rollback: %+v", g)
	}

	// A deployment with no failures has an empty list, not null.
	var raw map[string]any
	rel3 := upload(t, ts, "app", "3.0.0")
	var d3 api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel3.ID}, &d3)
	call(t, ts, admin, "GET", "/api/v1/deployments/"+d3.ID, nil, &raw)
	if f, ok := raw["failures"].([]any); !ok || len(f) != 0 {
		t.Errorf("failures with none: %#v", raw["failures"])
	}
}

// The summary stays a summary however many devices fail.
func TestFailureGroupsBounded(t *testing.T) {
	var ups []*api.DeviceUpdate
	for i := range 500 {
		// Dozens of distinct reasons (letters, so they don't fold into one).
		ups = append(ups, &api.DeviceUpdate{DeviceID: fmt.Sprintf("dev_%d", i), Status: api.UpdateFailed,
			Message: "hook failed: " + string(rune('a'+i%26)) + string(rune('a'+i%30/26))})
	}
	gs := failureGroups(ups, func(string) *api.Device { return nil }, "")
	if len(gs) != maxFailureGroups {
		t.Fatalf("%d groups", len(gs))
	}
	for _, g := range gs {
		if len(g.Devices) > maxGroupDevices || g.Count < len(g.Devices) || g.Customers != nil {
			t.Fatalf("group %+v", g)
		}
	}
}
