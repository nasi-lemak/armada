package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A rollout's page names its devices, says which of them it is still
// waiting for (offline ones first), and keeps its story when thousands of
// devices succeed.
func TestDeploymentDetailNamesAndWaiting(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now()
	s.now = func() time.Time { return clock }
	rel := upload(t, ts, "pos", "2.0.0")
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	keys, ids := map[string]string{}, map[string]string{}
	beat := func(name, version string) bool {
		t.Helper()
		var hb api.HeartbeatResponse
		if c := call(t, ts, keys[name], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"},
			Packages: map[string]string{"pos": version}}, &hb); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		return hb.Update != nil
	}
	for _, n := range []string{"a-done", "b-failed", "c-online", "d-dark", "e-has-it"} {
		var en api.EnrollResponse
		if c := call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: n, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &en); c/100 != 2 {
			t.Fatalf("enroll: %d", c)
		}
		keys[n], ids[n] = en.DeviceKey, en.DeviceID
		beat(n, map[bool]string{true: "2.0.0", false: "1.0.0"}[n == "e-has-it"])
	}
	clock = clock.Add(2 * s.cfg.OfflineAfter) // d-dark stays silent
	for _, n := range []string{"a-done", "b-failed", "c-online"} {
		beat(n, "1.0.0")
	}
	var dep api.Deployment
	if c := call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}, &dep); c/100 != 2 {
		t.Fatalf("deployment: %d", c)
	}
	for n, status := range map[string]string{"a-done": api.UpdateSucceeded, "b-failed": api.UpdateRolledBack} {
		if !beat(n, "1.0.0") {
			t.Fatalf("%s: no offer", n)
		}
		if c := call(t, ts, keys[n], "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: dep.ID, Status: status, Message: "exit 3"}, nil); c != 200 {
			t.Fatalf("report: %d", c)
		}
	}
	for i := range 300 {
		s.event(t.Context(), "update.succeeded", "", dep.ID, fmt.Sprintf("another device %d", i))
	}

	var det struct {
		deploymentDetail
		Deployment api.Deployment `json:"deployment"`
	}
	if c := call(t, ts, admin, "GET", "/api/v1/deployments/"+dep.ID, nil, &det); c != 200 {
		t.Fatalf("detail: %d", c)
	}
	if det.DeviceNames[ids["a-done"]] != "a-done" || det.DeviceNames[ids["b-failed"]] != "b-failed" || len(det.DeviceNames) != 2 {
		t.Errorf("names: %v", det.DeviceNames)
	}
	var waiting []string
	for _, w := range det.Waiting {
		waiting = append(waiting, w.Name+" "+w.Status+" "+w.Installed)
	}
	if got := strings.Join(waiting, ", "); got != "d-dark offline 1.0.0, c-online online 1.0.0" || det.WaitingTotal != 2 {
		t.Errorf("waiting: %q of %d", got, det.WaitingTotal)
	}
	var successes, failed, created int
	for _, e := range det.Events {
		switch e.Type {
		case "update.succeeded":
			successes++
		case "update.rolled_back":
			failed++
			if !strings.Contains(e.Message, "b-failed: pos 2.0.0 rolled back (exit 3)") {
				t.Errorf("message: %q", e.Message)
			}
		case "deployment.created":
			created++
		}
	}
	if successes != 100 || failed != 1 || created != 1 {
		t.Errorf("events: %d successes, %d failed, %d created", successes, failed, created)
	}
}

// Devices in critical health are listed on their own only when no alert
// tells about them, and long lists of incidents are cut with a count.
func TestAttentionIncidents(t *testing.T) {
	s, ts := setup(t)
	ctx := t.Context()
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	var ids []string
	for i := range 8 {
		var en api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: fmt.Sprintf("till-%d", i), Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &en)
		if c := call(t, ts, en.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"},
			Health: []api.CheckResult{{Name: "disk /", Kind: "disk_space", Status: api.HealthCritical, Message: "97% used"}}}, nil); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		ids = append(ids, en.DeviceID)
	}
	// Seven of the eight have an alert, each for a different reason.
	words := []string{"one", "two", "three", "four", "five", "six", "seven"}
	for i, w := range words {
		a := &api.Alert{ID: "alr_" + w, Key: "k" + w, RuleID: "rul_x", RuleName: "Unhealthy", Condition: api.ConditionHealth, Severity: api.HealthCritical,
			Status: api.AlertFiring, DeviceID: ids[i], DeviceName: fmt.Sprintf("till-%d", i), Summary: fmt.Sprintf("till-%d: check %s failed", i, w),
			Count: 1, StartedAt: s.now(), UpdatedAt: s.now()}
		if err := s.store.PutAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	var a api.Attention
	if c := call(t, ts, admin, "GET", "/api/v1/attention", nil, &a); c != 200 {
		t.Fatalf("attention: %d", c)
	}
	var alerts []string
	var health int
	for _, it := range a.Items {
		switch it.Kind {
		case "alerts":
			alerts = append(alerts, it.Title)
		case "health":
			health += it.Count
			if !strings.Contains(it.Title, "no alert") || !strings.Contains(it.Detail, "till-7") {
				t.Errorf("uncovered device: %+v", it)
			}
		}
	}
	if len(alerts) != maxIncidentItems+1 || alerts[maxIncidentItems] != "2 more critical incidents" || health != 1 {
		t.Errorf("incidents %q, %d devices without an alert", alerts, health)
	}
}

// A device says when Armada has it updating or restarting, until that has
// taken too long to explain anything.
func TestDeviceBusy(t *testing.T) {
	r := newIncidentRig(t)
	rel := upload(t, r.ts, "pos", "2.0.0")
	r.enroll(t, nil, map[string]string{"pos": "1.0.0"}, "d1", "d2", "d3")
	busy := func() string {
		var devs []api.Device
		call(t, r.ts, admin, "GET", "/api/v1/devices", nil, &devs)
		out := ""
		for _, d := range devs {
			if d.Busy != nil {
				out += d.Name + " " + d.Busy.What + " " + d.Busy.Detail + ";"
			}
		}
		return out
	}
	beat := func(n string) {
		call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"pos": "1.0.0"}}, nil)
	}
	var dep api.Deployment
	if c := call(t, r.ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}, &dep); c/100 != 2 {
		t.Fatalf("deployment: %d", c)
	}
	beat("d1")
	if got := busy(); got != "" {
		t.Fatalf("only offered: %q", got)
	}
	call(t, r.ts, r.keys["d1"], "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: dep.ID, Status: api.UpdateInstalling}, nil)
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+r.ids["d2"]+"/actions", api.CreateActionRequest{Type: api.ActionReboot}, nil)
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+r.ids["d3"]+"/actions", api.CreateActionRequest{Type: api.ActionRestartAgent}, nil)
	if got := busy(); got != "d1 updating pos 2.0.0;" {
		t.Fatalf("a queued reboot isn't one: %q", got)
	}
	beat("d2") // takes the reboot
	beat("d3")
	if got := busy(); got != "d1 updating pos 2.0.0;d2 restarting ;" {
		t.Fatalf("both: %q", got)
	}
	r.pass(busyFor + time.Minute)
	if got := busy(); got != "" {
		t.Fatalf("half an hour later: %q", got)
	}
}
