package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The device page lists what needs doing on the device, most urgent first,
// and follows the device's state: an acknowledged alert is no longer
// urgent, a long silence is, and maintenance makes it expected.
func TestDeviceAttention(t *testing.T) {
	e := setupAlerts(t)
	get := func() []api.AttentionItem {
		t.Helper()
		var det struct {
			Attention []api.AttentionItem `json:"attention"`
		}
		if code := call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID, nil, &det); code != 200 {
			t.Fatalf("get device: %d", code)
		}
		return det.Attention
	}
	kinds := func(items []api.AttentionItem) string {
		var k []string
		for _, it := range items {
			k = append(k, it.Kind+":"+it.Severity)
		}
		return strings.Join(k, " ")
	}

	e.heartbeat(t, nil)
	if got := get(); len(got) != 0 {
		t.Fatalf("a healthy device needs nothing: %+v", got)
	}

	e.rule(t, api.AlertRule{Name: "Disk", Condition: api.ConditionHealth, MinSeverity: api.HealthWarning})
	e.heartbeat(t, []api.CheckResult{
		{Name: "disk /", Kind: "storage", Status: api.HealthCritical, Message: "99% full"},
		{Name: "temperature cpu", Kind: "temperature", Status: api.HealthWarning, Message: "81 °C"},
	})
	e.tick(t)
	got := get()
	if kinds(got) != "alerts:critical health:critical health:warning" {
		t.Fatalf("health problems: %s", kinds(got))
	}
	if got[0].Title != "1 alert firing" || got[0].Detail != "Disk" || !strings.HasPrefix(got[0].Link, "#/incidents/alr_") || got[2].Title != "1 health check warning" || !strings.Contains(got[1].Detail, "disk /: 99% full") {
		t.Fatalf("details: %+v", got)
	}

	// Acknowledged: someone is on it.
	var alerts []api.Alert
	call(t, e.ts, admin, "GET", "/api/v1/alerts?status=firing", nil, &alerts)
	call(t, e.ts, admin, "POST", "/api/v1/alerts/"+alerts[0].ID+"/ack", api.AckRequest{}, nil)
	if got := get(); kinds(got) != "health:critical health:warning alerts:info" {
		t.Fatalf("after ack: %s", kinds(got))
	}

	// Two days silent: critical. In maintenance: expected.
	e.clock = e.clock.Add(48 * time.Hour)
	got = get()
	if got[0].Kind != "offline" || got[0].Severity != api.AttentionCritical || got[0].Title != "Offline for 2 days" {
		t.Fatalf("offline: %+v", got[0])
	}
	call(t, e.ts, admin, "POST", "/api/v1/maintenance", api.Maintenance{Name: "Screen swap", Selector: api.Selector{DeviceIDs: []string{e.devID}},
		StartsAt: e.clock.Add(-time.Minute), EndsAt: ptr(e.clock.Add(time.Hour))}, nil)
	got = get()
	var offline, maint *api.AttentionItem
	for i := range got {
		switch got[i].Kind {
		case "offline":
			offline = &got[i]
		case "maintenance":
			maint = &got[i]
		}
	}
	if offline == nil || offline.Severity != api.AttentionInfo || maint == nil || !strings.HasPrefix(maint.Title, "In maintenance: Screen swap until") {
		t.Fatalf("maintenance: %+v", got)
	}

	// A spare isn't "offline": it's out of service.
	if code := call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/lifecycle", api.LifecycleRequest{State: api.LifecycleSpare}, nil); code != 200 {
		t.Fatalf("lifecycle: %d", code)
	}
	for _, it := range get() {
		if it.Kind == "offline" {
			t.Fatalf("a spare reported offline: %+v", it)
		}
	}
}

func TestDeviceAttentionItems(t *testing.T) {
	s, _ := setup(t)
	now := time.Now().UTC()
	day := func(n int) *int { return &n }
	det := &deviceDetail{
		Device: &api.Device{ID: "dev_x", Name: "kiosk", Status: "online", Lifecycle: api.LifecycleActive},
		Updates: []*api.DeviceUpdate{
			{Package: "myapp", Version: "1.1.0", Status: api.UpdateFailed, Message: "exit status 3", DeploymentID: "dep_1", UpdatedAt: now.Add(-2 * time.Hour)},
			{Package: "myapp", Version: "1.2.0", Status: api.UpdateRolledBack, Message: "health check failed", DeploymentID: "dep_2", UpdatedAt: now.Add(-time.Hour)},
			{Package: "fw", Version: "2.0", Status: api.UpdateFailed, DeploymentID: "dep_3", UpdatedAt: now.Add(-3 * time.Hour)},
			{Package: "fw", Version: "2.1", Status: api.UpdateSucceeded, DeploymentID: "dep_4", UpdatedAt: now},
		},
		Config:       []DeviceConfigView{{Key: "kiosk.conf", Status: api.ConfigDrifted}, {Key: "ntp", Status: api.ConfigFailed}, {Key: "motd", Status: "applied"}},
		Certificates: []*api.DeviceCert{{Target: "mqtt", DaysLeft: day(3)}, {Target: "web", DaysLeft: day(20)}, {Target: "vpn", DaysLeft: day(200)}},
		Actions:      []*api.Action{{Status: api.ActionQueued, CreatedAt: now.Add(-2 * time.Hour)}, {Status: api.ActionQueued, CreatedAt: now}},
		KeyRotation:  &api.KeyRotation{Pending: true},
	}
	got, err := s.deviceAttention(t.Context(), det, now)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, it := range got {
		titles = append(titles, it.Severity+" "+it.Title)
	}
	want := []string{
		"critical Certificates expired or about to",
		"warning Update to myapp 1.2.0 rolled back", // the latest per package; fw recovered
		"warning Configuration failed to apply",
		"warning Configuration changed on the device",
		"warning Certificates expire within 30 days",
		"info 1 action waiting over an hour",
		"info Key rotation pending",
	}
	if strings.Join(titles, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s", strings.Join(titles, "\n"))
	}
	if got[1].Link != "#/deployments/dep_2" || got[1].Detail != "health check failed" || got[0].Detail != "mqtt (3 days)" {
		t.Fatalf("details: %+v %+v", got[0], got[1])
	}
}
