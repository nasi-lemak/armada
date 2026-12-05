package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestConfigAlerts(t *testing.T) {
	e := setupAlerts(t)
	var p api.ConfigProfile
	call(t, e.ts, admin, "POST", "/api/v1/config-profiles", api.ConfigProfile{Name: "kiosk", Kind: api.ConfigFiles, Target: "kiosk", Enabled: true, OnDrift: api.DriftReport,
		Files: []api.ConfigFile{{Name: "kiosk.conf", Content: "x\n"}}}, &p)
	e.rule(t, api.AlertRule{Name: "Config", Condition: api.ConditionConfig, ForMinutes: 15, NotifyResolved: true})
	hb := func(states []api.ConfigState) *api.ConfigSync {
		var resp api.HeartbeatResponse
		call(t, e.ts, e.key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, Config: states}, &resp)
		return resp.Config
	}
	want := hb([]api.ConfigState{}).Items[0]
	state := func(status, msg string) []api.ConfigState {
		return []api.ConfigState{{Key: want.Key, Hash: want.Hash, Status: status, Message: msg, ProfileID: p.ID, UpdatedAt: e.clock}}
	}

	// Drifted, and the profile leaves it: fires once it has lasted 15 minutes.
	hb(state(api.ConfigDrifted, "changed on the device: kiosk.conf"))
	e.tick(t)
	none(t, e.hook)
	e.clock = e.clock.Add(10 * time.Minute)
	hb(state(api.ConfigDrifted, "changed on the device: kiosk.conf"))
	e.tick(t)
	none(t, e.hook)
	e.clock = e.clock.Add(6 * time.Minute)
	e.tick(t)
	n := notification(t, next(t, e.hook))
	if n.Rule != "Config" || !strings.Contains(n.Summary, "kiosk-07: configuration files:kiosk was changed on the device: kiosk.conf; left as is") {
		t.Fatalf("drift alert: %+v", n)
	}
	// Put back: resolves.
	hb(state(api.ConfigApplied, ""))
	e.tick(t)
	if n := notification(t, next(t, e.hook)); n.Status != api.AlertResolved {
		t.Fatalf("resolve: %+v", n)
	}

	// A failure that is retried (new timestamps each time) still counts from the start.
	for i := 0; i < 4; i++ {
		hb(state(api.ConfigFailed, "reload: exit status 1"))
		e.tick(t)
		e.clock = e.clock.Add(5 * time.Minute)
	}
	e.tick(t)
	if n := notification(t, next(t, e.hook)); !strings.Contains(n.Summary, "files:kiosk failed to apply: reload: exit status 1") {
		t.Fatalf("failure alert: %+v", n)
	}

	// Client rules can't watch configuration.
	if code := call(t, e.ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "x", Enabled: true, Condition: api.ConditionConfig,
		Channels: []string{e.chID}, ClientScope: api.Selector{Labels: map[string]string{"site": "sg"}}}, nil); code != 400 {
		t.Errorf("client config rule: %d", code)
	}
}
