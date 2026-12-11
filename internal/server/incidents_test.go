package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A site outage pages once: the offline devices' own alerts are grouped
// under it, form one incident with it, and are acknowledged together. When
// the site recovers, a device still offline is notified on its own; those
// that came back resolve without a "resolved" for a page never sent.
func TestIncidentGroupsSiteOutage(t *testing.T) {
	e := setupAlerts(t)
	e.rule(t, api.AlertRule{Name: "Offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 5, NotifyResolved: true})
	e.rule(t, api.AlertRule{Name: "Site down", Condition: api.ConditionSiteOutage, GroupBy: "site", MinDevices: 3, MinPercent: 60, NotifyResolved: true})
	var tok, tokKL api.EnrollmentToken
	call(t, e.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"site": "sg"}}, &tok)
	call(t, e.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"site": "kl"}}, &tokKL)
	keys := []string{e.key}
	for i, tk := range []string{tok.Token, tok.Token, tok.Token, tokKL.Token} {
		var er api.EnrollResponse
		call(t, e.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tk, Name: "dev-" + string(rune('a'+i)), Info: api.DeviceInfo{OS: "linux"}}, &er)
		keys = append(keys, er.DeviceKey)
	}
	beat := func(ks ...string) {
		for _, k := range ks {
			call(t, e.ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, nil)
		}
	}
	beat(keys...)
	// Ten minutes on only dev-c (sg) checks in: three of four sg devices
	// and the lone kl device are offline.
	e.clock = e.clock.Add(10 * time.Minute)
	beat(keys[3])
	e.tick(t)
	got := map[string]api.AlertNotification{}
	for range 2 {
		n := notification(t, next(t, e.hook))
		got[n.Rule] = n
	}
	none(t, e.hook) // not one page per sg device
	if n := got["Site down"]; n.Status != api.AlertFiring || !strings.Contains(n.Summary, "3 of 4 devices at site=sg") {
		t.Fatalf("site outage: %+v", got)
	}
	if n := got["Offline"]; n.Status != api.AlertFiring || n.DeviceName != "dev-d" {
		t.Fatalf("the kl device is not part of an outage and pages alone: %+v", got)
	}
	var alerts []api.Alert
	call(t, e.ts, admin, "GET", "/api/v1/alerts?status=firing", nil, &alerts)
	grouped := 0
	for _, a := range alerts {
		if a.GroupedUnder != "" {
			grouped++
			if a.Condition != api.ConditionDeviceOffline || a.DeviceName == "dev-d" {
				t.Fatalf("wrongly grouped: %+v", a)
			}
		}
	}
	if len(alerts) != 5 || grouped != 3 {
		t.Fatalf("want 5 firing, 3 grouped: %d, %d", len(alerts), grouped)
	}
	e.tick(t)
	none(t, e.hook) // grouped alerts don't repeat or page later either

	var inc []api.Incident
	call(t, e.ts, admin, "GET", "/api/v1/incidents", nil, &inc)
	if len(inc) != 2 {
		t.Fatalf("incidents: %+v", inc)
	}
	site := inc[0]
	if site.RootAlertID == "" || site.Alerts != 4 || site.Devices != 3 || site.Condition != api.ConditionSiteOutage ||
		!strings.Contains(site.Summary, "site=sg") || len(site.AlertIDs) != 4 {
		t.Fatalf("site incident: %+v", site)
	}
	if inc[1].Alerts != 1 || inc[1].Devices != 1 || inc[1].DeviceNames[0] != "dev-d" {
		t.Fatalf("kl incident: %+v", inc[1])
	}

	// One acknowledgement covers the incident; viewers can't.
	call(t, e.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "v@example.com", Role: api.RoleViewer, Password: "viewer-password"}, nil)
	var viewer api.LoginResponse
	call(t, e.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "v@example.com", Password: "viewer-password"}, &viewer)
	var res api.BulkAckResult
	if code := call(t, e.ts, viewer.Token, "POST", "/api/v1/alerts/ack", api.BulkAckRequest{IDs: site.AlertIDs}, nil); code != 403 {
		t.Fatalf("viewer acknowledged: %d", code)
	}
	ids := append(slices.Clone(site.AlertIDs), "alr_missing")
	if code := call(t, e.ts, admin, "POST", "/api/v1/alerts/ack", api.BulkAckRequest{IDs: ids, Note: "ISP ticket 4411"}, &res); code != 200 ||
		len(res.Acked) != 4 || len(res.Skipped) != 1 || res.Skipped[0].Reason != "alert not found" {
		t.Fatalf("bulk ack: %d %+v", code, res)
	}
	call(t, e.ts, admin, "POST", "/api/v1/alerts/ack", api.BulkAckRequest{IDs: site.AlertIDs[:1]}, &res)
	if len(res.Acked) != 0 || !strings.HasPrefix(res.Skipped[0].Reason, "already acknowledged") {
		t.Fatalf("second ack: %+v", res)
	}
	inc = nil
	call(t, e.ts, admin, "GET", "/api/v1/incidents", nil, &inc)
	if len(inc) != 2 || inc[0].Acked != 0 || inc[0].RootAlertID != "" || inc[1].Key != site.Key || inc[1].Acked != 4 {
		t.Fatalf("the unacknowledged incident should sort first: %+v", inc)
	}
	for _, bad := range []api.BulkAckRequest{{}, {IDs: make([]string, maxBulkAck+1)}, {IDs: []string{"x"}, Note: strings.Repeat("n", 501)}} {
		if code := call(t, e.ts, admin, "POST", "/api/v1/alerts/ack", bad, nil); code != 400 {
			t.Fatalf("bad bulk ack accepted: %d", code)
		}
	}

	// kiosk-07 and dev-a come back: 1 of 4 sg devices is offline, below
	// the thresholds. The site resolves; dev-b, still offline, now pages.
	beat(keys[0], keys[1], keys[3])
	e.tick(t)
	got = map[string]api.AlertNotification{}
	for range 2 {
		n := notification(t, next(t, e.hook))
		got[n.Rule] = n
	}
	none(t, e.hook) // no "resolved" for kiosk-07 and dev-a, which never paged
	if got["Site down"].Status != api.AlertResolved {
		t.Fatalf("site: %+v", got)
	}
	if n := got["Offline"]; n.Status != api.AlertFiring || n.DeviceName != "dev-b" {
		t.Fatalf("dev-b on its own: %+v", got)
	}
	alerts = nil
	call(t, e.ts, admin, "GET", "/api/v1/alerts?status=firing", nil, &alerts)
	for _, a := range alerts {
		if a.GroupedUnder != "" {
			t.Fatalf("still grouped: %+v", a)
		}
	}
}

// Grouping must not cost anyone a page: only under a site rule of the same
// client that reaches every channel the device rule would.
func TestSiteOutageCovers(t *testing.T) {
	site := &api.AlertRule{Channels: []string{"ops"}, Escalation: []api.EscalationStep{{AfterMinutes: 15, Channels: []string{"oncall"}}}}
	for _, c := range []struct {
		dev  api.AlertRule
		want bool
	}{
		{api.AlertRule{Channels: []string{"ops"}}, true},
		{api.AlertRule{}, true},
		{api.AlertRule{Channels: []string{"ops"}, Escalation: []api.EscalationStep{{Channels: []string{"oncall"}}}}, true},
		{api.AlertRule{Channels: []string{"ops", "client-mail"}}, false},
		{api.AlertRule{Channels: []string{"ops"}, Escalation: []api.EscalationStep{{Channels: []string{"boss"}}}}, false},
		{api.AlertRule{Channels: []string{"ops"}, ClientScope: api.Selector{Labels: map[string]string{"customer": "acme"}}}, false},
	} {
		if got := covers(site, &c.dev); got != c.want {
			t.Errorf("covers(%+v) = %v", c.dev, got)
		}
	}
}

// Alerts from one rule with the same reason that start together are one
// incident; the same reason hours later, or another reason, is another.
func TestIncidentClustering(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	health := func(id, dev, msg string, at time.Duration, sev string) *api.Alert {
		return &api.Alert{ID: id, RuleID: "rul_h", RuleName: "Disk", Condition: api.ConditionHealth, Key: "rul_h/" + dev,
			DeviceID: "dev_" + dev, DeviceName: dev, Summary: dev + ": " + msg, Severity: sev, StartedAt: t0.Add(at), UpdatedAt: t0.Add(at)}
	}
	alerts := []*api.Alert{
		health("a1", "kiosk-1", "disk (critical): 97% used", 0, api.HealthCritical),
		health("a2", "kiosk-2", "disk (critical): 95% used", 10*time.Minute, api.HealthCritical),
		health("a3", "kiosk-3", "disk (critical): 99% used", 35*time.Minute, api.HealthWarning), // chained via a2
		health("a4", "kiosk-4", "disk (critical): 96% used", 4*time.Hour, api.HealthCritical),
		health("a5", "kiosk-5", "memory (critical): 98% used", 5*time.Minute, api.HealthCritical),
		{ID: "a6", RuleID: "rul_o", RuleName: "Offline", Condition: api.ConditionDeviceOffline, DeviceID: "dev_x", DeviceName: "x",
			Summary: "x has not checked in for 3h", Severity: api.HealthCritical, StartedAt: t0, UpdatedAt: t0},
		{ID: "a7", RuleID: "rul_o", RuleName: "Offline", Condition: api.ConditionDeviceOffline, DeviceID: "dev_y", DeviceName: "y",
			Summary: "y has not checked in for 12m", Severity: api.HealthCritical, StartedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)},
	}
	inc := incidents(alerts)
	byFirst := map[string]api.Incident{}
	for _, i := range inc {
		byFirst[i.AlertIDs[0]] = i
	}
	if len(inc) != 4 {
		t.Fatalf("want 4 incidents: %+v", inc)
	}
	if d := byFirst["a1"]; d.Alerts != 3 || d.Severity != api.HealthCritical || !slices.Equal(d.DeviceNames, []string{"kiosk-1", "kiosk-2", "kiosk-3"}) ||
		d.Summary != "3 alerts on 3 devices: disk (critical): N% used" || !d.StartedAt.Equal(t0) {
		t.Fatalf("disk incident: %+v", d)
	}
	if d := byFirst["a4"]; d.Alerts != 1 || d.Summary != "kiosk-4: disk (critical): 96% used" {
		t.Fatalf("later disk alert: %+v", d)
	}
	if d := byFirst["a6"]; d.Alerts != 2 || d.Summary != "2 alerts on 2 devices: not checking in" {
		t.Fatalf("offline incident: %+v", d)
	}
	if inc[0].Alerts != 3 || inc[len(inc)-1].Alerts != 1 {
		t.Fatalf("largest critical first: %+v", inc)
	}
}
