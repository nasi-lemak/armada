package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestAlertEscalation(t *testing.T) {
	e := setupAlerts(t)
	l2hook, l2 := captureServer(t)
	l3hook, l3 := captureServer(t)
	var c2, c3 api.NotificationChannel
	call(t, e.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "L2 engineers", Type: "webhook", Webhook: &api.WebhookConfig{URL: l2hook.URL}}, &c2)
	call(t, e.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "L3 on-call", Type: "webhook", Webhook: &api.WebhookConfig{URL: l3hook.URL}}, &c3)

	// Steps must be later and later, and name real channels.
	bad := api.AlertRule{Name: "x", Condition: api.ConditionDeviceOffline, Enabled: true, Channels: []string{e.chID},
		Escalation: []api.EscalationStep{{AfterMinutes: 30, Channels: []string{c2.ID}}, {AfterMinutes: 15, Channels: []string{c3.ID}}}}
	if code := call(t, e.ts, admin, "POST", "/api/v1/alert-rules", bad, nil); code != 400 {
		t.Errorf("steps out of order: %d", code)
	}
	bad.Escalation = []api.EscalationStep{{AfterMinutes: 15, Channels: []string{"chn_nope"}}}
	if code := call(t, e.ts, admin, "POST", "/api/v1/alert-rules", bad, nil); code != 400 {
		t.Errorf("unknown channel: %d", code)
	}

	e.rule(t, api.AlertRule{Name: "Kiosk offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 10, NotifyResolved: true,
		Escalation: []api.EscalationStep{{AfterMinutes: 15, Channels: []string{c2.ID}, Label: "L2"}, {AfterMinutes: 60, Channels: []string{c3.ID}, Label: "L3"}}})
	e.clock = e.clock.Add(11 * time.Minute)
	e.tick(t)
	if n := notification(t, next(t, e.hook)); n.Escalation != "" {
		t.Fatalf("first notification: %+v", n)
	}
	none(t, l2)
	// 15 minutes after it started, nobody has acknowledged: L2 hears.
	e.clock = e.clock.Add(16 * time.Minute)
	e.tick(t)
	n := notification(t, next(t, l2))
	if n.Escalation != "L2" || n.Status != api.AlertFiring {
		t.Fatalf("L2: %+v", n)
	}
	if title := notificationTitle(n); !strings.Contains(title, "ESCALATED TO L2") {
		t.Errorf("title %q", title)
	}
	none(t, e.hook) // the first channel isn't told again
	e.tick(t)
	none(t, l2) // once per step
	var alerts []api.Alert
	call(t, e.ts, admin, "GET", "/api/v1/alerts?status=firing", nil, &alerts)
	if len(alerts) != 1 || alerts[0].EscalationLevel != 1 {
		t.Fatalf("alert: %+v", alerts)
	}
	// Someone acknowledges: L3 is never called.
	if code := call(t, e.ts, admin, "POST", "/api/v1/alerts/"+alerts[0].ID+"/ack", api.AckRequest{Note: "on it"}, nil); code != 200 {
		t.Fatalf("ack: %d", code)
	}
	e.clock = e.clock.Add(2 * time.Hour)
	e.tick(t)
	none(t, l3)
	// Resolving tells everyone it reached.
	e.heartbeat(t, nil)
	e.tick(t)
	for name, ch := range map[string]chan received{"first": e.hook, "L2": l2} {
		if n := notification(t, next(t, ch)); n.Status != api.AlertResolved {
			t.Errorf("%s channel: %+v", name, n)
		}
	}
	none(t, l3)
	var evs []api.Event
	call(t, e.ts, admin, "GET", "/api/v1/events?type=alert.escalated", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "escalated to L2 after 15 minutes") {
		t.Errorf("events: %+v", evs)
	}
}
