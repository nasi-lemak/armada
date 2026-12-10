package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestOnCallRotation(t *testing.T) {
	r := &api.Rotation{Members: []string{"ann", "bob", "cy"}, Start: "2026-12-07", ShiftDays: 7, HandoverAt: "09:00", TimeZone: "Asia/Singapore"}
	sg, _ := time.LoadLocation("Asia/Singapore")
	at := func(s string) time.Time {
		t, err := time.ParseInLocation("2006-01-02 15:04", s, sg)
		if err != nil {
			panic(err)
		}
		return t
	}
	for when, want := range map[string]string{
		"2026-12-01 12:00": "ann", // before the rotation starts: the first member
		"2026-12-07 08:59": "ann",
		"2026-12-07 09:00": "ann",
		"2026-12-14 08:59": "ann", // a week later, just before handover
		"2026-12-14 09:00": "bob",
		"2026-12-21 10:00": "cy",
		"2026-12-28 09:00": "ann", // and round again
	} {
		if got, _ := onCall(r, at(when)); got != want {
			t.Errorf("%s: %s on call, want %s", when, got, want)
		}
	}
	if _, until := onCall(r, at("2026-12-15 12:00")); !until.Equal(at("2026-12-21 09:00")) {
		t.Errorf("bob's shift ends %v", until)
	}
	// Daylight saving time doesn't move the handover.
	ny := &api.Rotation{Members: []string{"ann", "bob"}, Start: "2027-03-08", ShiftDays: 7, HandoverAt: "09:00", TimeZone: "America/New_York"}
	nyc, _ := time.LoadLocation("America/New_York")
	if got, _ := onCall(ny, time.Date(2027, 3, 15, 8, 59, 0, 0, nyc)); got != "ann" {
		t.Errorf("before handover after DST: %s", got)
	}
	if got, _ := onCall(ny, time.Date(2027, 3, 15, 9, 0, 0, 0, nyc)); got != "bob" {
		t.Errorf("at handover after DST: %s", got)
	}
}

func TestQuietHoursHoldAndSummarise(t *testing.T) {
	e := setupAlerts(t)
	// The test clock starts at whatever time it is; make it 23:00 UTC.
	e.clock = time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC) // a Monday night
	var list []api.NotificationChannel
	call(t, e.ts, admin, "GET", "/api/v1/channels", nil, &list)
	ch := list[0]
	ch.Webhook.Secret, ch.Webhook.Headers = "", nil
	ch.Schedule = &api.ChannelSchedule{Hours: "08:00-18:00", Days: []string{"mon", "tue", "wed", "thu", "fri"}, TimeZone: "UTC"}
	if code := call(t, e.ts, admin, "PUT", "/api/v1/channels/"+ch.ID, ch, nil); code != 200 {
		t.Fatalf("set schedule: %d", code)
	}
	call(t, e.ts, admin, "GET", "/api/v1/channels", nil, &list)
	if !list[0].QuietNow {
		t.Errorf("not quiet at 23:00: %+v", list[0])
	}
	e.rule(t, api.AlertRule{Name: "Kiosk offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 10, NotifyResolved: true})
	e.heartbeat(t, nil) // the device checks in at 23:00
	e.clock = e.clock.Add(11 * time.Minute)
	e.tick(t)
	none(t, e.hook) // fired at night: held
	// It comes back during the night: fired and resolved while quiet.
	e.heartbeat(t, nil)
	e.tick(t)
	none(t, e.hook)
	// Another alert that is still firing in the morning.
	e.rule(t, api.AlertRule{Name: "Disk failing", Condition: api.ConditionHealth, MinSeverity: api.HealthWarning})
	e.heartbeat(t, []api.CheckResult{{Name: "disk /", Kind: "disk_space", Status: api.HealthWarning}})
	e.tick(t)
	none(t, e.hook)

	// 08:00 Tuesday: the still-firing alert, then one summary.
	e.clock = time.Date(2026, 12, 8, 8, 0, 30, 0, time.UTC)
	e.heartbeat(t, []api.CheckResult{{Name: "disk /", Kind: "disk_space", Status: api.HealthWarning}})
	e.tick(t)
	got := map[string]api.AlertNotification{}
	for i := 0; i < 2; i++ {
		n := notification(t, next(t, e.hook))
		got[n.Status] = n
	}
	if n := got[api.AlertFiring]; n.Rule != "Disk failing" {
		t.Errorf("morning alert: %+v", got)
	}
	if n := got["summary"]; !strings.Contains(n.Summary, "1 alert(s) fired and resolved on their own: Kiosk offline") {
		t.Errorf("summary: %+v", got["summary"])
	}
	none(t, e.hook)
	e.tick(t)
	none(t, e.hook) // delivered once
}

func TestCriticalAnytimeAndRotation(t *testing.T) {
	e := setupAlerts(t)
	e.clock = time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC)
	bobHook, bob := captureServer(t)
	var bobCh, rot api.NotificationChannel
	call(t, e.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "bob", Type: "webhook", Webhook: &api.WebhookConfig{URL: bobHook.URL}}, &bobCh)
	for name, bad := range map[string]api.Rotation{
		"no members":   {Start: "2026-12-07"},
		"bad start":    {Members: []string{bobCh.ID}, Start: "next monday"},
		"bad member":   {Members: []string{"chn_nope"}, Start: "2026-12-07"},
		"long shift":   {Members: []string{bobCh.ID}, Start: "2026-12-07", ShiftDays: 90},
		"bad timezone": {Members: []string{bobCh.ID}, Start: "2026-12-07", TimeZone: "Mars/Olympus"},
	} {
		if code := call(t, e.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "x", Type: "rotation", Rotation: &bad}, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// ops (e.chID) this week, bob next week; quiet at night except for critical alerts.
	if code := call(t, e.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "on-call", Type: "rotation",
		Rotation: &api.Rotation{Members: []string{e.chID, bobCh.ID}, Start: "2026-12-07", TimeZone: "UTC"},
		Schedule: &api.ChannelSchedule{Hours: "08:00-22:00", TimeZone: "UTC", CriticalAnytime: true}}, &rot); code != 201 {
		t.Fatalf("rotation: %d", code)
	}
	var list []api.NotificationChannel
	call(t, e.ts, admin, "GET", "/api/v1/channels", nil, &list)
	for _, c := range list {
		if c.ID == rot.ID && !strings.HasPrefix(c.OnCallNow, "ops until Mon 14 Dec 09:00") {
			t.Errorf("on call now: %q", c.OnCallNow)
		}
	}
	if code := call(t, e.ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "Kiosk offline", Enabled: true, Condition: api.ConditionDeviceOffline,
		OfflineMinutes: 10, Channels: []string{rot.ID}}, nil); code != 201 {
		t.Fatal("rule")
	}
	e.heartbeat(t, nil)
	e.clock = e.clock.Add(11 * time.Minute)
	e.tick(t)
	// Offline is critical: it goes out at night, to this week's member.
	if n := notification(t, next(t, e.hook)); n.Rule != "Kiosk offline" || n.Severity != api.HealthCritical {
		t.Fatalf("critical at night: %+v", n)
	}
	none(t, bob)
	// Next week bob is on call.
	e.clock = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	e.heartbeat(t, nil)
	e.tick(t)
	e.clock = e.clock.Add(11 * time.Minute)
	e.tick(t)
	if n := notification(t, next(t, bob)); n.Rule != "Kiosk offline" {
		t.Fatalf("bob's week: %+v", n)
	}
	// Testing the rotation reaches whoever is on call.
	if code := call(t, e.ts, admin, "POST", "/api/v1/channels/"+rot.ID+"/test", nil, nil); code != 200 {
		t.Errorf("test: %d", code)
	}
	if n := notification(t, next(t, bob)); n.Status != "test" {
		t.Errorf("test went to %+v", n)
	}
}
