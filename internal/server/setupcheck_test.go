package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestSetupCheck(t *testing.T) {
	backups := t.TempDir()
	s, ts := setupWith(t, func(c *Config) {
		c.Android.PublicURL = "http://fleet.example.com"
		c.Version = "1.3.0"
	})
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	check := func() map[string]api.SetupCheck {
		t.Helper()
		var rep api.SetupReport
		if code := call(t, ts, admin, "GET", "/api/v1/setup-check", nil, &rep); code != 200 {
			t.Fatalf("setup check: %d", code)
		}
		out := map[string]api.SetupCheck{}
		n := map[string]int{}
		for _, c := range rep.Checks {
			out[c.ID] = c
			n[c.Status]++
			if c.Status != api.SetupOK && c.Status != api.SetupInfo && c.Fix == "" {
				t.Errorf("%s: %s with no fix", c.ID, c.Status)
			}
		}
		if rep.OK != n[api.SetupOK] || rep.Warn != n[api.SetupWarn] || rep.Fail != n[api.SetupFail] {
			t.Errorf("counts %d/%d/%d, checks %v", rep.OK, rep.Warn, rep.Fail, n)
		}
		return out
	}
	expect := func(c api.SetupCheck, status, text string) {
		t.Helper()
		if c.Status != status || !strings.Contains(c.Detail, text) {
			t.Errorf("%s: %s %q, want %s containing %q", c.ID, c.Status, c.Detail, status, text)
		}
	}

	// A fresh server: almost everything is missing.
	got := check()
	expect(got["admin-token"], api.SetupWarn, "Only the shared admin token")
	expect(got["two-factor"], api.SetupInfo, "No users yet")
	expect(got["tls"], api.SetupFail, "plain HTTP (http://fleet.example.com)")
	expect(got["backups"], api.SetupFail, "Automatic backups are off")
	expect(got["alert-rules"], api.SetupFail, "Nobody is told when a device stops checking in (device_offline)")
	expect(got["channels"], api.SetupFail, "no notification channel")
	expect(got["agents"], api.SetupInfo, "No devices")
	expect(got["silent-devices"], api.SetupOK, "")
	if got["disk"].Status == "" || got["activity-log"].Status == "" {
		t.Errorf("disk / activity log: %+v %+v", got["disk"], got["activity-log"])
	}
	// Users: an admin, and a password user without a second factor.
	for _, u := range []api.CreateUserRequest{{Email: "boss@example.com", Role: api.RoleAdmin, Password: "long-password-1"},
		{Email: "ops@example.com", Role: api.RoleOperator, Password: "long-password-2"}} {
		if code := call(t, ts, admin, "POST", "/api/v1/users", u, nil); code != 201 {
			t.Fatalf("create user: %d", code)
		}
	}
	got = check()
	expect(got["admin-token"], api.SetupWarn, "still works although admin users exist")
	expect(got["two-factor"], api.SetupWarn, "2 users sign in with a password alone")
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "ops@example.com", Password: "long-password-2"}, &lr)
	if code := call(t, ts, lr.Token, "GET", "/api/v1/setup-check", nil, nil); code != 403 {
		t.Errorf("operator: %d", code)
	}

	// Alerting: a channel, and rules for every recommended condition but
	// one; a rule limited to some devices doesn't count.
	var ch api.NotificationChannel
	call(t, ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "ops", Type: "webhook", Webhook: &api.WebhookConfig{URL: "https://hooks.example.com/x"}}, &ch)
	for _, r := range recommendedRules[1:] {
		rule := api.AlertRule{Name: r.cond, Condition: r.cond, Enabled: true, Channels: []string{ch.ID}}
		if code := call(t, ts, admin, "POST", "/api/v1/alert-rules", rule, nil); code != 201 {
			t.Fatalf("rule %s: %d", r.cond, code)
		}
	}
	call(t, ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "acme offline", Condition: api.ConditionDeviceOffline, Enabled: true,
		Channels: []string{ch.ID}, Selector: api.Selector{Labels: map[string]string{"customer": "acme"}}}, nil)
	got = check()
	expect(got["alert-rules"], api.SetupWarn, "Nobody is told when a device stops checking in (device_offline).")
	expect(got["channels"], api.SetupOK, "1 channel; no failed deliveries")
	call(t, ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "offline", Condition: api.ConditionDeviceOffline, Enabled: true, Channels: []string{ch.ID}}, nil)
	s.logEvent(t.Context(), "alert.delivery_failed", "", "", `could not notify ops about "offline": 502 Bad Gateway`)
	got = check()
	expect(got["alert-rules"], api.SetupOK, "")
	expect(got["channels"], api.SetupWarn, `1 alert notification given up on in the last day; the latest: could not notify ops about "offline": 502`)
	clock = clock.Add(25 * time.Hour)
	expect(check()["channels"], api.SetupOK, "")
	// A notification stuck in the outbox for a while: a channel is failing.
	s.outbox.mu.Lock()
	s.outbox.busy[ch.ID] = true // keep the outbox from sending it
	s.outbox.mu.Unlock()
	queued := time.Now().Add(-20 * time.Minute)
	if _, _, err := s.store.QueueNotification(t.Context(), ch.ID, "k", api.AlertNotification{Rule: "offline"}, queued, queued.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect(check()["channels"], api.SetupWarn, "1 alert notification waiting to be sent; the oldest for 20m0s")

	// Agents: one behind the server's version; silent for over a week.
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	for name, v := range map[string]string{"kiosk-1": "1.3.0", "kiosk-2": "1.2.0"} {
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux", AgentVersion: v}}, nil)
	}
	got = check()
	expect(got["agents"], api.SetupWarn, "1 device runs an older agent than agent 1.3.0: 1 on agent 1.2.0.")
	clock = clock.Add(8 * 24 * time.Hour)
	expect(check()["silent-devices"], api.SetupWarn, "2 active devices haven't checked in for over a week: kiosk-1, kiosk-2.")

	// A local URL is fine for a trial.
	s.cfg.Android.PublicURL = "http://localhost:8080"
	expect(check()["tls"], api.SetupInfo, "is local")
	s.cfg.Android.PublicURL = "https://fleet.example.com"
	s.cfg.CheckPublicCert = false
	expect(check()["tls"], api.SetupInfo, "isn't checked")

	// Backups to a folder only: works, but warn.
	s.cfg.Backup.Dir = backups
	expect(check()["backups"], api.SetupWarn, "none has finished yet")
	if code := call(t, ts, admin, "POST", "/api/v1/backup/run", nil, nil); code != 200 {
		t.Fatalf("backup: %d", code)
	}
	expect(check()["backups"], api.SetupWarn, "only. A folder on the same machine")

	// With the admin token off, it's fine.
	s.cfg.AdminTokens = nil
	rep, err := s.setupCheck(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Checks[0]; c.ID != "admin-token" || c.Status != api.SetupOK {
		t.Errorf("admin token off: %+v", c)
	}
}

func TestSetupCheckWording(t *testing.T) {
	if got := listSome([]string{"a", "b", "c"}, 2); got != "a, b and 1 more" {
		t.Errorf("listSome: %q", got)
	}
	now := time.Now()
	for d, want := range map[time.Duration]string{time.Second: "just now", 5 * time.Minute: "5 minutes ago", time.Hour: "1 hour ago", 72 * time.Hour: "3 days ago"} {
		if got := ago(now, now.Add(-d)); got != want {
			t.Errorf("ago(%v) = %q, want %q", d, got, want)
		}
	}
}
