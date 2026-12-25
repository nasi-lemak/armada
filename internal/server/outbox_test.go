package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// webhookChannel creates a webhook channel pointing at url.
func webhookChannel(t *testing.T, ts *httptest.Server, name, url string) *api.NotificationChannel {
	t.Helper()
	var c api.NotificationChannel
	if code := call(t, ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: name, Type: "webhook",
		Webhook: &api.WebhookConfig{URL: url}}, &c); code != 201 {
		t.Fatalf("create channel %s: %d", name, code)
	}
	return &c
}

func testNotification(alertID, status string) api.AlertNotification {
	return api.AlertNotification{Version: "1", AlertID: alertID, Status: status, Severity: "critical", Rule: "disk full",
		Summary: "disk 97% full", StartedAt: time.Now().UTC().Truncate(time.Second)}
}

func deliveries(t *testing.T, ts *httptest.Server, token, query string) []api.NotificationDelivery {
	t.Helper()
	var out []api.NotificationDelivery
	if code := call(t, ts, token, "GET", "/api/v1/notifications"+query, nil, &out); code != 200 {
		t.Fatalf("list deliveries: %d", code)
	}
	return out
}

// A notification whose send was cut short by the server stopping is sent
// after the restart: it was in the database, not in memory.
func TestOutboxSurvivesRestart(t *testing.T) {
	var hang atomic.Bool
	hang.Store(true)
	release := make(chan struct{})
	got := make(chan received, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if hang.Load() {
			select { // the server goes away mid-send
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		got <- received{r.Header.Clone(), b}
	}))
	defer hook.Close()
	defer close(release)

	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{admin}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	s1, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewServer(s1.Handler())
	ch := webhookChannel(t, ts1, "ops", hook.URL)
	s1.queueNotification(t.Context(), ch, testNotification("a1", api.AlertFiring))
	waitFor(t, "send to start", func() bool {
		s1.outbox.mu.Lock()
		defer s1.outbox.mu.Unlock()
		return s1.outbox.busy[ch.ID]
	})
	ts1.Close()
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	hang.Store(false)
	s2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(s2.Handler())
	defer func() { ts2.Close(); s2.Close() }()
	r := next(t, got)
	if n := notification(t, r); n.AlertID != "a1" || n.Status != api.AlertFiring {
		t.Fatalf("redelivered %+v", n)
	}
	if r.header.Get("X-Armada-Delivery") == "" {
		t.Error("webhook has no X-Armada-Delivery id")
	}
	waitFor(t, "delivery recorded", func() bool {
		d := deliveries(t, ts2, admin, "")
		return len(d) == 1 && d[0].Status == api.DeliveryDelivered
	})
	d := deliveries(t, ts2, admin, "")[0]
	// The interrupted send wasn't counted as a failure.
	if d.Attempts != 1 || len(d.History) != 1 || d.History[0].Error != "" {
		t.Errorf("after restart: %+v", d)
	}
}

// A channel whose endpoint hangs holds up only itself.
func TestSlowChannelDoesNotDelayOthers(t *testing.T) {
	s, ts := setup(t)
	stuck := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-stuck:
		case <-r.Context().Done():
		}
	}))
	defer func() { close(stuck); slow.Close() }()
	fast, got := captureServer(t)
	slowCh := webhookChannel(t, ts, "email-ish", slow.URL)
	fastCh := webhookChannel(t, ts, "pager", fast.URL)

	s.queueNotification(t.Context(), slowCh, testNotification("a1", api.AlertFiring))
	s.queueNotification(t.Context(), slowCh, testNotification("a2", api.AlertFiring))
	s.queueNotification(t.Context(), fastCh, testNotification("a1", api.AlertFiring))
	s.queueNotification(t.Context(), fastCh, testNotification("a2", api.AlertFiring))
	start := time.Now()
	for _, want := range []string{"a1", "a2"} {
		select {
		case r := <-got:
			if n := notification(t, r); n.AlertID != want {
				t.Fatalf("got %s, want %s", n.AlertID, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("fast channel waited for the slow one (%s)", time.Since(start))
		}
	}
	pending := deliveries(t, ts, admin, "?status=pending&channel="+slowCh.ID)
	if len(pending) != 2 {
		t.Fatalf("slow channel: %d pending, want 2", len(pending))
	}
}

// Failed sends back off and retry; past the limit the notification is
// dead-lettered, reported, and can be retried by hand.
func TestNotificationDeadLetterAndRetry(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) {
		c.NotifyRetryBase = 20 * time.Millisecond
		c.NotifyRetryMax = 40 * time.Millisecond
		c.NotifyMaxAttempts = 3
	})
	var ok atomic.Bool
	var mu sync.Mutex
	var ids []string
	got := make(chan received, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ids = append(ids, r.Header.Get("X-Armada-Delivery"))
		mu.Unlock()
		if !ok.Load() {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got <- received{r.Header.Clone(), b}
	}))
	defer hook.Close()
	ch := webhookChannel(t, ts, "ops", hook.URL)
	s.queueNotification(t.Context(), ch, testNotification("a1", api.AlertFiring))

	var d api.NotificationDelivery
	waitFor(t, "dead letter", func() bool {
		l := deliveries(t, ts, admin, "?status=dead")
		if len(l) == 1 {
			d = l[0]
		}
		return len(l) == 1
	})
	if d.Attempts != 3 || len(d.History) != 3 || !strings.Contains(d.LastError, "503") || d.ChannelName != "ops" {
		t.Fatalf("dead letter: %+v", d)
	}
	for i := 1; i < len(d.History); i++ {
		if gap := d.History[i].At.Sub(d.History[i-1].At); gap < 15*time.Millisecond {
			t.Errorf("attempt %d only %s after the previous: no backoff", i+1, gap)
		}
	}
	mu.Lock()
	for _, id := range ids {
		if id != ids[0] || id == "" {
			t.Errorf("delivery ids differ between attempts: %v", ids)
		}
	}
	mu.Unlock()
	var evs []*api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=alert.delivery_failed", nil, &evs)
	if countEvents(evs, "alert.delivery_failed") != 1 {
		t.Error("giving up wasn't recorded in the activity log")
	}
	body := metricsText(t, ts)
	if !strings.Contains(body, "armada_notification_dead_letters 1") {
		t.Errorf("metrics don't show the dead letter:\n%s", grepLines(body, "armada_notification"))
	}

	// A viewer can see that a vendor channel exists only as an admin can:
	// not at all. Retrying needs edit access.
	if code := call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "audit@vendor.com", Role: api.RoleViewer, Password: "viewer-password"}, nil); code != 201 {
		t.Fatalf("create viewer: %d", code)
	}
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "audit@vendor.com", Password: "viewer-password"}, &lr)
	if l := deliveries(t, ts, lr.Token, ""); len(l) != 0 {
		t.Errorf("viewer sees vendor channel notifications: %+v", l)
	}
	path := "/api/v1/notifications/" + strconv.FormatInt(d.ID, 10)
	if code := call(t, ts, lr.Token, "GET", path, nil, nil); code != 404 {
		t.Errorf("viewer get: %d", code)
	}
	if code := call(t, ts, lr.Token, "POST", path+"/retry", nil, nil); code != 403 {
		t.Errorf("viewer retry: %d", code)
	}

	ok.Store(true)
	var after api.NotificationDelivery
	if code := call(t, ts, admin, "POST", path+"/retry", nil, &after); code != 200 || after.Status != api.DeliveryPending {
		t.Fatalf("retry: %d %+v", code, after)
	}
	next(t, got)
	waitFor(t, "delivered after retry", func() bool {
		call(t, ts, admin, "GET", path, nil, &after)
		return after.Status == api.DeliveryDelivered
	})
	if after.Attempts != 1 || after.DeliveredAt == nil {
		t.Errorf("after retry: %+v", after)
	}
	noted := false
	for _, h := range after.History {
		noted = noted || strings.Contains(h.Note, "retry requested by")
	}
	if !noted {
		t.Errorf("manual retry not in history: %+v", after.History)
	}
	if code := call(t, ts, admin, "POST", path+"/retry", nil, nil); code != 409 {
		t.Errorf("retrying a delivered notification: %d", code)
	}
	if code := call(t, ts, admin, "GET", "/api/v1/notifications?status=bogus", nil, nil); code != 400 {
		t.Errorf("bad status filter: %d", code)
	}
}

// A channel gets its notifications in order even when one needs retries:
// "resolved" never overtakes "firing". Identical notifications still
// waiting are queued once.
func TestOutboxOrderAndDedupe(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) {
		c.NotifyRetryBase = 30 * time.Millisecond
		c.NotifyRetryMax = 30 * time.Millisecond
	})
	var calls atomic.Int32
	got := make(chan received, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "blip", http.StatusBadGateway)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got <- received{r.Header.Clone(), b}
	}))
	defer hook.Close()
	ch := webhookChannel(t, ts, "ops", hook.URL)
	// Hold the outbox so all three are queued before anything is sent.
	s.outbox.mu.Lock()
	s.outbox.busy[ch.ID] = true
	s.outbox.mu.Unlock()
	firing := testNotification("a1", api.AlertFiring)
	s.queueNotification(t.Context(), ch, firing)
	s.queueNotification(t.Context(), ch, firing) // duplicate while waiting
	s.queueNotification(t.Context(), ch, testNotification("a1", api.AlertResolved))
	s.outbox.mu.Lock()
	delete(s.outbox.busy, ch.ID)
	s.outbox.mu.Unlock()
	s.wakeOutbox()

	if n := notification(t, next(t, got)); n.Status != api.AlertFiring {
		t.Fatalf("first delivered: %s", n.Status)
	}
	if n := notification(t, next(t, got)); n.Status != api.AlertResolved {
		t.Fatalf("second delivered: %s", n.Status)
	}
	none(t, got)
	if l := deliveries(t, ts, admin, ""); len(l) != 2 {
		t.Errorf("%d queued, want 2 (duplicate dropped)", len(l))
	}
}

// The alert engine's notifications go through the outbox.
func TestAlertNotificationsUseOutbox(t *testing.T) {
	e := setupAlerts(t)
	e.rule(t, api.AlertRule{Name: "Device offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 10})
	e.clock = e.clock.Add(time.Hour)
	e.tick(t)
	n := notification(t, next(t, e.hook))
	waitFor(t, "recorded", func() bool {
		l := deliveries(t, e.ts, admin, "?status=delivered")
		return len(l) == 1 && l[0].Notification.AlertID == n.AlertID
	})
}

func metricsText(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
