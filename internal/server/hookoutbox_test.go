package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// outboxReceiver records event webhook deliveries; fail decides each
// response.
type outboxReceiver struct {
	mu       sync.Mutex
	events   []int64 // event IDs, in the order received (2xx only)
	tries    map[int64][]string
	failing  atomic.Bool
	block    chan struct{} // if set, requests wait for it to close
	ts       *httptest.Server
	received atomic.Int64
}

func newOutboxReceiver(t *testing.T) *outboxReceiver {
	rv := &outboxReceiver{tries: map[int64][]string{}}
	rv.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p api.EventHookPayload
		json.Unmarshal(body, &p)
		rv.received.Add(1)
		rv.mu.Lock()
		block := rv.block
		rv.tries[p.ID] = append(rv.tries[p.ID], r.Header.Get("X-Armada-Delivery"))
		rv.mu.Unlock()
		if block != nil {
			select {
			case <-block:
			case <-r.Context().Done():
				return
			}
		}
		if rv.failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		rv.mu.Lock()
		rv.events = append(rv.events, p.ID)
		rv.mu.Unlock()
	}))
	t.Cleanup(rv.ts.Close)
	return rv
}

func (rv *outboxReceiver) got() []int64 {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	return append([]int64(nil), rv.events...)
}

func (rv *outboxReceiver) deliveryIDs(event int64) []string {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	return append([]string(nil), rv.tries[event]...)
}

func addHook(t *testing.T, ts *httptest.Server, name, url string, types ...string) api.EventHook {
	t.Helper()
	var h api.EventHook
	if code := call(t, ts, admin, "POST", "/api/v1/event-hooks", api.EventHook{Name: name, URL: url, Types: types, Enabled: true}, &h); code != 201 {
		t.Fatalf("create hook %s: %d", name, code)
	}
	return h
}

func hookDeliveries(t *testing.T, ts *httptest.Server, token, hookID, status string) []api.EventHookDelivery {
	t.Helper()
	var out []api.EventHookDelivery
	if code := call(t, ts, token, "GET", "/api/v1/event-hooks/"+hookID+"/deliveries?status="+status, nil, &out); code != 200 {
		t.Fatalf("deliveries: %d", code)
	}
	return out
}

// Deliveries survive a restart (including events recorded just before a
// crash, before the fan-out saw them), each event is queued once, and a
// receiver sees the same delivery ID on every attempt.
func TestHookOutboxSurvivesRestart(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{admin}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	fastHookRetries(1000)(&cfg)
	cfg.NotifyRetryMax = 20 * time.Millisecond
	start := func() (*Server, *httptest.Server) {
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s, httptest.NewServer(s.Handler())
	}
	rv := newOutboxReceiver(t)
	rv.failing.Store(true)
	s, ts := start()
	h := addHook(t, ts, "siem", rv.ts.URL, "custom.*")
	ctx := context.Background()
	s.logEvent(ctx, "custom.one", "", "", "one")
	s.logEvent(ctx, "custom.two", "", "", "two")
	waitFor(t, "failed attempts", func() bool { return rv.received.Load() >= 3 })
	ts.Close()
	s.Close()

	// "Crash" after an event is committed but before the fan-out ran: write
	// it straight to the database while the server is down.
	st, err := store.Open(cfg.DataDir + "/armada.db")
	if err != nil {
		t.Fatal(err)
	}
	late := &api.Event{Type: "custom.three", Message: "three"}
	if err := st.RecordEvent(ctx, late); err != nil {
		t.Fatal(err)
	}
	st.Close()

	rv.failing.Store(false)
	s, ts = start()
	defer func() { ts.Close(); s.Close() }()
	waitFor(t, "all three delivered", func() bool { return len(rv.got()) == 3 })
	got := rv.got()
	if got[0] >= got[1] || got[1] >= got[2] || got[2] != late.ID {
		t.Fatalf("order: %v (late event %d)", got, late.ID)
	}
	// The first event was tried several times, always as the same delivery.
	ids := rv.deliveryIDs(got[0])
	if len(ids) < 2 || ids[0] == "" {
		t.Fatalf("delivery IDs of event %d: %v", got[0], ids)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("delivery ID changed between attempts: %v", ids)
		}
	}
	// Queued once each, despite the restart.
	all := hookDeliveries(t, ts, admin, h.ID, "")
	if len(all) != 3 {
		t.Fatalf("%d outbox entries, want 3: %+v", len(all), all)
	}
	for _, d := range all {
		if d.Status != api.DeliveryDelivered || d.DeliveredAt == nil {
			t.Fatalf("entry: %+v", d)
		}
	}
	if all[2].Attempts < 2 || len(all[2].History) != all[2].Attempts || all[2].History[0].Error == "" {
		t.Fatalf("first event's history: %+v", all[2])
	}
}

// Each webhook gets its events in order, one at a time, and a stuck one
// doesn't hold up another.
func TestHookOutboxOrderAndIsolation(t *testing.T) {
	s, ts := setupWith(t, fastHookRetries(1000))
	slow, fast, flaky := newOutboxReceiver(t), newOutboxReceiver(t), newOutboxReceiver(t)
	slow.block = make(chan struct{})
	addHook(t, ts, "slow", slow.ts.URL, "custom.*")
	addHook(t, ts, "fast", fast.ts.URL, "custom.*")
	addHook(t, ts, "flaky", flaky.ts.URL, "custom.*")
	flaky.failing.Store(true)
	ctx := context.Background()
	for i := range 10 {
		s.logEvent(ctx, "custom.n", "", "", strconv.Itoa(i))
	}
	waitFor(t, "fast receives all while slow is stuck", func() bool { return len(fast.got()) == 10 })
	if n := slow.received.Load(); n != 1 {
		t.Fatalf("slow webhook got %d requests at once; want 1 in flight", n)
	}
	waitFor(t, "flaky retried", func() bool { return flaky.received.Load() >= 5 })
	// Only the first event has been tried while it keeps failing.
	flaky.mu.Lock()
	tried := len(flaky.tries)
	flaky.mu.Unlock()
	if tried != 1 {
		t.Fatalf("flaky webhook was sent %d different events while the first kept failing", tried)
	}
	flaky.failing.Store(false)
	close(slow.block)
	waitFor(t, "slow and flaky catch up", func() bool { return len(slow.got()) == 10 && len(flaky.got()) == 10 })
	for _, rv := range []*outboxReceiver{slow, fast, flaky} {
		got := rv.got()
		for i := 1; i < len(got); i++ {
			if got[i] <= got[i-1] {
				t.Fatalf("out of order: %v", got)
			}
		}
	}
}

// Deliveries that keep failing are dead-lettered, logged, and can be
// retried one by one or all at once, by those who may change the webhook.
func TestHookOutboxDeadLetters(t *testing.T) {
	s, ts := setupWith(t, fastHookRetries(3))
	rv := newOutboxReceiver(t)
	rv.failing.Store(true)
	h := addHook(t, ts, "siem", rv.ts.URL, "custom.*")
	other := addHook(t, ts, "other", newOutboxReceiver(t).ts.URL, "custom.*")
	ctx := context.Background()
	s.logEvent(ctx, "custom.a", "", "", "a")
	s.logEvent(ctx, "custom.b", "", "", "b")
	waitFor(t, "both dead-lettered", func() bool { return len(hookDeliveries(t, ts, admin, h.ID, "dead")) == 2 })
	dead := hookDeliveries(t, ts, admin, h.ID, "dead")
	if dead[0].Attempts != 3 || dead[0].LastError == "" || dead[0].NextAttemptAt != nil {
		t.Fatalf("dead letter: %+v", dead[0])
	}
	var evs []*api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=hook.delivery_failed", nil, &evs)
	if len(evs) != 2 {
		t.Fatalf("hook.delivery_failed events: %d", len(evs))
	}
	var hk api.EventHook
	for _, x := range func() []api.EventHook {
		var l []api.EventHook
		call(t, ts, admin, "GET", "/api/v1/event-hooks", nil, &l)
		return l
	}() {
		if x.ID == h.ID {
			hk = x
		}
	}
	if hk.Failures != 2 || hk.LastDelivery == nil || hk.LastDelivery.OK || !hk.Enabled {
		t.Fatalf("hook after dead letters: %+v", hk)
	}

	// One delivery, with its payload.
	var one api.EventHookDelivery
	if code := call(t, ts, admin, "GET", "/api/v1/event-hooks/"+h.ID+"/deliveries/"+strconv.FormatInt(dead[1].ID, 10), nil, &one); code != 200 ||
		one.Payload == nil || one.Payload.Type != "custom.a" || one.HookName != "siem" {
		t.Fatalf("get delivery: %d %+v", code, one)
	}
	// Not through another webhook's path, and not by a viewer.
	if code := call(t, ts, admin, "GET", "/api/v1/event-hooks/"+other.ID+"/deliveries/"+strconv.FormatInt(dead[1].ID, 10), nil, nil); code != 404 {
		t.Fatalf("delivery via another webhook: %d", code)
	}
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "v@example.com", Role: api.RoleViewer, Password: "long-password-1"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "v@example.com", Password: "long-password-1"}, &lr)
	// Vendor webhooks are the admins' (like vendor channels): others don't see them.
	if code := call(t, ts, lr.Token, "GET", "/api/v1/event-hooks/"+h.ID+"/deliveries", nil, nil); code != 404 {
		t.Fatalf("viewer list: %d", code)
	}
	if code := call(t, ts, lr.Token, "POST", "/api/v1/event-hooks/"+h.ID+"/deliveries/retry", nil, nil); code != 403 {
		t.Fatalf("viewer retry: %d", code)
	}

	// Retry one: delivered.
	rv.failing.Store(false)
	var res api.HookRetryResult
	if code := call(t, ts, admin, "POST", "/api/v1/event-hooks/"+h.ID+"/deliveries/"+strconv.FormatInt(dead[1].ID, 10)+"/retry", nil, &res); code != 200 || res.Retried != 1 {
		t.Fatalf("retry one: %d %+v", code, res)
	}
	// The receiver has it before the outbox records the answer: wait for
	// the record, not just the request.
	delivered := func(id int64) func() bool {
		return func() bool {
			d, _, err := s.store.GetHookDelivery(ctx, id)
			return err == nil && d.Status == api.DeliveryDelivered
		}
	}
	waitFor(t, "retried delivery", func() bool { return len(rv.got()) == 1 })
	waitFor(t, "retried delivery recorded", delivered(dead[1].ID))
	if code := call(t, ts, admin, "POST", "/api/v1/event-hooks/"+h.ID+"/deliveries/"+strconv.FormatInt(dead[1].ID, 10)+"/retry", nil, nil); code != 409 {
		t.Fatalf("retry delivered: %d", code)
	}
	// Retry all that are left.
	if code := call(t, ts, admin, "POST", "/api/v1/event-hooks/"+h.ID+"/deliveries/retry", nil, &res); code != 200 || res.Retried != 1 {
		t.Fatalf("retry all: %d %+v", code, res)
	}
	waitFor(t, "all delivered", func() bool { return len(rv.got()) == 2 })
	waitFor(t, "all delivered recorded", delivered(dead[0].ID))
	d, _, err := s.store.GetHookDelivery(ctx, dead[0].ID)
	if err != nil || d.Status != api.DeliveryDelivered || d.History[len(d.History)-2].Note == "" {
		t.Fatalf("after retry: %v %+v", err, d)
	}
	waitFor(t, "failure count reset", func() bool {
		x, _ := s.store.GetEventHook(ctx, h.ID)
		return x.Failures == 0
	})

	// Deleting the webhook removes its deliveries.
	call(t, ts, admin, "DELETE", "/api/v1/event-hooks/"+h.ID, nil, nil)
	if l, _ := s.store.ListHookDeliveries(ctx, store.HookDeliveryFilter{HookID: h.ID}); len(l) != 0 {
		t.Fatalf("%d deliveries left after delete", len(l))
	}
}

// A webhook that is off keeps its waiting deliveries (and gets no new
// ones); turned back on, those that waited past their deadline are given
// up on, not sent in a burst.
func TestHookOutboxDisabledHook(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) {
		fastHookRetries(1000)(c)
		// Long enough for the first delivery to be sent on a slow, busy
		// machine; the test then waits past it.
		c.NotifyMaxAge = 2 * time.Second
	})
	rv := newOutboxReceiver(t)
	rv.block = make(chan struct{})
	h := addHook(t, ts, "siem", rv.ts.URL, "custom.*")
	ctx := context.Background()
	s.logEvent(ctx, "custom.a", "", "", "a")
	s.logEvent(ctx, "custom.b", "", "", "b")
	waitFor(t, "first in flight", func() bool { return rv.received.Load() == 1 })
	h.Enabled = false
	call(t, ts, admin, "PUT", "/api/v1/event-hooks/"+h.ID, h, nil)
	s.logEvent(ctx, "custom.c", "", "", "not queued: the webhook is off")
	rv.failing.Store(true)
	close(rv.block)
	time.Sleep(2200 * time.Millisecond) // past the deadline
	rv.failing.Store(false)
	if n := rv.received.Load(); n != 1 {
		t.Fatalf("a turned-off webhook was sent %d requests", n)
	}
	pending := hookDeliveries(t, ts, admin, h.ID, "pending")
	if len(pending) != 2 {
		t.Fatalf("pending while off: %+v", pending)
	}
	h.Enabled = true
	call(t, ts, admin, "PUT", "/api/v1/event-hooks/"+h.ID, h, nil)
	dead := hookDeliveries(t, ts, admin, h.ID, "dead")
	if len(dead) != 2 || dead[0].LastError != "expired while the webhook was off" {
		t.Fatalf("expired: %+v", dead)
	}
	var evs []*api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=hook.deliveries_expired", nil, &evs)
	if len(evs) != 1 {
		t.Fatalf("hook.deliveries_expired events: %d", len(evs))
	}
	// New events flow again.
	s.logEvent(ctx, "custom.d", "", "", "d")
	waitFor(t, "new event delivered", func() bool { return len(rv.got()) == 1 })
	if n := len(hookDeliveries(t, ts, admin, h.ID, "")); n != 3 {
		t.Fatalf("%d outbox entries; want 3 (c was never queued)", n)
	}
}

// Upgrading doesn't replay the existing activity log to webhooks: the
// fan-out starts after the newest event.
func TestHookOutboxStartsAtNewestEvent(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir + "/armada.db")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 3 {
		st.RecordEvent(ctx, &api.Event{Type: "custom.old", Message: "before the upgrade"})
	}
	st.Close()
	rv := newOutboxReceiver(t)
	s, ts := setupWith(t, func(c *Config) { c.DataDir = dir })
	addHook(t, ts, "siem", rv.ts.URL, "custom.*")
	s.logEvent(ctx, "custom.new", "", "", "after")
	waitFor(t, "new event", func() bool { return len(rv.got()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := rv.received.Load(); n != 1 {
		t.Fatalf("old events were replayed: %d requests", n)
	}
}

// Events logged as soon as the server is up reach a webhook that already
// exists: the fan-out's starting point is fixed before New returns, not
// whenever the outbox loop first gets to run (it used to be read on the
// loop's first pass, and a slow machine dropped what came before).
func TestHookOutboxEventsRightAfterStart(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	rv := newOutboxReceiver(t)
	for i := range 20 {
		dir := t.TempDir()
		st, err := store.Open(dir + "/armada.db")
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		h := &api.EventHook{ID: "h" + strconv.Itoa(i), Name: "siem", URL: rv.ts.URL, Types: []string{"custom.*"}, Enabled: true, CreatedAt: time.Now()}
		if err := st.PutEventHook(ctx, h); err != nil {
			t.Fatal(err)
		}
		st.Close()
		s, _ := setupWith(t, func(c *Config) { c.DataDir = dir })
		s.logEvent(ctx, "custom.early", "", "", "straight after start")
		waitFor(t, "event logged straight after start (server "+strconv.Itoa(i)+")", func() bool { return len(rv.got()) == i+1 })
	}
}
