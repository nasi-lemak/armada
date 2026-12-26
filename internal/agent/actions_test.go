package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// faults sits between the agent and a real server. "drop" loses the
// response to a matching request after the server has handled it (a
// connection cut at the wrong moment); "block" fails the request before it
// reaches the server.
type faults struct {
	mu     sync.Mutex
	drops  map[string]int // path suffix -> responses to drop
	blocks map[string]int // path suffix -> requests to fail
}

func (f *faults) drop(suffix string, n int)  { f.mu.Lock(); f.drops[suffix] += n; f.mu.Unlock() }
func (f *faults) block(suffix string, n int) { f.mu.Lock(); f.blocks[suffix] += n; f.mu.Unlock() }

func take(m map[string]int, path string) bool {
	for suffix, n := range m {
		if n > 0 && strings.HasSuffix(path, suffix) {
			m[suffix]--
			return true
		}
	}
	return false
}

func (f *faults) check(path string) (drop, block bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return take(f.drops, path), take(f.blocks, path)
}

func newFaultyHarness(t *testing.T) (*harness, *faults) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{adminToken}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.ActionLease = time.Millisecond // hand unacknowledged actions out again at once
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := &faults{drops: map[string]int{}, blocks: map[string]int{}}
	h := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		drop, block := f.check(r.URL.Path)
		switch {
		case block:
			http.Error(w, "connection reset", http.StatusBadGateway)
		case drop:
			h.ServeHTTP(httptest.NewRecorder(), r)                   // the server does the work…
			http.Error(w, "connection reset", http.StatusBadGateway) // …the device never hears back
		default:
			h.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close(); srv.Close() })
	return &harness{t: t, srv: srv, ts: ts}, f
}

func actionAgent(t *testing.T, h *harness, state string) *Agent {
	t.Helper()
	cfg := &Config{EnrollmentToken: h.token(), StateDir: state, AllowExec: true}
	a := newTestAgent(t, h, cfg)
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

func (h *harness) action(devID string, req api.CreateActionRequest) api.Action {
	var act api.Action
	h.admin("POST", "/api/v1/devices/"+devID+"/actions", req, &act)
	return act
}

func (h *harness) getAction(devID, id string) api.Action {
	var acts []api.Action
	h.admin("GET", "/api/v1/devices/"+devID+"/actions", nil, &acts)
	for _, a := range acts {
		if a.ID == id {
			return a
		}
	}
	h.t.Fatalf("action %s not found", id)
	return api.Action{}
}

func lines(t *testing.T, path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "\n")
}

// A check-in response carrying an action is lost: the action is handed out
// again and runs exactly once.
func TestActionLostResponseRedelivered(t *testing.T) {
	h, f := newFaultyHarness(t)
	a := actionAgent(t, h, t.TempDir())
	log := filepath.Join(t.TempDir(), "ran")
	act := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionExec, Args: []string{"/bin/sh", "-c", "echo x >> " + log}})

	f.drop("/agent/heartbeat", 1)
	if err := a.CheckIn(context.Background()); err == nil {
		t.Fatal("check-in succeeded through a dropped response")
	}
	a.Wait()
	if got := h.getAction(a.DeviceID(), act.ID); got.Status != api.ActionSent || got.Attempts != 1 {
		t.Fatalf("after the lost response: %+v", got)
	}
	checkIn(t, a)
	got := h.getAction(a.DeviceID(), act.ID)
	if got.Status != api.ActionSucceeded || got.Attempts != 2 || lines(t, log) != 1 {
		t.Fatalf("after redelivery: %+v, ran %d times", got, lines(t, log))
	}
	checkIn(t, a)
	if lines(t, log) != 1 {
		t.Fatal("ran again")
	}
}

// The acknowledgement is lost: the server hands the action out again, and
// the agent's journal stops it running twice.
func TestActionDuplicateDeliveryRunsOnce(t *testing.T) {
	h, f := newFaultyHarness(t)
	a := actionAgent(t, h, t.TempDir())
	log, finish := filepath.Join(t.TempDir(), "ran"), filepath.Join(t.TempDir(), "finish")
	// Still running when it arrives again: it ends when told to.
	act := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionExec, Args: []string{"/bin/sh", "-c",
		"until [ -e " + finish + " ]; do sleep 0.02; done; echo x >> " + log}})
	f.block("/agent/actions/ack", 1)
	if err := a.CheckIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if got := h.getAction(a.DeviceID(), act.ID); got.Status != api.ActionSent {
		t.Fatalf("acknowledged although the ack was lost: %+v", got)
	}
	// Handed out again while running; acknowledged now.
	if err := a.CheckIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(finish, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.Wait()
	checkIn(t, a)
	got := h.getAction(a.DeviceID(), act.ID)
	if got.Status != api.ActionSucceeded || got.Attempts != 2 || lines(t, log) != 1 {
		t.Fatalf("%+v, ran %d times", got, lines(t, log))
	}
}

// A result that can't be delivered is kept and sent at a later check-in.
func TestActionResultRetried(t *testing.T) {
	h, f := newFaultyHarness(t)
	a := actionAgent(t, h, t.TempDir())
	act := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionExec, Args: []string{"echo", "hello"}})
	f.block("/result", 1)
	checkIn(t, a)
	if got := h.getAction(a.DeviceID(), act.ID); got.Status != api.ActionRunning {
		t.Fatalf("result should not have arrived: %+v", got)
	}
	if e, _ := a.actions.get(act.ID); e == nil || e.Result == nil || e.ReportedAt != nil {
		t.Fatalf("result not kept for later: %+v", e)
	}
	checkIn(t, a)
	// The result arrives, but its response is lost: sent again, and the
	// repeat changes nothing.
	f.drop("/result", 1)
	e, _ := a.actions.get(act.ID)
	e.ReportedAt = nil
	a.actions.put(e)
	checkIn(t, a)
	checkIn(t, a)
	got := h.getAction(a.DeviceID(), act.ID)
	if got.Status != api.ActionSucceeded || strings.TrimSpace(got.Output) != "hello" {
		t.Fatalf("%+v", got)
	}
	e, err := a.actions.get(act.ID)
	if err != nil || e.ReportedAt == nil {
		t.Fatalf("journal: %+v %v", e, err)
	}
}

// The agent stops mid-action. A non-idempotent action is reported unknown,
// not run again; an idempotent one runs again.
func TestActionInterruptedByRestart(t *testing.T) {
	h, f := newFaultyHarness(t)
	state := t.TempDir()
	a := actionAgent(t, h, state)
	log := filepath.Join(t.TempDir(), "ran")
	exec := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionExec, Args: []string{"/bin/sh", "-c", "echo x >> " + log}})
	netcheck := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionNetCheck})
	_ = f

	// Simulate the crash: the actions were received and started, nothing more.
	now := time.Now().UTC()
	for _, act := range []api.Action{exec, netcheck} {
		full := h.getAction(a.DeviceID(), act.ID)
		if err := a.actions.put(&actionEntry{ID: act.ID, Type: act.Type, Args: full.Args, ReceivedAt: now, StartedAt: &now}); err != nil {
			t.Fatal(err)
		}
	}
	// The server handed them out and got the acknowledgement.
	var resp api.HeartbeatResponse
	if err := a.client.do(context.Background(), "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Capabilities: []string{api.CapActionAck}}, &resp); err != nil || len(resp.Actions) != 2 {
		t.Fatalf("claim: %v %d", err, len(resp.Actions))
	}
	a.client.do(context.Background(), "POST", "/api/v1/agent/actions/ack", api.ActionAckRequest{IDs: []string{exec.ID, netcheck.ID}}, nil)

	// A new agent process on the same state directory.
	cfg := *a.cfg
	b, err := New(&cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	checkIn(t, b)
	checkIn(t, b)
	if got := h.getAction(b.DeviceID(), exec.ID); got.Status != api.ActionUnknown || !strings.Contains(got.Output, "was not run again") {
		t.Fatalf("interrupted exec: %+v", got)
	}
	if lines(t, log) != 0 {
		t.Fatal("interrupted exec ran again")
	}
	if got := h.getAction(b.DeviceID(), netcheck.ID); got.Status == api.ActionUnknown || api.ActionPending(got.Status) {
		t.Fatalf("interrupted network check not run again: %+v", got)
	}
}

// Agents that don't announce acknowledgements get actions once, as before.
func TestActionOlderAgentsUnchanged(t *testing.T) {
	h, _ := newFaultyHarness(t)
	a := actionAgent(t, h, t.TempDir())
	act := h.action(a.DeviceID(), api.CreateActionRequest{Type: api.ActionExec, Args: []string{"true"}})
	var resp api.HeartbeatResponse
	a.client.do(context.Background(), "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{}, &resp)
	if len(resp.Actions) != 1 {
		t.Fatalf("got %d actions", len(resp.Actions))
	}
	resp = api.HeartbeatResponse{}
	a.client.do(context.Background(), "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{}, &resp)
	if len(resp.Actions) != 0 {
		t.Fatal("handed out again to an agent that doesn't acknowledge")
	}
	if got := h.getAction(a.DeviceID(), act.ID); got.Status != api.ActionSent {
		t.Fatalf("%+v", got)
	}
}
