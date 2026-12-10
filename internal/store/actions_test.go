package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func queueTest(t *testing.T, s *Store, id, dev string, created time.Time, expires *time.Time) {
	t.Helper()
	a := &api.Action{ID: id, DeviceID: dev, Type: api.ActionExec, Args: []string{"true"}, Status: api.ActionQueued,
		CreatedAt: created, UpdatedAt: created, ExpiresAt: expires}
	if err := s.CreateAction(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}

func status(t *testing.T, s *Store, id string) *api.Action {
	t.Helper()
	a, err := s.GetAction(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func ids(as []api.Action) string {
	var out []string
	for _, a := range as {
		out = append(out, a.ID)
	}
	return strings.Join(out, ",")
}

func TestActionLeaseAndRedelivery(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	enrollTest(t, s, "dev1", "one")
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	queueTest(t, s, "a1", "dev1", t0, nil)
	acking := ActionDelivery{Acks: true, Lease: 2 * time.Minute}

	got, err := s.ClaimActions(ctx, "dev1", t0, acking)
	if err != nil || ids(got) != "a1" || got[0].Attempts != 1 || got[0].Status != api.ActionSent {
		t.Fatalf("first claim: %v %+v", err, got)
	}
	// The response was lost: nothing within the lease, handed out again after it.
	if got, _ := s.ClaimActions(ctx, "dev1", t0.Add(time.Minute), acking); len(got) != 0 {
		t.Fatalf("redelivered within the lease: %+v", got)
	}
	if got, _ := s.ClaimActions(ctx, "dev1", t0.Add(3*time.Minute), acking); ids(got) != "a1" || got[0].Attempts != 2 {
		t.Fatalf("not redelivered after the lease: %+v", got)
	}
	// Acknowledged: never handed out again.
	if changed, err := s.AckActions(ctx, "dev1", []string{"a1", "nope"}, t0.Add(4*time.Minute)); err != nil || len(changed) != 1 {
		t.Fatalf("ack: %v %v", changed, err)
	}
	if changed, _ := s.AckActions(ctx, "dev1", []string{"a1"}, t0.Add(4*time.Minute)); len(changed) != 0 {
		t.Fatal("a repeated ack changed something")
	}
	if a := status(t, s, "a1"); a.Status != api.ActionRunning || a.AckedAt == nil {
		t.Fatalf("after ack: %+v", a)
	}
	if got, _ := s.ClaimActions(ctx, "dev1", t0.Add(time.Hour), acking); len(got) != 0 {
		t.Fatalf("acknowledged action handed out again: %+v", got)
	}
	// Another device can't acknowledge it.
	enrollTest(t, s, "dev2", "two")
	queueTest(t, s, "b1", "dev2", t0, nil)
	if changed, _ := s.AckActions(ctx, "dev1", []string{"b1"}, t0); len(changed) != 0 {
		t.Fatal("acknowledged another device's action")
	}
}

// Agents that don't acknowledge get each action once, as before.
func TestActionLegacyAgentNotRedelivered(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	enrollTest(t, s, "dev1", "one")
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	queueTest(t, s, "a1", "dev1", t0, nil)
	legacy := ActionDelivery{Lease: 2 * time.Minute}
	if got, _ := s.ClaimActions(ctx, "dev1", t0, legacy); ids(got) != "a1" {
		t.Fatalf("claim: %+v", got)
	}
	// Even an agent that acknowledges later doesn't get a legacy-sent action again.
	if got, _ := s.ClaimActions(ctx, "dev1", t0.Add(time.Hour), ActionDelivery{Acks: true, Lease: time.Minute}); len(got) != 0 {
		t.Fatalf("legacy-sent action redelivered: %+v", got)
	}
	// No result: unknown after the timeout.
	to := ActionTimeouts{Legacy: 6 * time.Hour, Running: 6 * time.Hour}
	if ch, _ := s.SweepActions(ctx, t0.Add(5*time.Hour), to); len(ch) != 0 {
		t.Fatalf("swept early: %+v", ch)
	}
	ch, err := s.SweepActions(ctx, t0.Add(7*time.Hour), to)
	if err != nil || len(ch) != 1 || ch[0].Status != api.ActionUnknown {
		t.Fatalf("sweep: %v %+v", err, ch)
	}
	// A late result still wins.
	if changed, err := s.CompleteAction(ctx, "a1", "dev1", api.ActionResult{Status: api.ActionSucceeded, Output: "ok"}, t0.Add(8*time.Hour)); err != nil || !changed {
		t.Fatalf("late result: %v %v", changed, err)
	}
	if a := status(t, s, "a1"); a.Status != api.ActionSucceeded {
		t.Fatalf("after late result: %+v", a)
	}
}

func TestActionExpiryAndSweep(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	enrollTest(t, s, "dev1", "one")
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	exp := t0.Add(time.Hour)
	queueTest(t, s, "lost", "dev1", t0, &exp)    // handed out, never acknowledged
	queueTest(t, s, "lost2", "dev1", t0, &exp)   // likewise
	queueTest(t, s, "running", "dev1", t0, &exp) // acknowledged, no result
	queueTest(t, s, "done", "dev1", t0, &exp)
	acking := ActionDelivery{Acks: true, Lease: time.Minute}
	if got, _ := s.ClaimActions(ctx, "dev1", t0, acking); len(got) != 4 {
		t.Fatalf("claim: %+v", got)
	}
	queueTest(t, s, "never", "dev1", t0, &exp) // the device never checks in again
	s.AckActions(ctx, "dev1", []string{"running", "done"}, t0)
	s.CompleteAction(ctx, "done", "dev1", api.ActionResult{Status: api.ActionSucceeded}, t0)

	// Past expiry, nothing is handed out.
	if got, _ := s.ClaimActions(ctx, "dev1", exp.Add(time.Second), acking); len(got) != 0 {
		t.Fatalf("expired actions handed out: %+v", got)
	}
	to := ActionTimeouts{Legacy: 6 * time.Hour, Running: 6 * time.Hour}
	ch, err := s.SweepActions(ctx, exp.Add(time.Second), to)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range ch {
		got[a.ID] = a.Status
	}
	if got["never"] != api.ActionExpired || got["lost"] != api.ActionUnknown || got["lost2"] != api.ActionUnknown || len(got) != 3 {
		t.Fatalf("sweep at expiry: %v", got)
	}
	if a := status(t, s, "lost"); !strings.Contains(a.Output, "never confirmed") {
		t.Fatalf("unknown without an explanation: %q", a.Output)
	}
	// The acknowledged one has its own timeout.
	ch, _ = s.SweepActions(ctx, t0.Add(7*time.Hour), to)
	if len(ch) != 1 || ch[0].ID != "running" || ch[0].Status != api.ActionUnknown {
		t.Fatalf("running sweep: %+v", ch)
	}
	if a := status(t, s, "done"); a.Status != api.ActionSucceeded {
		t.Fatalf("finished action touched: %+v", a)
	}
}

func TestActionDuplicateResult(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	enrollTest(t, s, "dev1", "one")
	enrollTest(t, s, "dev2", "two")
	t0 := time.Now().UTC()
	queueTest(t, s, "a1", "dev1", t0, nil)
	if changed, err := s.CompleteAction(ctx, "a1", "dev1", api.ActionResult{Status: api.ActionFailed, ExitCode: 2, Output: "first"}, t0); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, err := s.CompleteAction(ctx, "a1", "dev1", api.ActionResult{Status: api.ActionSucceeded, Output: "second"}, t0); err != nil || changed {
		t.Fatal("a repeated result replaced the first", changed, err)
	}
	if a := status(t, s, "a1"); a.Output != "first" {
		t.Fatalf("%+v", a)
	}
	if _, err := s.CompleteAction(ctx, "a1", "dev2", api.ActionResult{Status: api.ActionSucceeded}, t0); err != ErrNotFound {
		t.Fatalf("another device's result: %v", err)
	}
	if _, err := s.CompleteAction(ctx, "zzz", "dev1", api.ActionResult{Status: api.ActionSucceeded}, t0); err != ErrNotFound {
		t.Fatalf("unknown action: %v", err)
	}
}
