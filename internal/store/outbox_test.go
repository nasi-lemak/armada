package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestNotificationOutbox(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	t0 := time.UnixMilli(1_700_000_000_000)
	giveUp := t0.Add(24 * time.Hour)
	n := func(id string) api.AlertNotification {
		return api.AlertNotification{AlertID: id, Status: api.AlertFiring}
	}
	q := func(ch, key string, at time.Time) int64 {
		t.Helper()
		id, added, err := s.QueueNotification(ctx, ch, key, n(key), at, giveUp)
		if err != nil || !added {
			t.Fatalf("queue %s/%s: added=%v err=%v", ch, key, added, err)
		}
		return id
	}
	a1 := q("A", "a1", t0)
	a2 := q("A", "a2", t0)
	b1 := q("B", "b1", t0.Add(time.Second))

	// The same notification while one is waiting is not queued again.
	if id, added, err := s.QueueNotification(ctx, "A", "a1", n("a1"), t0, giveUp); err != nil || added || id != a1 {
		t.Fatalf("duplicate: id=%d added=%v err=%v", id, added, err)
	}

	due := func(now time.Time, busy map[string]bool) []int64 {
		t.Helper()
		ds, err := s.DueNotifications(ctx, now, busy, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ids []int64
		for _, d := range ds {
			ids = append(ids, d.ID)
		}
		return ids
	}
	// Each channel's oldest only.
	if got := due(t0.Add(time.Minute), nil); len(got) != 2 || got[0] != a1 || got[1] != b1 {
		t.Fatalf("due = %v, want [%d %d]", got, a1, b1)
	}
	if got := due(t0.Add(time.Minute), map[string]bool{"A": true}); len(got) != 1 || got[0] != b1 {
		t.Fatalf("with A busy: %v", got)
	}
	if got := due(t0, nil); len(got) != 1 || got[0] != a1 {
		t.Fatalf("b1 isn't due yet: %v", got)
	}

	// a1 fails: it backs off and a2 waits behind it.
	retryAt := t0.Add(time.Minute)
	if err := s.RecordDeliveryAttempt(ctx, a1, api.DeliveryAttempt{At: t0, Error: "HTTP 503"}, api.DeliveryPending, retryAt); err != nil {
		t.Fatal(err)
	}
	if got := due(t0.Add(30*time.Second), map[string]bool{"B": true}); len(got) != 0 {
		t.Fatalf("a2 overtook a1: %v", got)
	}
	if got := due(retryAt, map[string]bool{"B": true}); len(got) != 1 || got[0] != a1 {
		t.Fatalf("a1 not due at its retry time: %v", got)
	}
	d, _ := s.GetNotificationDelivery(ctx, a1)
	if d.Attempts != 1 || d.LastError != "HTTP 503" || d.NextAttemptAt == nil || !d.NextAttemptAt.Equal(retryAt) {
		t.Fatalf("after failure: %+v", d)
	}

	// Delivered: a2 is next, and the same notification may be queued anew.
	if err := s.RecordDeliveryAttempt(ctx, a1, api.DeliveryAttempt{At: retryAt}, api.DeliveryDelivered, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := due(retryAt, map[string]bool{"B": true}); len(got) != 1 || got[0] != a2 {
		t.Fatalf("after a1 delivered: %v", got)
	}
	if _, added, _ := s.QueueNotification(ctx, "A", "a1", n("a1"), retryAt, giveUp); !added {
		t.Error("a delivered notification blocks the same one later")
	}
	if err := s.RetryNotification(ctx, a1, retryAt, giveUp, "x"); !errors.Is(err, ErrInUse) {
		t.Errorf("retry of delivered: %v", err)
	}

	// Dead letter, then retried by hand with fresh attempts.
	for i := range 25 {
		if err := s.RecordDeliveryAttempt(ctx, b1, api.DeliveryAttempt{At: t0.Add(time.Duration(i) * time.Second), Error: "refused"}, api.DeliveryPending, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordDeliveryAttempt(ctx, b1, api.DeliveryAttempt{At: t0.Add(time.Hour), Error: "refused"}, api.DeliveryDead, time.Time{}); err != nil {
		t.Fatal(err)
	}
	d, _ = s.GetNotificationDelivery(ctx, b1)
	if d.Status != api.DeliveryDead || d.Attempts != 26 || len(d.History) != maxDeliveryHistory || d.NextAttemptAt != nil {
		t.Fatalf("dead: status=%s attempts=%d history=%d", d.Status, d.Attempts, len(d.History))
	}
	st, err := s.NotificationOutboxStats(ctx)
	if err != nil || st.Pending != 2 || st.Dead != 1 || !st.OldestPending.Equal(t0) || !st.LastDead.Equal(t0.Add(time.Hour)) {
		t.Fatalf("stats %+v %v", st, err)
	}
	// A copy of b1 queued meanwhile makes the retry a conflict.
	dup, _, _ := s.QueueNotification(ctx, "B", "b1", n("b1"), t0, giveUp)
	if err := s.RetryNotification(ctx, b1, t0, giveUp, "x"); !errors.Is(err, ErrConflict) {
		t.Errorf("retry with a waiting copy: %v", err)
	}
	if err := s.RecordDeliveryAttempt(ctx, dup, api.DeliveryAttempt{At: t0}, api.DeliveryDelivered, time.Time{}); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(2 * time.Hour)
	if err := s.RetryNotification(ctx, b1, later, later.Add(time.Hour), "retry requested by ops"); err != nil {
		t.Fatal(err)
	}
	d, _ = s.GetNotificationDelivery(ctx, b1)
	if d.Status != api.DeliveryPending || d.Attempts != 0 || !d.GiveUpAt.Equal(later.Add(time.Hour)) ||
		d.History[len(d.History)-1].Note != "retry requested by ops" {
		t.Fatalf("after retry: %+v", d)
	}
	if _, err := s.GetNotificationDelivery(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}

	// Listing and pruning.
	l, err := s.ListNotificationDeliveries(ctx, DeliveryFilter{ChannelID: "A", Status: api.DeliveryDelivered})
	if err != nil || len(l) != 1 || l[0].ID != a1 {
		t.Fatalf("list delivered A: %v %v", l, err)
	}
	if err := s.PruneNotificationOutbox(ctx, t0.Add(time.Hour), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNotificationDelivery(ctx, a1); !errors.Is(err, ErrNotFound) {
		t.Error("old delivered notification not pruned")
	}
	if _, err := s.GetNotificationDelivery(ctx, b1); err != nil {
		t.Error("pending notification pruned")
	}
}
