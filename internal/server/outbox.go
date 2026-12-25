package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// The notification outbox: alert notifications are written to the database
// before anything is sent, and delivered from there. Each channel has at most
// one send in flight and receives its notifications in order; channels don't
// wait for each other. A failed send is retried with exponential backoff and
// jitter until it succeeds, or is dead-lettered after NotifyMaxAttempts tries
// or NotifyMaxAge. Delivery is at least once: a send interrupted by a crash
// is repeated after the restart. Webhooks carry X-Armada-Delivery so
// receivers can drop repeats.

const (
	// notifySendTimeout bounds one send.
	notifySendTimeout = 20 * time.Second
	// Delivered notifications are kept this long for the record; dead
	// letters longer, so someone can look at them and retry.
	outboxDeliveredRetention = 7 * 24 * time.Hour
	outboxDeadRetention      = 30 * 24 * time.Hour
)

type outboxState struct {
	mu   sync.Mutex
	busy map[string]bool // channels with a send in flight
	wake chan struct{}
	ctx  context.Context // cancelled by Close
	stop context.CancelFunc
	wg   sync.WaitGroup

	delivered, retried, dead atomic.Int64
}

// A delivery queue (the notification outbox, the webhook outbox) runs one
// loop that starts sends; each key (a channel, a webhook) has at most one
// send in flight.

func (o *outboxState) start(tick func()) {
	o.busy = map[string]bool{}
	o.wake = make(chan struct{}, 1)
	o.ctx, o.stop = context.WithCancel(context.Background())
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			tick()
			select {
			case <-o.ctx.Done():
				return
			case <-o.wake:
			case <-t.C:
			}
		}
	}()
}

// shutdown abandons sends in flight (they are retried after a restart)
// and waits for them to finish.
func (o *outboxState) shutdown() {
	if o.stop != nil {
		o.stop()
		o.wg.Wait()
	}
}

func (o *outboxState) poke() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// idle reports how many more sends may start (of workers) and the keys
// with one in flight.
func (o *outboxState) idle(workers int) (int, map[string]bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return workers - len(o.busy), maps.Clone(o.busy)
}

// launch runs send for key in the background, marking key busy meanwhile.
// send returns when to retry, if it failed; the loop looks again then
// (it otherwise looks once a second).
func (o *outboxState) launch(key string, send func() (retryAt time.Time)) {
	o.mu.Lock()
	o.busy[key] = true
	o.mu.Unlock()
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		retryAt := send()
		o.mu.Lock()
		delete(o.busy, key)
		o.mu.Unlock()
		o.poke()
		if wait := time.Until(retryAt); wait > 0 && wait < time.Second {
			time.AfterFunc(wait, o.poke)
		}
	}()
}

func (s *Server) startOutbox() { s.outbox.start(s.dispatchOutbox) }

func (s *Server) stopOutbox() { s.outbox.shutdown() }

func (s *Server) wakeOutbox() { s.outbox.poke() }

// dispatchOutbox starts a send for each channel that is idle and has a
// notification due, up to NotifyWorkers at once.
func (s *Server) dispatchOutbox() {
	o := &s.outbox
	free, busy := o.idle(s.cfg.NotifyWorkers)
	if free <= 0 {
		return
	}
	due, err := s.store.DueNotifications(o.ctx, time.Now(), busy, free)
	if err != nil {
		if o.ctx.Err() == nil {
			s.log.Error("could not read the notification outbox", "err", err)
		}
		return
	}
	for _, d := range due {
		o.launch(d.ChannelID, func() time.Time { return s.attemptDelivery(d) })
	}
}

// retryPlan decides what follows a failed attempt: dead-letter it (final,
// out of attempts, or past its deadline) or retry it at next.
func (s *Server) retryPlan(now time.Time, attempts int, giveUpAt time.Time, final bool) (status string, next time.Time) {
	if final || attempts >= s.cfg.NotifyMaxAttempts || !now.Before(giveUpAt) {
		return api.DeliveryDead, time.Time{}
	}
	next = now.Add(s.notifyBackoff(attempts))
	if next.After(giveUpAt) {
		next = giveUpAt // one last try at the deadline
	}
	return api.DeliveryPending, next
}

// notifyBackoff is how long to wait after the n-th failed attempt:
// exponential from NotifyRetryBase, capped at NotifyRetryMax, ±20% jitter so
// many failures don't retry in lockstep.
func (s *Server) notifyBackoff(n int) time.Duration {
	d := s.cfg.NotifyRetryBase
	for i := 1; i < n && d < s.cfg.NotifyRetryMax; i++ {
		d *= 2
	}
	d = min(d, s.cfg.NotifyRetryMax)
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
}

type deliveryIDKey struct{}

func deliveryID(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(deliveryIDKey{}).(int64)
	return id, ok
}

func (s *Server) attemptDelivery(d *api.NotificationDelivery) (retryAt time.Time) {
	o := &s.outbox
	start := time.Now()
	var sendErr error
	final := false // no point retrying
	ch, err := s.store.GetChannel(o.ctx, d.ChannelID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		sendErr, final = errors.New("the channel was deleted"), true
	case err != nil:
		if o.ctx.Err() == nil {
			s.log.Error("notification outbox: could not read channel", "channel", d.ChannelID, "err", err)
		}
		return retryAt // try again on the next pass
	default:
		ctx, cancel := context.WithTimeout(context.WithValue(o.ctx, deliveryIDKey{}, d.ID), notifySendTimeout)
		sendErr = s.sendNotification(ctx, ch, d.Notification)
		cancel()
	}
	if o.ctx.Err() != nil {
		return retryAt // shutting down: not an attempt; sent again after the restart
	}
	now := time.Now()
	a := api.DeliveryAttempt{At: now, DurationMS: now.Sub(start).Milliseconds()}
	status, next := api.DeliveryDelivered, time.Time{}
	if sendErr != nil {
		a.Error = truncate(sendErr.Error(), 500)
		status, next = s.retryPlan(now, d.Attempts+1, d.GiveUpAt, final)
	}
	rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.store.RecordDeliveryAttempt(rctx, d.ID, a, status, next); err != nil {
		s.log.Error("notification outbox: could not record a delivery attempt", "id", d.ID, "err", err)
		return retryAt
	}
	name := d.ChannelID
	if ch != nil {
		name = ch.Name
	}
	switch status {
	case api.DeliveryDelivered:
		o.delivered.Add(1)
	case api.DeliveryPending:
		o.retried.Add(1)
		s.log.Warn("alert notification failed; will retry", "channel", name, "alert", d.Notification.AlertID,
			"attempt", d.Attempts+1, "retry_at", next.Format(time.RFC3339), "err", sendErr)
	case api.DeliveryDead:
		o.dead.Add(1)
		s.log.Error("alert notification given up on", "channel", name, "alert", d.Notification.AlertID,
			"attempts", d.Attempts+1, "err", sendErr)
		s.logEvent(rctx, "alert.delivery_failed", d.Notification.DeviceID, d.Notification.DeploymentID,
			fmt.Sprintf("gave up notifying %s about %q after %d attempt(s): %v (notification %d; retry it from the channel's deliveries)",
				name, d.Notification.Rule, d.Attempts+1, sendErr, d.ID))
	}
	return next
}

// notificationKey identifies a notification for a channel, so the same one
// isn't queued twice while an earlier copy is still waiting.
func notificationKey(channelID string, n api.AlertNotification) string {
	b, _ := json.Marshal(n)
	h := sha256.New()
	h.Write([]byte(channelID))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// queueNotification writes a notification for a channel to the outbox.
func (s *Server) queueNotification(ctx context.Context, ch *api.NotificationChannel, n api.AlertNotification) {
	now := time.Now()
	if _, _, err := s.store.QueueNotification(context.WithoutCancel(ctx), ch.ID, notificationKey(ch.ID, n), n, now,
		now.Add(s.cfg.NotifyMaxAge)); err != nil {
		s.log.Error("could not queue an alert notification", "channel", ch.Name, "alert", n.AlertID, "err", err)
		return
	}
	s.wakeOutbox()
}

// ---- admin API ----

// deliveryAccess looks up the channel of an outbox entry and whether the
// caller may see and retry it. A deleted channel counts as a vendor one.
func (s *Server) deliveryAccess(ctx context.Context, p *principal, chID string, names map[string]*api.NotificationChannel) (name string, see, edit bool) {
	ch, ok := names[chID]
	if !ok {
		c, err := s.store.GetChannel(ctx, chID)
		if err == nil {
			ch = c
		}
		names[chID] = ch
	}
	if ch == nil {
		see, edit = alertAccess(p, api.Selector{}, true)
		return "", see, edit
	}
	see, edit = alertAccess(p, ch.ClientScope, true)
	return ch.Name, see, edit
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := q.Get("status")
	switch status {
	case "", api.DeliveryPending, api.DeliveryDelivered, api.DeliveryDead:
	default:
		writeError(w, http.StatusBadRequest, "status must be pending, delivered or dead")
		return
	}
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be 1 to 1000")
			return
		}
		limit = n
	}
	list, err := s.store.ListNotificationDeliveries(r.Context(), store.DeliveryFilter{Status: status, ChannelID: q.Get("channel"), Limit: limit})
	if err != nil {
		s.internalError(w, err)
		return
	}
	p := principalFrom(r.Context())
	chans := map[string]*api.NotificationChannel{}
	out := make([]*api.NotificationDelivery, 0, len(list))
	for _, d := range list {
		name, see, _ := s.deliveryAccess(r.Context(), p, d.ChannelID, chans)
		if see {
			d.ChannelName = name
			out = append(out, d)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// visibleDelivery loads an outbox entry the caller may see, writing the
// error response if not.
func (s *Server) visibleDelivery(w http.ResponseWriter, r *http.Request) (d *api.NotificationDelivery, edit bool) {
	// An ID that isn't a number is one that doesn't exist.
	if id, perr := strconv.ParseInt(r.PathValue("id"), 10, 64); perr == nil {
		var err error
		d, err = s.store.GetNotificationDelivery(r.Context(), id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, err)
			return nil, false
		}
	}
	if d != nil {
		name, see, ed := s.deliveryAccess(r.Context(), principalFrom(r.Context()), d.ChannelID, map[string]*api.NotificationChannel{})
		if see {
			d.ChannelName = name
			return d, ed
		}
	}
	writeError(w, http.StatusNotFound, "notification not found")
	return nil, false
}

func (s *Server) handleGetDelivery(w http.ResponseWriter, r *http.Request) {
	if d, _ := s.visibleDelivery(w, r); d != nil {
		writeJSON(w, http.StatusOK, d)
	}
}

func (s *Server) handleRetryDelivery(w http.ResponseWriter, r *http.Request) {
	d, edit := s.visibleDelivery(w, r)
	if d == nil {
		return
	}
	if !edit {
		writeError(w, http.StatusForbidden, "you can't retry notifications of this channel")
		return
	}
	p := principalFrom(r.Context())
	now := time.Now()
	err := s.store.RetryNotification(r.Context(), d.ID, now, now.Add(s.cfg.NotifyMaxAge), "retry requested by "+p.name)
	switch {
	case errors.Is(err, store.ErrInUse):
		writeError(w, http.StatusConflict, "this notification was already delivered")
		return
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "the same notification is already waiting to be sent")
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	s.logEvent(r.Context(), "alert.delivery_retry", d.Notification.DeviceID, d.Notification.DeploymentID,
		fmt.Sprintf("retry of notification %d to %s about %q", d.ID, d.ChannelName, d.Notification.Rule))
	s.wakeOutbox()
	name := d.ChannelName
	d, err = s.store.GetNotificationDelivery(r.Context(), d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	d.ChannelName = name
	writeJSON(w, http.StatusOK, d)
}
