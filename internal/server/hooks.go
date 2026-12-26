package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// Event webhooks: every activity-log event goes to the webhooks whose type
// filter matches, signed with the webhook's secret. A client's webhook gets
// only events about that client's devices (what its activity log shows)
// and may only reach public HTTPS addresses.
//
// Delivery is durable (the webhook outbox, like the notification outbox):
// a fan-out reads the activity log after a cursor and, in one transaction,
// queues a delivery per event per matching webhook and moves the cursor,
// so each event is queued exactly once even across a crash. Each webhook
// receives its events in order, one at a time; webhooks don't wait for each
// other. Failed sends are retried with backoff until NotifyMaxAttempts or
// NotifyMaxAge, then dead-lettered (kept 30 days, retryable). A webhook
// whose deliveries are dead-lettered hookMaxFailures times in a row is
// turned off. Delivery is at least once: X-Armada-Delivery and the event
// ID in the body let receivers drop repeats.

const (
	maxEventHooks     = 50
	hookMaxFailures   = 20      // dead letters in a row before a webhook is turned off
	hookFanoutBatch   = 500     // events read per fan-out pass
	hookEventsSkipped = "hook." // a webhook's own events never go to webhooks (no loops)
	// Delivered webhook events are kept for the record for less time than
	// notifications: there are many more of them.
	hookDeliveredRetention = 3 * 24 * time.Hour
)

var hookTypeRe = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*(\.\*|\*)?$|^\*$`)

// eventHookState caches the webhooks, so fanning out an event doesn't read
// them from the database each time, and runs the webhook outbox.
type eventHookState struct {
	mu     sync.Mutex
	loaded bool
	all    []*api.EventHook
	q      outboxState
	// cursor is the last event fanned out (read from the database at
	// start, then owned by the outbox loop).
	cursor   int64
	statusMu sync.Mutex // serializes delivery-status writes
}

// startEventHooks fixes where the fan-out starts before the server takes
// any request: read later, on the loop's first pass, it would count events
// logged meanwhile as already fanned out, and they'd never be sent.
func (s *Server) startEventHooks() error {
	c, err := s.store.HookFanoutCursor(context.Background())
	if err != nil {
		return fmt.Errorf("event webhooks: could not read the fan-out position: %w", err)
	}
	s.hooks.cursor = c
	s.hooks.q.start(func() {
		s.fanoutHooks()
		s.dispatchHooks()
	})
	return nil
}

func (s *Server) stopEventHooks() { s.hooks.q.shutdown() }

// wakeHooks makes the outbox loop look for new events and due deliveries now.
func (s *Server) wakeHooks() {
	if s.hooks.q.wake != nil {
		s.hooks.q.poke()
	}
}

func (s *Server) invalidateHooks() {
	s.hooks.mu.Lock()
	s.hooks.loaded = false
	s.hooks.mu.Unlock()
}

// loadHooks returns every webhook (cached).
func (s *Server) loadHooks(ctx context.Context) ([]*api.EventHook, error) {
	s.hooks.mu.Lock()
	defer s.hooks.mu.Unlock()
	if !s.hooks.loaded {
		all, err := s.store.ListEventHooks(ctx)
		if err != nil {
			return nil, err
		}
		s.hooks.all, s.hooks.loaded = all, true
	}
	return s.hooks.all, nil
}

func hookWants(h *api.EventHook, typ string) bool {
	if len(h.Types) == 0 {
		return true
	}
	for _, t := range h.Types {
		if t == "*" || t == typ {
			return true
		}
		if p, ok := strings.CutSuffix(t, "*"); ok && strings.HasPrefix(typ, p) {
			return true
		}
	}
	return false
}

// fanoutHooks queues the events recorded since the last pass for the
// webhooks that want them.
func (s *Server) fanoutHooks() {
	ctx := s.hooks.q.ctx
	fail := func(what string, err error) {
		if ctx.Err() == nil {
			s.log.Error("event webhooks: "+what, "err", err)
		}
	}
	for ctx.Err() == nil {
		events, err := s.store.EventsAfter(ctx, s.hooks.cursor, hookFanoutBatch)
		if err != nil {
			fail("could not read new events", err)
			return
		}
		if len(events) == 0 {
			return
		}
		all, err := s.loadHooks(ctx)
		if err != nil {
			fail("could not load webhooks", err)
			return
		}
		jobs := s.hookJobs(ctx, all, events)
		now := time.Now()
		through := events[len(events)-1].ID
		if err := s.store.QueueHookDeliveries(ctx, jobs, through, now, now.Add(s.cfg.NotifyMaxAge)); err != nil {
			fail("could not queue deliveries", err)
			return
		}
		s.hooks.cursor = through
		if len(events) < hookFanoutBatch {
			return
		}
	}
}

// hookJobs works out which enabled webhooks get which events, with the
// body each is sent.
func (s *Server) hookJobs(ctx context.Context, all []*api.EventHook, events []*api.Event) []store.HookJob {
	var jobs []store.HookJob
	devices := map[string]*api.Device{}
	for _, e := range events {
		if strings.HasPrefix(e.Type, hookEventsSkipped) {
			continue
		}
		for _, h := range all {
			if !h.Enabled || !hookWants(h, e.Type) {
				continue
			}
			dev, seen := devices[e.DeviceID]
			if !seen && e.DeviceID != "" {
				if d, err := s.store.GetDevice(ctx, e.DeviceID); err == nil {
					dev = d
				}
				devices[e.DeviceID] = dev
			}
			if !scopeEmpty(h.ClientScope) && (dev == nil || !rollout.Matches(h.ClientScope, dev)) {
				continue // clients get events about their own devices only
			}
			body, err := json.Marshal(hookPayload(h, e, dev))
			if err != nil {
				continue
			}
			jobs = append(jobs, store.HookJob{HookID: h.ID, EventID: e.ID, EventType: e.Type, Body: body})
		}
	}
	return jobs
}

func hookPayload(h *api.EventHook, e *api.Event, dev *api.Device) api.EventHookPayload {
	p := api.EventHookPayload{Version: "1", ID: e.ID, Time: e.Time.UTC(), Type: e.Type, Message: e.Message, Actor: e.Actor,
		DeploymentID: e.DeploymentID, Hook: h.Name}
	if dev != nil {
		p.Device = &api.HookDevice{ID: dev.ID, Name: dev.Name, Channel: dev.Channel, Labels: dev.Labels}
	}
	if !scopeEmpty(h.ClientScope) {
		p.DeploymentID = "" // rollouts are the vendor's
	}
	return p
}

// dispatchHooks starts a send for each enabled webhook that is idle and has
// a delivery due. A turned-off webhook's deliveries wait.
func (s *Server) dispatchHooks() {
	q := &s.hooks.q
	free, skip := q.idle(s.cfg.NotifyWorkers)
	if free <= 0 {
		return
	}
	all, err := s.loadHooks(q.ctx)
	if err != nil {
		return
	}
	for _, h := range all {
		if !h.Enabled {
			skip[h.ID] = true
		}
	}
	due, err := s.store.DueHookDeliveries(q.ctx, time.Now(), skip, free)
	if err != nil {
		if q.ctx.Err() == nil {
			s.log.Error("could not read the webhook outbox", "err", err)
		}
		return
	}
	for _, d := range due {
		q.launch(d.HookID, func() time.Time { return s.attemptHook(d) })
	}
}

func (s *Server) attemptHook(d store.DueHookDelivery) (retryAt time.Time) {
	q := &s.hooks.q
	start := time.Now()
	var sendErr error
	final := false
	h, err := s.store.GetEventHook(q.ctx, d.HookID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		sendErr, final = errors.New("the webhook was deleted"), true
	case err != nil:
		return retryAt // try again on the next pass
	case !h.Enabled:
		return retryAt // turned off meanwhile: waits
	default:
		ctx, cancel := context.WithTimeout(q.ctx, notifySendTimeout)
		sendErr = s.deliverHook(ctx, h, d.EventType, d.Body, d.ID)
		cancel()
	}
	if q.ctx.Err() != nil {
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
	if err := s.store.RecordHookAttempt(rctx, d.ID, a, status, next); err != nil {
		if !errors.Is(err, store.ErrNotFound) { // deleted with its webhook
			s.log.Error("webhook outbox: could not record a delivery attempt", "id", d.ID, "err", err)
		}
		return retryAt
	}
	switch status {
	case api.DeliveryDelivered:
		q.delivered.Add(1)
	case api.DeliveryPending:
		q.retried.Add(1)
		s.log.Warn("event webhook delivery failed; will retry", "hook", h.Name, "event", d.EventID,
			"attempt", d.Attempts+1, "retry_at", next.Format(time.RFC3339), "err", sendErr)
		return next
	case api.DeliveryDead:
		q.dead.Add(1)
	}
	if h != nil {
		out := api.HookDelivery{At: now, EventID: d.EventID, EventType: d.EventType, OK: sendErr == nil, Attempts: d.Attempts + 1}
		if sendErr != nil {
			out.Error = a.Error
		}
		s.recordDelivery(h.ID, d.ID, out)
	}
	return next
}

// deliverHook makes one signed POST. delivery is the outbox entry's ID
// (0 for a test).
func (s *Server) deliverHook(ctx context.Context, h *api.EventHook, typ string, body []byte, delivery int64) (err error) {
	if !scopeEmpty(h.ClientScope) {
		ctx = withClientChannel(ctx)
		defer func() { err = clientSafe(err) }()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "armada-server")
	req.Header.Set("X-Armada-Event", typ)
	req.Header.Set("X-Armada-Hook", h.ID)
	if delivery != 0 {
		req.Header.Set("X-Armada-Delivery", strconv.FormatInt(delivery, 10))
	}
	if h.Secret != "" {
		secret, err := s.secrets.open(h.Secret)
		if err != nil {
			return fmt.Errorf("the webhook's secret can't be read: %w", err)
		}
		ts := strconv.FormatInt(s.now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		req.Header.Set("X-Armada-Timestamp", ts)
		req.Header.Set("X-Armada-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return s.doNotifyRequest(req)
}

// recordDelivery saves the outcome of a delivery (delivered, or given up
// on); too many given up on in a row turn the webhook off.
func (s *Server) recordDelivery(id string, delivery int64, d api.HookDelivery) {
	s.hooks.statusMu.Lock()
	defer s.hooks.statusMu.Unlock()
	ctx := context.Background()
	h, err := s.store.GetEventHook(ctx, id)
	if err != nil {
		return
	}
	h.LastDelivery = &d
	if d.OK {
		h.Failures = 0
	} else {
		h.Failures++
		s.logEvent(ctx, "hook.delivery_failed", "", "", fmt.Sprintf("event webhook %q gave up delivering %s #%d after %d attempt(s): %s (delivery %d; retry it from the webhook's deliveries)",
			h.Name, d.EventType, d.EventID, d.Attempts, d.Error, delivery))
		if h.Failures >= hookMaxFailures && h.Enabled {
			h.Enabled = false
			h.DisabledReason = fmt.Sprintf("turned off after %d deliveries in a row were given up on; last error: %s", h.Failures, d.Error)
			s.logEvent(ctx, "hook.disabled", "", "", fmt.Sprintf("event webhook %q %s", h.Name, h.DisabledReason))
		}
	}
	if err := s.store.PutEventHook(ctx, h); err != nil {
		s.log.Error("save webhook delivery", "hook", id, "err", err)
	}
	s.invalidateHooks()
}

// ---- API ----

func redactHook(h *api.EventHook) *api.EventHook {
	c := *h
	c.HasSecret, c.Secret, c.RotateSecret = h.Secret != "", "", false
	return &c
}

func (s *Server) validateHook(h *api.EventHook) error {
	h.Name = strings.TrimSpace(h.Name)
	if h.Name == "" || len(h.Name) > 100 {
		return errors.New("give it a name (up to 100 characters)")
	}
	u, err := url.Parse(strings.TrimSpace(h.URL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("url must be an http(s):// URL")
	}
	h.URL = u.String()
	if !scopeEmpty(h.ClientScope) {
		if u.Scheme != "https" {
			return errors.New("client webhooks must use an https:// URL")
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil && !publicIP(ip) && !s.allowPrivateClientTargets {
			return errNonPublic
		}
	}
	for i, t := range h.Types {
		t = strings.ToLower(strings.TrimSpace(t))
		if !hookTypeRe.MatchString(t) {
			return fmt.Errorf("invalid event type %q (use e.g. device.enrolled or alert.*)", h.Types[i])
		}
		h.Types[i] = t
	}
	return nil
}

func newHookSecret() string { return newSecret("whsec") }

func (s *Server) handleListHooks(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListEventHooks(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	p := principalFrom(r.Context())
	out := []*api.EventHook{}
	for _, h := range all {
		if see, _ := alertAccess(p, h.ClientScope, true); see {
			out = append(out, redactHook(h))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateHook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var h api.EventHook
	if !readJSON(w, r, &h) {
		return
	}
	all, err := s.store.ListEventHooks(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(all) >= maxEventHooks {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d event webhooks", maxEventHooks))
		return
	}
	p := principalFrom(ctx)
	if h.ClientScope, err = pickClientScope(p, h.ClientScope, true, "event webhooks"); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := s.validateHook(&h); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plain := strings.TrimSpace(h.Secret)
	if plain == "" {
		plain = newHookSecret()
	}
	h.ID, h.Secret, h.CreatedBy, h.CreatedAt = newID("hook"), s.secrets.seal(plain), p.name, s.now()
	h.UpdatedAt = h.CreatedAt
	h.LastDelivery, h.Failures, h.DisabledReason, h.RotateSecret = nil, 0, "", false
	if err := s.store.PutEventHook(ctx, &h); err != nil {
		s.internalError(w, err)
		return
	}
	s.invalidateHooks()
	s.logEvent(ctx, "hook.created", "", "", fmt.Sprintf("event webhook %q created for %s", h.Name, hookTypesText(&h)))
	out := redactHook(&h)
	out.Secret = plain // shown once
	writeJSON(w, http.StatusCreated, out)
}

func hookTypesText(h *api.EventHook) string {
	if len(h.Types) == 0 {
		return "all events"
	}
	return strings.Join(h.Types, ", ")
}

func (s *Server) loadHook(w http.ResponseWriter, r *http.Request, edit bool) (*api.EventHook, bool) {
	h, err := s.store.GetEventHook(r.Context(), r.PathValue("id"))
	if err == nil {
		see, canEdit := alertAccess(principalFrom(r.Context()), h.ClientScope, true)
		switch {
		case !see:
			err = store.ErrNotFound
		case edit && !canEdit:
			writeError(w, http.StatusForbidden, "you can't change this webhook")
			return nil, false
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "event webhook not found")
		return nil, false
	} else if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	return h, true
}

func (s *Server) handleUpdateHook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	old, ok := s.loadHook(w, r, true)
	if !ok {
		return
	}
	var h api.EventHook
	if !readJSON(w, r, &h) {
		return
	}
	h.ID, h.ClientScope, h.CreatedBy, h.CreatedAt, h.LastDelivery = old.ID, old.ClientScope, old.CreatedBy, old.CreatedAt, old.LastDelivery
	h.UpdatedAt = s.now()
	if err := s.validateHook(&h); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plain := ""
	switch {
	case h.RotateSecret:
		plain = newHookSecret()
		h.Secret = s.secrets.seal(plain)
	case strings.TrimSpace(h.Secret) != "":
		h.Secret = s.secrets.seal(strings.TrimSpace(h.Secret))
	default:
		h.Secret = old.Secret
	}
	if h.Enabled && !old.Enabled {
		h.Failures, h.DisabledReason = 0, "" // turned back on
	} else {
		h.Failures, h.DisabledReason = old.Failures, old.DisabledReason
	}
	h.RotateSecret = false
	if err := s.store.PutEventHook(ctx, &h); err != nil {
		s.internalError(w, err)
		return
	}
	s.invalidateHooks()
	if h.Enabled && !old.Enabled {
		// Deliveries that waited past their deadline while it was off are
		// given up on (they can still be retried), not sent all at once.
		if n, err := s.store.ExpireHookDeliveries(ctx, h.ID, time.Now(), "expired while the webhook was off"); err != nil {
			s.log.Error("expire webhook deliveries", "hook", h.ID, "err", err)
		} else if n > 0 {
			s.logEvent(ctx, "hook.deliveries_expired", "", "", fmt.Sprintf("event webhook %q: %s expired while it was off", h.Name, countOf(n, "delivery", "deliveries")))
		}
		s.wakeHooks()
	}
	s.logEvent(ctx, "hook.updated", "", "", fmt.Sprintf("event webhook %q updated", h.Name))
	out := redactHook(&h)
	out.Secret = plain
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteHook(w http.ResponseWriter, r *http.Request) {
	h, ok := s.loadHook(w, r, true)
	if !ok {
		return
	}
	if err := s.store.DeleteEventHook(r.Context(), h.ID); err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.store.DeleteHookDeliveries(r.Context(), h.ID); err != nil {
		s.log.Error("delete webhook deliveries", "hook", h.ID, "err", err)
	}
	s.invalidateHooks()
	s.logEvent(r.Context(), "hook.deleted", "", "", fmt.Sprintf("event webhook %q deleted", h.Name))
	w.WriteHeader(http.StatusNoContent)
}

// handleTestHook sends a hook.test event now and reports the result.
func (s *Server) handleTestHook(w http.ResponseWriter, r *http.Request) {
	h, ok := s.loadHook(w, r, true)
	if !ok {
		return
	}
	e := &api.Event{Time: s.now(), Type: "hook.test", Message: "test delivery for event webhook " + h.Name, Actor: principalFrom(r.Context()).name}
	body, _ := json.Marshal(hookPayload(h, e, nil))
	ctx, cancel := context.WithTimeout(r.Context(), notifySendTimeout)
	defer cancel()
	err := s.deliverHook(ctx, h, e.Type, body, 0)
	res := map[string]any{"ok": err == nil}
	if err != nil {
		res["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- deliveries (the webhook outbox) ----

func (s *Server) handleListHookDeliveries(w http.ResponseWriter, r *http.Request) {
	h, ok := s.loadHook(w, r, false)
	if !ok {
		return
	}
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
	list, err := s.store.ListHookDeliveries(r.Context(), store.HookDeliveryFilter{HookID: h.ID, Status: status, Limit: limit})
	if err != nil {
		s.internalError(w, err)
		return
	}
	for _, d := range list {
		d.HookName = h.Name
	}
	writeJSON(w, http.StatusOK, list)
}

// hookDelivery loads a delivery of the webhook in the path.
func (s *Server) hookDelivery(w http.ResponseWriter, r *http.Request, h *api.EventHook) (*api.EventHookDelivery, []byte, bool) {
	var d *api.EventHookDelivery
	var body []byte
	// An ID that isn't a number is one that doesn't exist.
	if id, perr := strconv.ParseInt(r.PathValue("delivery"), 10, 64); perr == nil {
		var err error
		d, body, err = s.store.GetHookDelivery(r.Context(), id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, err)
			return nil, nil, false
		}
	}
	if d == nil || d.HookID != h.ID {
		writeError(w, http.StatusNotFound, "delivery not found")
		return nil, nil, false
	}
	d.HookName = h.Name
	return d, body, true
}

func (s *Server) handleGetHookDelivery(w http.ResponseWriter, r *http.Request) {
	h, ok := s.loadHook(w, r, false)
	if !ok {
		return
	}
	d, body, ok := s.hookDelivery(w, r, h)
	if !ok {
		return
	}
	var p api.EventHookPayload
	if json.Unmarshal(body, &p) == nil {
		d.Payload = &p
	}
	writeJSON(w, http.StatusOK, d)
}

// handleRetryHookDeliveries retries all of a webhook's dead letters.
func (s *Server) handleRetryHookDeliveries(w http.ResponseWriter, r *http.Request) {
	if h, ok := s.loadHook(w, r, true); ok {
		s.retryHookDeliveries(w, r, h, 0)
	}
}

// handleRetryHookDelivery retries one delivery, dead or waiting.
func (s *Server) handleRetryHookDelivery(w http.ResponseWriter, r *http.Request) {
	h, ok := s.loadHook(w, r, true)
	if !ok {
		return
	}
	if d, _, ok := s.hookDelivery(w, r, h); ok {
		s.retryHookDeliveries(w, r, h, d.ID)
	}
}

func (s *Server) retryHookDeliveries(w http.ResponseWriter, r *http.Request, h *api.EventHook, id int64) {
	p := principalFrom(r.Context())
	now := time.Now()
	n, err := s.store.RetryHookDeliveries(r.Context(), h.ID, id, now, now.Add(s.cfg.NotifyMaxAge), "retry requested by "+p.name)
	switch {
	case errors.Is(err, store.ErrInUse):
		writeError(w, http.StatusConflict, "this event was already delivered")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "delivery not found")
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	if n > 0 {
		what := countOf(n, "failed delivery", "failed deliveries")
		if id != 0 {
			what = fmt.Sprintf("delivery %d", id)
		}
		s.logEvent(r.Context(), "hook.delivery_retry", "", "", fmt.Sprintf("event webhook %q: retry of %s", h.Name, what))
		s.wakeHooks()
	}
	if !h.Enabled {
		w.Header().Set("Warning", `199 - "the webhook is off; retried deliveries wait until it is turned on"`)
	}
	writeJSON(w, http.StatusOK, api.HookRetryResult{Retried: n})
}

// countOf writes "1 delivery" or "3 deliveries".
func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
