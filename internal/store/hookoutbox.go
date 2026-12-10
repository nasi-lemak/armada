package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The event webhook outbox: one row per event per webhook that wants it,
// queued by the fan-out from the activity log and delivered in order per
// webhook (see server/hooks.go).

// hookFanoutKey (in meta) is the ID of the last event fanned out to
// webhooks.
const hookFanoutKey = "hook_fanout_through"

const hookOutboxCols = `id, hook_id, event_id, event_type, status, attempts, created_at, next_attempt_at, give_up_at, delivered_at, last_error, history`

func scanHookDelivery(scan scanFunc, body *string) (*api.EventHookDelivery, error) {
	var d api.EventHookDelivery
	var hist string
	var created, next, giveUp, delivered int64
	dest := []any{&d.ID, &d.HookID, &d.EventID, &d.EventType, &d.Status, &d.Attempts, &created, &next, &giveUp, &delivered, &d.LastError, &hist}
	if body != nil {
		dest = append(dest, body)
	}
	if err := scan(dest...); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(hist), &d.History)
	if d.History == nil {
		d.History = []api.DeliveryAttempt{}
	}
	d.CreatedAt = fromTS(created)
	d.GiveUpAt = fromTS(giveUp)
	if d.Status == api.DeliveryPending {
		d.NextAttemptAt = optTS(next)
	}
	d.DeliveredAt = optTS(delivered)
	return &d, nil
}

// HookJob is an event to queue for a webhook.
type HookJob struct {
	HookID    string
	EventID   int64
	EventType string
	Body      []byte
}

// HookFanoutCursor returns the ID of the last event fanned out to
// webhooks. On first use it starts at the newest event, so history
// recorded before webhooks were durable is not replayed.
func (s *Store) HookFanoutCursor(ctx context.Context) (int64, error) {
	v, err := s.getMeta(ctx, hookFanoutKey)
	if err != nil {
		return 0, err
	}
	if v != "" {
		return strconv.ParseInt(v, 10, 64)
	}
	var last sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM events`).Scan(&last); err != nil {
		return 0, err
	}
	if err := s.setMeta(ctx, hookFanoutKey, strconv.FormatInt(last.Int64, 10)); err != nil {
		return 0, err
	}
	return last.Int64, nil
}

// EventsAfter returns up to limit events with IDs above afterID, oldest
// first.
func (s *Store) EventsAfter(ctx context.Context, afterID int64, limit int) ([]*api.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, type, device_id, deployment_id, message, actor, hash FROM events
		WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Event
	for rows.Next() {
		var e api.Event
		var t int64
		if err := rows.Scan(&e.ID, &t, &e.Type, &e.DeviceID, &e.DeploymentID, &e.Message, &e.Actor, &e.Hash); err != nil {
			return nil, err
		}
		e.Time = fromTS(t)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// QueueHookDeliveries adds jobs to the outbox and moves the fan-out cursor
// to through, in one transaction: an event is queued for its webhooks
// exactly once, even across a crash. A job already queued is skipped.
func (s *Store) QueueHookDeliveries(ctx context.Context, jobs []HookJob, through int64, now, giveUpAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, j := range jobs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO hook_outbox
			(hook_id, event_id, event_type, body, status, created_at, next_attempt_at, give_up_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			j.HookID, j.EventID, j.EventType, string(j.Body), api.DeliveryPending, ts(now), ts(now), ts(giveUpAt), ts(now)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)`, hookFanoutKey, strconv.FormatInt(through, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

// DueHookDelivery is a queued delivery with the body to send.
type DueHookDelivery struct {
	*api.EventHookDelivery
	Body []byte
}

// DueHookDeliveries returns, for each webhook not in skip, its oldest
// waiting delivery if that is due by now: a webhook receives its events
// in order.
func (s *Store) DueHookDeliveries(ctx context.Context, now time.Time, skip map[string]bool, limit int) ([]DueHookDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hookOutboxCols+`, body FROM hook_outbox
		WHERE id IN (SELECT MIN(id) FROM hook_outbox WHERE status = ? GROUP BY hook_id)
		AND next_attempt_at <= ? ORDER BY next_attempt_at, id`, api.DeliveryPending, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueHookDelivery
	for rows.Next() {
		var body string
		d, err := scanHookDelivery(rows.Scan, &body)
		if err != nil {
			return nil, err
		}
		if skip[d.HookID] {
			continue
		}
		out = append(out, DueHookDelivery{d, []byte(body)})
		if limit > 0 && len(out) == limit {
			break
		}
	}
	return out, rows.Err()
}

// RecordHookAttempt notes an attempt at a delivery and what happens next:
// pending (retry at next), delivered or dead.
func (s *Store) RecordHookAttempt(ctx context.Context, id int64, a api.DeliveryAttempt, status string, next time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hist string
	if err := tx.QueryRowContext(ctx, `SELECT history FROM hook_outbox WHERE id = ?`, id).Scan(&hist); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	h := appendAttempt(hist, a)
	var delivered int64
	if status == api.DeliveryDelivered {
		delivered = ts(a.At)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hook_outbox SET status = ?, attempts = attempts + 1, next_attempt_at = ?,
		delivered_at = ?, last_error = ?, history = ?, updated_at = ? WHERE id = ?`,
		status, ts(next), delivered, a.Error, h, ts(a.At), id); err != nil {
		return err
	}
	return tx.Commit()
}

func appendAttempt(hist string, a api.DeliveryAttempt) string {
	var h []api.DeliveryAttempt
	_ = json.Unmarshal([]byte(hist), &h)
	h = append(h, a)
	if len(h) > maxDeliveryHistory {
		h = h[len(h)-maxDeliveryHistory:]
	}
	return mustJSON(h)
}

// ExpireHookDeliveries dead-letters a webhook's waiting deliveries whose
// deadline passed (say, while it was turned off), without sending them.
func (s *Store) ExpireHookDeliveries(ctx context.Context, hookID string, now time.Time, note string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, history FROM hook_outbox WHERE hook_id = ? AND status = ? AND give_up_at <= ?`,
		hookID, api.DeliveryPending, ts(now))
	if err != nil {
		return 0, err
	}
	type row struct {
		id   int64
		hist string
	}
	var expired []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.hist); err != nil {
			rows.Close()
			return 0, err
		}
		expired = append(expired, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, r := range expired {
		if _, err := tx.ExecContext(ctx, `UPDATE hook_outbox SET status = ?, last_error = ?, history = ?, updated_at = ? WHERE id = ?`,
			api.DeliveryDead, note, appendAttempt(r.hist, api.DeliveryAttempt{At: now, Note: note}), ts(now), r.id); err != nil {
			return 0, err
		}
	}
	return len(expired), tx.Commit()
}

// GetHookDelivery returns one outbox entry with the body it sends.
func (s *Store) GetHookDelivery(ctx context.Context, id int64) (*api.EventHookDelivery, []byte, error) {
	var body string
	d, err := scanHookDelivery(s.db.QueryRowContext(ctx, `SELECT `+hookOutboxCols+`, body FROM hook_outbox WHERE id = ?`, id).Scan, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	return d, []byte(body), err
}

// HookDeliveryFilter narrows ListHookDeliveries; empty fields match all.
type HookDeliveryFilter struct {
	HookID string
	Status string
	Limit  int // default 200
}

// ListHookDeliveries returns outbox entries, newest first.
func (s *Store) ListHookDeliveries(ctx context.Context, f HookDeliveryFilter) ([]*api.EventHookDelivery, error) {
	q := `SELECT ` + hookOutboxCols + ` FROM hook_outbox WHERE 1=1`
	var args []any
	if f.HookID != "" {
		q += ` AND hook_id = ?`
		args = append(args, f.HookID)
	}
	if f.Status != "" {
		q += ` AND status = ?`
		args = append(args, f.Status)
	}
	if f.Limit <= 0 {
		f.Limit = 200
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*api.EventHookDelivery{}
	for rows.Next() {
		d, err := scanHookDelivery(rows.Scan, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RetryHookDeliveries sends a webhook's deliveries again, with a fresh
// allowance of attempts until giveUpAt: the one with id (dead or waiting),
// or, with id 0, all of the webhook's dead letters. They keep their place
// in the webhook's queue (by ID), so they go out before events queued after
// them. A delivered one can't be retried (ErrInUse). It returns how many
// were retried.
func (s *Store) RetryHookDeliveries(ctx context.Context, hookID string, id int64, now, giveUpAt time.Time, note string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	q := `SELECT id, status, history FROM hook_outbox WHERE hook_id = ? AND status != ?`
	args := []any{hookID, api.DeliveryPending}
	if id != 0 {
		q, args = `SELECT id, status, history FROM hook_outbox WHERE hook_id = ? AND id = ?`, []any{hookID, id}
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	type row struct {
		id           int64
		status, hist string
	}
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.status, &r.hist); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if id != 0 && len(found) == 0 {
		return 0, ErrNotFound
	}
	n := 0
	for _, r := range found {
		switch r.status {
		case api.DeliveryDelivered:
			if id != 0 {
				return 0, ErrInUse
			}
			continue
		case api.DeliveryPending:
			// Already waiting: send it now.
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hook_outbox SET status = ?, attempts = 0, next_attempt_at = ?, give_up_at = ?,
			history = ?, updated_at = ? WHERE id = ?`, api.DeliveryPending, ts(now), ts(giveUpAt),
			appendAttempt(r.hist, api.DeliveryAttempt{At: now, Note: note}), ts(now), r.id); err != nil {
			return 0, err
		}
		n++
	}
	return n, tx.Commit()
}

// DeleteHookDeliveries removes a webhook's outbox entries (it was deleted).
func (s *Store) DeleteHookDeliveries(ctx context.Context, hookID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hook_outbox WHERE hook_id = ?`, hookID)
	return err
}

// HookOutboxStats summarises the webhook outbox.
func (s *Store) HookOutboxStats(ctx context.Context) (OutboxStats, error) {
	return s.outboxStats(ctx, "hook_outbox")
}

// PruneHookOutbox deletes delivered entries last touched before
// deliveredBefore and dead letters before deadBefore.
func (s *Store) PruneHookOutbox(ctx context.Context, deliveredBefore, deadBefore time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hook_outbox WHERE (status = ? AND updated_at < ?) OR (status = ? AND updated_at < ?)`,
		api.DeliveryDelivered, ts(deliveredBefore), api.DeliveryDead, ts(deadBefore))
	return err
}
