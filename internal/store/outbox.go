package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// maxDeliveryHistory bounds the attempts kept per notification.
const maxDeliveryHistory = 20

const outboxCols = `id, channel_id, spec, status, attempts, created_at, next_attempt_at, give_up_at, delivered_at, last_error, history`

func scanDelivery(scan scanFunc) (*api.NotificationDelivery, error) {
	var d api.NotificationDelivery
	var spec, hist string
	var created, next, giveUp, delivered int64
	if err := scan(&d.ID, &d.ChannelID, &spec, &d.Status, &d.Attempts, &created, &next, &giveUp, &delivered, &d.LastError, &hist); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(spec), &d.Notification)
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

// QueueNotification adds a notification for a channel to the outbox. A
// notification with the same dedupe key still waiting to be sent is not
// added twice; added reports whether this one was.
func (s *Store) QueueNotification(ctx context.Context, channelID, dedupeKey string, n api.AlertNotification, now, giveUpAt time.Time) (id int64, added bool, err error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO notification_outbox
		(channel_id, dedupe_key, spec, status, created_at, next_attempt_at, give_up_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		channelID, dedupeKey, mustJSON(n), api.DeliveryPending, ts(now), ts(now), ts(giveUpAt), ts(now))
	if err != nil {
		return 0, false, err
	}
	if c, _ := res.RowsAffected(); c == 0 {
		err := s.db.QueryRowContext(ctx, `SELECT id FROM notification_outbox WHERE dedupe_key = ? AND status = ?`, dedupeKey, api.DeliveryPending).Scan(&id)
		return id, false, err
	}
	id, err = res.LastInsertId()
	return id, true, err
}

// DueNotifications returns, for each channel not in busy, its oldest
// waiting notification if that is due by now. Later notifications of a
// channel wait for earlier ones, so a channel receives them in order.
func (s *Store) DueNotifications(ctx context.Context, now time.Time, busy map[string]bool, limit int) ([]*api.NotificationDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+outboxCols+` FROM notification_outbox
		WHERE id IN (SELECT MIN(id) FROM notification_outbox WHERE status = ? GROUP BY channel_id)
		AND next_attempt_at <= ? ORDER BY next_attempt_at, id`, api.DeliveryPending, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.NotificationDelivery
	for rows.Next() {
		d, err := scanDelivery(rows.Scan)
		if err != nil {
			return nil, err
		}
		if busy[d.ChannelID] {
			continue
		}
		out = append(out, d)
		if limit > 0 && len(out) == limit {
			break
		}
	}
	return out, rows.Err()
}

// RecordDeliveryAttempt notes an attempt at sending a notification and
// what happens next: status pending (retry at next), delivered or dead.
func (s *Store) RecordDeliveryAttempt(ctx context.Context, id int64, a api.DeliveryAttempt, status string, next time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hist string
	if err := tx.QueryRowContext(ctx, `SELECT history FROM notification_outbox WHERE id = ?`, id).Scan(&hist); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var h []api.DeliveryAttempt
	_ = json.Unmarshal([]byte(hist), &h)
	h = append(h, a)
	if len(h) > maxDeliveryHistory {
		h = h[len(h)-maxDeliveryHistory:]
	}
	var delivered int64
	if status == api.DeliveryDelivered {
		delivered = ts(a.At)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET status = ?, attempts = attempts + 1, next_attempt_at = ?,
		delivered_at = ?, last_error = ?, history = ?, updated_at = ? WHERE id = ?`,
		status, ts(next), delivered, a.Error, mustJSON(h), ts(a.At), id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetNotificationDelivery returns one outbox entry.
func (s *Store) GetNotificationDelivery(ctx context.Context, id int64) (*api.NotificationDelivery, error) {
	d, err := scanDelivery(s.db.QueryRowContext(ctx, `SELECT `+outboxCols+` FROM notification_outbox WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// DeliveryFilter narrows ListNotificationDeliveries; empty fields match all.
type DeliveryFilter struct {
	Status    string
	ChannelID string
	Limit     int // default 200
}

// ListNotificationDeliveries returns outbox entries, newest first.
func (s *Store) ListNotificationDeliveries(ctx context.Context, f DeliveryFilter) ([]*api.NotificationDelivery, error) {
	q := `SELECT ` + outboxCols + ` FROM notification_outbox WHERE 1=1`
	var args []any
	if f.Status != "" {
		q += ` AND status = ?`
		args = append(args, f.Status)
	}
	if f.ChannelID != "" {
		q += ` AND channel_id = ?`
		args = append(args, f.ChannelID)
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
	out := []*api.NotificationDelivery{}
	for rows.Next() {
		d, err := scanDelivery(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RetryNotification sends a waiting or dead-lettered notification again as
// soon as possible, with a fresh allowance of attempts until giveUpAt. A
// delivered one can't be retried (ErrInUse); a dead one whose identical
// copy is already waiting is a conflict (ErrConflict).
func (s *Store) RetryNotification(ctx context.Context, id int64, now, giveUpAt time.Time, note string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status, hist string
	if err := tx.QueryRowContext(ctx, `SELECT status, history FROM notification_outbox WHERE id = ?`, id).Scan(&status, &hist); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if status == api.DeliveryDelivered {
		return ErrInUse
	}
	var h []api.DeliveryAttempt
	_ = json.Unmarshal([]byte(hist), &h)
	h = append(h, api.DeliveryAttempt{At: now, Note: note})
	if len(h) > maxDeliveryHistory {
		h = h[len(h)-maxDeliveryHistory:]
	}
	_, err = tx.ExecContext(ctx, `UPDATE notification_outbox SET status = ?, attempts = 0, next_attempt_at = ?, give_up_at = ?,
		history = ?, updated_at = ? WHERE id = ?`, api.DeliveryPending, ts(now), ts(giveUpAt), mustJSON(h), ts(now), id)
	if isUnique(err) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	return tx.Commit()
}

// OutboxStats summarises the notification outbox.
type OutboxStats struct {
	Pending       int
	OldestPending time.Time // zero if none
	Dead          int       // dead letters still kept
	LastDead      time.Time // when the latest was given up on; zero if none
}

// NotificationOutboxStats reports how the outbox is doing.
func (s *Store) NotificationOutboxStats(ctx context.Context) (OutboxStats, error) {
	return s.outboxStats(ctx, "notification_outbox")
}

func (s *Store) outboxStats(ctx context.Context, table string) (OutboxStats, error) {
	var st OutboxStats
	var oldest, lastDead sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(created_at) FROM `+table+` WHERE status = ?`,
		api.DeliveryPending).Scan(&st.Pending, &oldest); err != nil {
		return st, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(updated_at) FROM `+table+` WHERE status = ?`,
		api.DeliveryDead).Scan(&st.Dead, &lastDead); err != nil {
		return st, err
	}
	if oldest.Valid {
		st.OldestPending = fromTS(oldest.Int64)
	}
	if lastDead.Valid {
		st.LastDead = fromTS(lastDead.Int64)
	}
	return st, nil
}

// PruneNotificationOutbox deletes delivered notifications last touched
// before deliveredBefore and dead letters before deadBefore.
func (s *Store) PruneNotificationOutbox(ctx context.Context, deliveredBefore, deadBefore time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM notification_outbox WHERE (status = ? AND updated_at < ?) OR (status = ? AND updated_at < ?)`,
		api.DeliveryDelivered, ts(deliveredBefore), api.DeliveryDead, ts(deadBefore))
	return err
}
