package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// HeldNotification is a notification waiting for its channel's quiet hours
// to end.
type HeldNotification struct {
	ID           int64
	ChannelID    string
	HeldAt       time.Time
	Notification api.AlertNotification
}

// HoldNotification keeps a notification for later.
func (s *Store) HoldNotification(ctx context.Context, channelID string, n api.AlertNotification, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO held_notifications (channel_id, spec, held_at) VALUES (?,?,?)`, channelID, mustJSON(n), ts(now))
	return err
}

// HeldNotifications returns every held notification by channel, oldest first.
func (s *Store) HeldNotifications(ctx context.Context) (map[string][]HeldNotification, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, channel_id, spec, held_at FROM held_notifications ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]HeldNotification{}
	for rows.Next() {
		var h HeldNotification
		var spec string
		var at int64
		if err := rows.Scan(&h.ID, &h.ChannelID, &spec, &at); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(spec), &h.Notification) != nil {
			continue
		}
		h.HeldAt = fromTS(at)
		out[h.ChannelID] = append(out[h.ChannelID], h)
	}
	return out, rows.Err()
}

// DeleteHeldNotifications removes held notifications for a channel up to
// and including id.
func (s *Store) DeleteHeldNotifications(ctx context.Context, channelID string, upTo int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM held_notifications WHERE channel_id = ? AND id <= ?`, channelID, upTo)
	return err
}
