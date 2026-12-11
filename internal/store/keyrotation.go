package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Device key rotation, in two steps so a device can't be locked out: a new
// key is issued at a check-in while the old one keeps working, and the old
// one stops working when the device first uses the new one.

// RequestKeyRotation asks for a device's key to be replaced at its next
// check-in. A rotation already pending is left as it is.
func (s *Store) RequestKeyRotation(ctx context.Context, deviceID, by string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO key_rotations (device_id, requested_at, requested_by) VALUES (?,?,?)
		ON CONFLICT(device_id) DO UPDATE SET requested_at = excluded.requested_at, requested_by = excluded.requested_by,
			new_key_hash = '', issued_at = 0, completed_at = 0
		WHERE key_rotations.completed_at <> 0`, deviceID, ts(now), by)
	return err
}

// KeyRotation returns a device's rotation state, or nil if its key was
// never rotated.
func (s *Store) KeyRotation(ctx context.Context, deviceID string) (*api.KeyRotation, error) {
	rows, err := s.keyRotations(ctx, `WHERE device_id = ?`, deviceID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[deviceID], nil
}

// KeyRotations returns every device's rotation state.
func (s *Store) KeyRotations(ctx context.Context) (map[string]*api.KeyRotation, error) {
	return s.keyRotations(ctx, ``)
}

func (s *Store) keyRotations(ctx context.Context, where string, args ...any) (map[string]*api.KeyRotation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, requested_at, requested_by, issued_at, completed_at FROM key_rotations `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*api.KeyRotation{}
	for rows.Next() {
		var id string
		var req, issued, done int64
		var kr api.KeyRotation
		if err := rows.Scan(&id, &req, &kr.RequestedBy, &issued, &done); err != nil {
			return nil, err
		}
		kr.RequestedAt = fromTS(req)
		if issued != 0 {
			t := fromTS(issued)
			kr.IssuedAt = &t
		}
		if done != 0 {
			t := fromTS(done)
			kr.CompletedAt = &t
		}
		kr.Pending = done == 0
		out[id] = &kr
	}
	return out, rows.Err()
}

// IssueRotatedKey records the hash of the new key handed to a device whose
// rotation is pending (replacing one issued before, if the device never
// got it). It reports false if no rotation is pending.
func (s *Store) IssueRotatedKey(ctx context.Context, deviceID, newKeyHash string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE key_rotations SET new_key_hash = ?, issued_at = ? WHERE device_id = ? AND completed_at = 0`,
		newKeyHash, ts(now), deviceID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CompleteKeyRotation is called when a request arrives with a key that
// isn't the device's current one. If it is a device's newly issued key, it
// becomes the device's key (the old one stops working) and the device is
// returned; otherwise ErrNotFound.
func (s *Store) CompleteKeyRotation(ctx context.Context, newKeyHash string, now time.Time) (*api.Device, error) {
	if newKeyHash == "" {
		return nil, ErrNotFound
	}
	var id string
	err := s.changeKeys(func() ([]string, string, error) {
		var err error
		id, err = s.completeKeyRotation(ctx, newKeyHash, now)
		return []string{id}, newKeyHash, err
	})
	if err != nil {
		return nil, err
	}
	return s.GetDevice(ctx, id)
}

func (s *Store) completeKeyRotation(ctx context.Context, newKeyHash string, now time.Time) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, `SELECT device_id FROM key_rotations WHERE new_key_hash = ? AND completed_at = 0`, newKeyHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	} else if err != nil {
		return "", err
	}
	// A retired device's key was destroyed; it doesn't come back this way.
	res, err := tx.ExecContext(ctx, `UPDATE devices SET key_hash = ? WHERE id = ? AND lifecycle <> 'retired'`, newKeyHash, id)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE key_rotations SET new_key_hash = '', completed_at = ? WHERE device_id = ?`, ts(now), id); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return id, nil
}
