package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Device identity: each agent numbers its check-ins (an epoch it raises
// at every start, and a counter within it). The numbers only go up for one
// copy of a device's identity, so a check-in numbered below the last one
// means another copy is checking in too, or the state was restored from
// an old copy.

// regressionWindow is how long check-ins that went backwards are counted
// together. One can happen innocently (a slow request overtaken by the
// next); a copy running alongside goes backwards at every check-in.
const regressionWindow = 24 * time.Hour

// CheckInSequence records a check-in's epoch and counter. It returns how
// many check-ins went backwards within the window, counting this one (0
// if this one moved forward or repeated the last one).
func (s *Store) CheckInSequence(ctx context.Context, deviceID string, epoch, seq int64, now time.Time) (int, error) {
	// The usual case, the count moving on, in one statement.
	res, err := s.db.ExecContext(ctx, `UPDATE device_identity SET epoch = ?, seq = ? WHERE device_id = ? AND (? > epoch OR (? = epoch AND ? >= seq))`,
		epoch, seq, deviceID, epoch, epoch, seq)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return 0, nil
	}
	// The device's first count, or one going back.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var lastEpoch, lastSeq int64
	var regressions int
	var regressedAt int64
	err = tx.QueryRowContext(ctx, `SELECT epoch, seq, regressions, regressed_at FROM device_identity WHERE device_id = ?`, deviceID).
		Scan(&lastEpoch, &lastSeq, &regressions, &regressedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, `INSERT INTO device_identity (device_id, epoch, seq) VALUES (?,?,?)`, deviceID, epoch, seq)
		if err != nil {
			return 0, err
		}
		return 0, tx.Commit()
	case err != nil:
		return 0, err
	}
	if epoch > lastEpoch || epoch == lastEpoch && seq >= lastSeq {
		if _, err := tx.ExecContext(ctx, `UPDATE device_identity SET epoch = ?, seq = ? WHERE device_id = ?`, epoch, seq, deviceID); err != nil {
			return 0, err
		}
		return 0, tx.Commit()
	}
	if now.Sub(fromTS(regressedAt)) > regressionWindow {
		regressions = 0
	}
	regressions++
	if _, err := tx.ExecContext(ctx, `UPDATE device_identity SET regressions = ?, regressed_at = ? WHERE device_id = ?`, regressions, ts(now), deviceID); err != nil {
		return 0, err
	}
	return regressions, tx.Commit()
}

// SetIdentityAlert marks a device's identity as in question. It returns
// false if it already was (the first reason is kept).
func (s *Store) SetIdentityAlert(ctx context.Context, deviceID, reason string, now time.Time) (bool, error) {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO device_identity (device_id) VALUES (?) ON CONFLICT(device_id) DO NOTHING`, deviceID); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE device_identity SET alert = ?, alert_at = ? WHERE device_id = ? AND alert = ''`, reason, ts(now), deviceID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// IdentityAlert returns why a device's identity is in question, or nil.
func (s *Store) IdentityAlert(ctx context.Context, deviceID string) (*api.IdentityAlert, error) {
	var a api.IdentityAlert
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT alert, alert_at FROM device_identity WHERE device_id = ? AND alert <> ''`, deviceID).Scan(&a.Reason, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	a.Since = fromTS(at).UTC()
	return &a, nil
}

// IdentityAlerts returns every device whose identity is in question.
func (s *Store) IdentityAlerts(ctx context.Context) (map[string]*api.IdentityAlert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, alert, alert_at FROM device_identity WHERE alert <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*api.IdentityAlert{}
	for rows.Next() {
		var id string
		var a api.IdentityAlert
		var at int64
		if err := rows.Scan(&id, &a.Reason, &at); err != nil {
			return nil, err
		}
		a.Since = fromTS(at).UTC()
		out[id] = &a
	}
	return out, rows.Err()
}

// ClearIdentityAlert clears the alert and forgets the check-in numbers, so
// the next check-in starts a new count. It returns false if there was no
// alert.
func (s *Store) ClearIdentityAlert(ctx context.Context, deviceID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE device_identity SET alert = '', alert_at = 0, epoch = 0, seq = 0, regressions = 0, regressed_at = 0
		WHERE device_id = ? AND alert <> ''`, deviceID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
