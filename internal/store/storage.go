package store

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// StorageProblem says in a few words what is wrong with the server's disk
// if err comes from it, and "" for any other error.
func StorageProblem(err error) string {
	if err == nil {
		return ""
	}
	var se interface{ Code() int } // the SQLite driver's error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case 13: // SQLITE_FULL
			return "the disk is full"
		case 8: // SQLITE_READONLY
			return "the disk is read-only"
		case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
			return "another program holds the database locked"
		case 10, 14: // SQLITE_IOERR, SQLITE_CANTOPEN
			return "the disk reports errors"
		case 11, 26: // SQLITE_CORRUPT, SQLITE_NOTADB
			return "the database file is damaged"
		}
	}
	switch {
	case disk.Full(err):
		return "the disk is full"
	case errors.Is(err, syscall.EROFS):
		return "the disk is read-only"
	case errors.Is(err, syscall.EIO):
		return "the disk reports errors"
	}
	return ""
}

// LastCheckIn is the newest check-in of any device (zero without any).
func (s *Store) LastCheckIn(ctx context.Context) (time.Time, error) {
	var t int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(last_seen_at), 0) FROM devices`).Scan(&t)
	if err != nil || t == 0 {
		return time.Time{}, err
	}
	return fromTS(t), nil
}

// ClampLastSeen moves check-ins dated after now, from before the server's
// clock was set back, to now. Otherwise a device that went away would count
// as online until the clock had caught up.
func (s *Store) ClampLastSeen(ctx context.Context, now time.Time) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM devices WHERE last_seen_at > ?`, ts(now))
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.writeDevice(id, func() error {
			_, err := s.db.ExecContext(ctx, `UPDATE devices SET last_seen_at=? WHERE id=? AND last_seen_at>?`, ts(now), id, ts(now))
			return err
		}, func(d *api.Device) {
			if d.LastSeenAt.After(now) {
				d.LastSeenAt = fromTS(ts(now))
			}
		}); err != nil {
			return err
		}
	}
	return nil
}
