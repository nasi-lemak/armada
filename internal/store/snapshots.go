package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nasi-lemak/armada/internal/api"
)

// Device snapshots: the summary is kept as JSON for listing, the snapshot
// itself compressed (an OS package list is most of it).

// KeepSnapshots is how many snapshots are kept per device; older ones are
// dropped when a new one is saved.
const KeepSnapshots = 20

// SnapshotSummary describes a snapshot for lists.
func SnapshotSummary(sn *api.DeviceSnapshot) api.DeviceSnapshotSummary {
	sum := api.DeviceSnapshotSummary{
		ID: sn.ID, DeviceID: sn.DeviceID, DeviceName: sn.DeviceName, TakenAt: sn.TakenAt, TakenBy: sn.TakenBy,
		Reason: sn.Reason, Note: sn.Note, Packages: len(sn.Packages), Certs: len(sn.Certs), Config: len(sn.Config),
	}
	if sn.Software != nil {
		sum.OSPackages = len(sn.Software.Packages)
	}
	return sum
}

// PutSnapshot saves a snapshot and drops the device's oldest beyond
// KeepSnapshots.
func (s *Store) PutSnapshot(ctx context.Context, sn *api.DeviceSnapshot) error {
	data, err := gzipJSON(sn)
	if err != nil {
		return err
	}
	sum, err := json.Marshal(SnapshotSummary(sn))
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_snapshots (id, device_id, taken_at, summary, data) VALUES (?,?,?,?,?)`,
		sn.ID, sn.DeviceID, ts(sn.TakenAt), string(sum), data); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_snapshots WHERE device_id=? AND id NOT IN
		(SELECT id FROM device_snapshots WHERE device_id=? ORDER BY taken_at DESC, rowid DESC LIMIT ?)`, sn.DeviceID, sn.DeviceID, KeepSnapshots); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteSnapshot removes one snapshot.
func (s *Store) DeleteSnapshot(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM device_snapshots WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// DeviceSnapshot returns one snapshot, or ErrNotFound.
func (s *Store) DeviceSnapshot(ctx context.Context, id string) (*api.DeviceSnapshot, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT data FROM device_snapshots WHERE id=?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	sn := &api.DeviceSnapshot{}
	if err := gunzipJSON(data, sn); err != nil {
		return nil, err
	}
	return sn, nil
}

// DeviceSnapshots lists a device's snapshots, newest first.
func (s *Store) DeviceSnapshots(ctx context.Context, deviceID string) ([]api.DeviceSnapshotSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT summary FROM device_snapshots WHERE device_id=? ORDER BY taken_at DESC, rowid DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.DeviceSnapshotSummary{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var sum api.DeviceSnapshotSummary
		if err := json.Unmarshal([]byte(raw), &sum); err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, rows.Err()
}
