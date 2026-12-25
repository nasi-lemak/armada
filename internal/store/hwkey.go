package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nasi-lemak/armada/internal/api"
)

func cloneHardwareKey(k *api.DeviceHardwareKey) *api.DeviceHardwareKey {
	if k == nil {
		return nil
	}
	c := *k
	if k.Refused != nil {
		r := *k.Refused
		c.Refused = &r
	}
	return &c
}

// UpdateHardwareKey changes the hardware key a device is bound to. fn gets
// the current one (nil if none) and returns the new one, or an error to
// leave it as it is. Nothing else changes it meanwhile. It returns the
// result. A retired device has none and gets none: ErrNotFound.
func (s *Store) UpdateHardwareKey(ctx context.Context, deviceID string, fn func(*api.DeviceHardwareKey) (*api.DeviceHardwareKey, error)) (*api.DeviceHardwareKey, error) {
	var next *api.DeviceHardwareKey
	err := s.writeDevice(deviceID, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var raw, lifecycle string
		err = tx.QueryRowContext(ctx, `SELECT bound_key, lifecycle FROM devices WHERE id = ?`, deviceID).Scan(&raw, &lifecycle)
		if errors.Is(err, sql.ErrNoRows) || err == nil && lifecycle == api.LifecycleRetired {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var cur *api.DeviceHardwareKey
		if raw != "" {
			cur = &api.DeviceHardwareKey{}
			if err := json.Unmarshal([]byte(raw), cur); err != nil {
				return err
			}
		}
		if next, err = fn(cur); err != nil {
			return err
		}
		raw = ""
		if next != nil {
			raw = mustJSON(next)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET bound_key = ? WHERE id = ?`, raw, deviceID); err != nil {
			return err
		}
		return tx.Commit()
	}, func(d *api.Device) { d.HardwareKey = cloneHardwareKey(next) })
	if err != nil {
		return nil, err
	}
	return cloneHardwareKey(next), nil
}
