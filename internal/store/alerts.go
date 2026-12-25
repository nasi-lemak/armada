package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

func (s *Store) putDoc(ctx context.Context, table, id string, created time.Time, v any) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO `+table+` (id, spec, created_at) VALUES (?,?,?)
		ON CONFLICT(id) DO UPDATE SET spec=excluded.spec`, id, mustJSON(v), ts(created))
	return err
}

func (s *Store) getDoc(ctx context.Context, table, id string, v any) error {
	var spec string
	err := s.db.QueryRowContext(ctx, `SELECT spec FROM `+table+` WHERE id=?`, id).Scan(&spec)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return json.Unmarshal([]byte(spec), v)
}

func listDocs[T any](ctx context.Context, s *Store, table string) ([]*T, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT spec FROM `+table+` ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*T
	for rows.Next() {
		var spec string
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		v := new(T)
		if err := json.Unmarshal([]byte(spec), v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) deleteDoc(ctx context.Context, table, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// PutMaintenance creates or replaces a maintenance window.
func (s *Store) PutMaintenance(ctx context.Context, m *api.Maintenance) error {
	m.Active, m.State = false, "" // computed on read
	return s.putDoc(ctx, "maintenance", m.ID, m.CreatedAt, m)
}

// GetMaintenance loads a maintenance window.
func (s *Store) GetMaintenance(ctx context.Context, id string) (*api.Maintenance, error) {
	var m api.Maintenance
	return &m, s.getDoc(ctx, "maintenance", id, &m)
}

// ListMaintenance returns all maintenance windows, oldest first.
func (s *Store) ListMaintenance(ctx context.Context) ([]*api.Maintenance, error) {
	return listDocs[api.Maintenance](ctx, s, "maintenance")
}

// PutFreeze creates or replaces a rollout freeze.
func (s *Store) PutFreeze(ctx context.Context, f *api.RolloutFreeze) error {
	f.Active = false // computed on read
	return s.putDoc(ctx, "rollout_freezes", f.ID, f.CreatedAt, f)
}

// GetFreeze loads a rollout freeze.
func (s *Store) GetFreeze(ctx context.Context, id string) (*api.RolloutFreeze, error) {
	var f api.RolloutFreeze
	return &f, s.getDoc(ctx, "rollout_freezes", id, &f)
}

// ListFreezes returns all rollout freezes, oldest first.
func (s *Store) ListFreezes(ctx context.Context) ([]*api.RolloutFreeze, error) {
	return listDocs[api.RolloutFreeze](ctx, s, "rollout_freezes")
}

// DeleteFreeze removes a rollout freeze.
func (s *Store) DeleteFreeze(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "rollout_freezes", id)
}

// InFlightUpdates returns the updates of running and paused deployments
// that a device is working on: downloading, installing, or offered since
// pendingSince and not yet started.
func (s *Store) InFlightUpdates(ctx context.Context, pendingSince time.Time) ([]*api.DeviceUpdate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceUpdateCols+` FROM device_updates
		WHERE deployment_id IN (SELECT id FROM deployments WHERE status IN (?,?))
		AND (status IN (?,?) OR (status=? AND updated_at >= ?))`,
		api.DeploymentRunning, api.DeploymentPaused, api.UpdateDownloading, api.UpdateInstalling, api.UpdatePending, ts(pendingSince))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.DeviceUpdate
	for rows.Next() {
		u, err := scanDeviceUpdate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteMaintenance removes a maintenance window.
func (s *Store) DeleteMaintenance(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "maintenance", id)
}

// GetAlert loads one alert.
func (s *Store) GetAlert(ctx context.Context, id string) (*api.Alert, error) {
	var spec string
	err := s.db.QueryRowContext(ctx, `SELECT spec FROM alerts WHERE id=?`, id).Scan(&spec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	var a api.Alert
	return &a, json.Unmarshal([]byte(spec), &a)
}

// PutChannel creates or replaces a notification channel.
func (s *Store) PutChannel(ctx context.Context, c *api.NotificationChannel) error {
	return s.putDoc(ctx, "channels", c.ID, c.CreatedAt, c)
}

// GetChannel loads a notification channel.
func (s *Store) GetChannel(ctx context.Context, id string) (*api.NotificationChannel, error) {
	var c api.NotificationChannel
	return &c, s.getDoc(ctx, "channels", id, &c)
}

// ListChannels returns all notification channels.
func (s *Store) ListChannels(ctx context.Context) ([]*api.NotificationChannel, error) {
	return listDocs[api.NotificationChannel](ctx, s, "channels")
}

// DeleteChannel removes a notification channel.
func (s *Store) DeleteChannel(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "channels", id)
}

// PutAlertRule creates or replaces an alert rule.
func (s *Store) PutAlertRule(ctx context.Context, r *api.AlertRule) error {
	return s.putDoc(ctx, "alert_rules", r.ID, r.CreatedAt, r)
}

// GetAlertRule loads an alert rule.
func (s *Store) GetAlertRule(ctx context.Context, id string) (*api.AlertRule, error) {
	var r api.AlertRule
	return &r, s.getDoc(ctx, "alert_rules", id, &r)
}

// ListAlertRules returns all alert rules.
func (s *Store) ListAlertRules(ctx context.Context) ([]*api.AlertRule, error) {
	return listDocs[api.AlertRule](ctx, s, "alert_rules")
}

// DeleteAlertRule removes an alert rule.
func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "alert_rules", id)
}

// PutAlert creates or updates an alert.
func (s *Store) PutAlert(ctx context.Context, a *api.Alert) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO alerts (id, rule_id, key, status, spec, started_at) VALUES (?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, spec=excluded.spec`,
		a.ID, a.RuleID, a.Key, a.Status, mustJSON(a), ts(a.StartedAt))
	return err
}

// ListAlerts returns firing alerts, or the most recent alerts of any status.
func (s *Store) ListAlerts(ctx context.Context, firingOnly bool, limit int) ([]*api.Alert, error) {
	q := `SELECT spec FROM alerts`
	var args []any
	if firingOnly {
		q += ` WHERE status=?`
		args = append(args, api.AlertFiring)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY started_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Alert
	for rows.Next() {
		var spec string
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		var a api.Alert
		if err := json.Unmarshal([]byte(spec), &a); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// PruneAlerts deletes resolved alerts older than before.
func (s *Store) PruneAlerts(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM alerts WHERE status<>? AND started_at < ?`, api.AlertFiring, ts(before))
	return err
}

// UpsertPeripheral creates or refreshes a peripheral reported by a gateway.
// New peripherals take the gateway's channel and labels; afterwards those
// are managed like any device's.
func (s *Store) UpsertPeripheral(ctx context.Context, d *api.Device) (created bool, err error) {
	infoJ, metricsJ, pkgsJ, seen, health := mustJSON(d.Info), mustJSON(d.Metrics), mustJSON(d.Packages), ts(d.LastSeenAt), mustJSON(nonNilChecks(d.Checks))
	updated := false
	err = s.writeDevice(d.ID, func() error {
		res, err := s.db.ExecContext(ctx, `UPDATE devices SET info=?, metrics=?, packages=?, last_seen_at=?, parent_id=?, health=? WHERE id=?`,
			infoJ, metricsJ, pkgsJ, seen, d.ParentID, health, d.ID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		updated = n > 0
		return nil
	}, func(c *api.Device) {
		if updated {
			applyHeartbeat(c, infoJ, metricsJ, pkgsJ, c.AgentStatus, seen)
			c.ParentID = d.ParentID
			applyHealth(c, health)
		}
	})
	if err != nil || updated {
		return false, err
	}
	defer s.devs.invalidate()
	_, err = s.db.ExecContext(ctx, `INSERT INTO devices (`+deviceCols+`, key_hash, hw_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Name, d.Channel, mustJSON(d.Labels), mustJSON(d.Info), mustJSON(d.Metrics), mustJSON(d.Packages),
		"", ts(d.EnrolledAt), ts(d.LastSeenAt), "", 0, mustJSON(nonNilChecks(d.Checks)), d.ParentID, api.LifecycleActive, "", "", 0, "",
		// Peripherals have no credentials; this placeholder can never match a key hash.
		"peripheral:"+d.ID, "")
	return err == nil, err
}

func nonNilChecks(c []api.CheckResult) []api.CheckResult {
	if c == nil {
		return []api.CheckResult{}
	}
	return c
}

// ReleaseOfferedToGateway reports whether a release was offered to the
// gateway itself or to one of its peripherals.
func (s *Store) ReleaseOfferedToGateway(ctx context.Context, releaseID, gatewayID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_updates u JOIN devices d ON d.id = u.device_id
		WHERE u.release_id=? AND (d.id=? OR d.parent_id=?)`, releaseID, gatewayID, gatewayID).Scan(&n)
	return n > 0, err
}

// tsOrZero stores an optional time (0 for none).
func tsOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return ts(*t)
}
