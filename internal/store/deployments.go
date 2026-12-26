package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const deploymentCols = `id, name, release_id, package, version, selector, strategy, status, status_reason, stage_index, stage_started_at, acknowledged_failures, created_at, updated_at, created_by, approved_by, approved_at, revision`

func scanDeployment(sc scanner) (*api.Deployment, error) {
	var d api.Deployment
	var sel, strat string
	var stageStarted, created, updated, approved int64
	if err := sc.Scan(&d.ID, &d.Name, &d.ReleaseID, &d.Package, &d.Version, &sel, &strat, &d.Status, &d.StatusReason,
		&d.StageIndex, &stageStarted, &d.AcknowledgedFailures, &created, &updated, &d.CreatedBy, &d.ApprovedBy, &approved, &d.Revision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(sel), &d.Selector)
	_ = json.Unmarshal([]byte(strat), &d.Strategy)
	d.StageStartedAt, d.CreatedAt, d.UpdatedAt = fromTS(stageStarted), fromTS(created), fromTS(updated)
	if approved > 0 {
		t := fromTS(approved)
		d.ApprovedAt = &t
	}
	return &d, nil
}

// CreateDeployment stores a new deployment.
func (s *Store) CreateDeployment(ctx context.Context, d *api.Deployment) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO deployments (`+deploymentCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Name, d.ReleaseID, d.Package, d.Version, mustJSON(d.Selector), mustJSON(d.Strategy), d.Status, d.StatusReason,
		d.StageIndex, ts(d.StageStartedAt), d.AcknowledgedFailures, ts(d.CreatedAt), ts(d.UpdatedAt), d.CreatedBy, d.ApprovedBy, approvedTS(d), d.Revision)
	return err
}

// GetDeployment loads a deployment with stats.
func (s *Store) GetDeployment(ctx context.Context, id string) (*api.Deployment, error) {
	d, err := scanDeployment(s.db.QueryRowContext(ctx, `SELECT `+deploymentCols+` FROM deployments WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	stats, err := s.deploymentStats(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	d.Stats = stats[d.ID]
	return d, nil
}

// ListDeployments returns deployments with progress stats, newest first,
// optionally only those in the given statuses.
func (s *Store) ListDeployments(ctx context.Context, statuses ...string) ([]*api.Deployment, error) {
	out, err := s.listDeployments(ctx, statuses)
	if err != nil {
		return nil, err
	}
	stats, err := s.deploymentStats(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, d := range out {
		d.Stats = stats[d.ID]
	}
	return out, nil
}

// ActiveDeployments returns running and paused deployments, newest first,
// without stats. It is cheap enough to call on every heartbeat.
func (s *Store) ActiveDeployments(ctx context.Context) ([]*api.Deployment, error) {
	return s.listDeployments(ctx, []string{api.DeploymentRunning, api.DeploymentPaused})
}

func (s *Store) listDeployments(ctx context.Context, statuses []string) ([]*api.Deployment, error) {
	q := `SELECT ` + deploymentCols + ` FROM deployments`
	var args []any
	if len(statuses) > 0 {
		q += ` WHERE status IN (` + strings.TrimSuffix(strings.Repeat("?,", len(statuses)), ",") + `)`
		for _, st := range statuses {
			args = append(args, st)
		}
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	var out []*api.Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	rows.Close()
	return out, rows.Err()
}

func (s *Store) deploymentStats(ctx context.Context, deploymentID string) (map[string]api.DeploymentStats, error) {
	q := `SELECT deployment_id, status, COUNT(*) FROM device_updates`
	var args []any
	if deploymentID != "" {
		q += ` WHERE deployment_id=?`
		args = append(args, deploymentID)
	}
	rows, err := s.db.QueryContext(ctx, q+` GROUP BY deployment_id, status`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]api.DeploymentStats{}
	for rows.Next() {
		var id, status string
		var n int
		if err := rows.Scan(&id, &status, &n); err != nil {
			return nil, err
		}
		st := out[id]
		switch status {
		case api.UpdatePending:
			st.Pending += n
		case api.UpdateDownloading, api.UpdateInstalling:
			st.InProgress += n
		case api.UpdateSucceeded:
			st.Succeeded += n
		case api.UpdateFailed:
			st.Failed += n
		case api.UpdateRolledBack:
			st.RolledBack += n
		case api.UpdateCancelled:
			st.Cancelled += n
		}
		st.Total += n
		if done := st.Succeeded + st.Failed + st.RolledBack; done > 0 {
			st.FailureRate = float64(st.Failed+st.RolledBack) / float64(done)
		}
		out[id] = st
	}
	return out, rows.Err()
}

func approvedTS(d *api.Deployment) int64 {
	if d.ApprovedAt == nil {
		return 0
	}
	return ts(*d.ApprovedAt)
}

// ErrStale means a record changed since it was read: read it again and
// decide again.
var ErrStale = errors.New("changed meanwhile")

// UpdateDeploymentState changes a deployment's status and stage, if it
// hasn't changed since it was read (d.Revision); otherwise ErrStale. On
// success d.Revision is the new revision.
func (s *Store) UpdateDeploymentState(ctx context.Context, d *api.Deployment) error {
	res, err := s.db.ExecContext(ctx, `UPDATE deployments SET status=?, status_reason=?, stage_index=?, stage_started_at=?, acknowledged_failures=?,
		updated_at=?, approved_by=?, approved_at=?, revision=revision+1 WHERE id=? AND revision=?`,
		d.Status, d.StatusReason, d.StageIndex, ts(d.StageStartedAt), d.AcknowledgedFailures, ts(d.UpdatedAt), d.ApprovedBy, approvedTS(d), d.ID, d.Revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var one int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM deployments WHERE id=?`, d.ID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return ErrStale
	}
	d.Revision++
	return nil
}

const deviceUpdateCols = `deployment_id, device_id, release_id, package, version, from_version, status, message, created_at, updated_at`

func scanDeviceUpdate(sc scanner) (*api.DeviceUpdate, error) {
	var u api.DeviceUpdate
	var created, updated int64
	if err := sc.Scan(&u.DeploymentID, &u.DeviceID, &u.ReleaseID, &u.Package, &u.Version, &u.FromVersion, &u.Status, &u.Message, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt, u.UpdatedAt = fromTS(created), fromTS(updated)
	return &u, nil
}

// UpsertDeviceUpdate records a device's progress in a deployment.
func (s *Store) UpsertDeviceUpdate(ctx context.Context, u *api.DeviceUpdate) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO device_updates (`+deviceUpdateCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(deployment_id, device_id) DO UPDATE SET status=excluded.status, message=excluded.message, updated_at=excluded.updated_at`,
		u.DeploymentID, u.DeviceID, u.ReleaseID, u.Package, u.Version, u.FromVersion, u.Status, u.Message, ts(u.CreatedAt), ts(u.UpdatedAt))
	return err
}

// GetDeviceUpdate loads one device's progress in a deployment.
func (s *Store) GetDeviceUpdate(ctx context.Context, deploymentID, deviceID string) (*api.DeviceUpdate, error) {
	return scanDeviceUpdate(s.db.QueryRowContext(ctx, `SELECT `+deviceUpdateCols+` FROM device_updates WHERE deployment_id=? AND device_id=?`, deploymentID, deviceID))
}

// ListDeviceUpdates returns update records filtered by deployment and/or device.
func (s *Store) ListDeviceUpdates(ctx context.Context, deploymentID, deviceID string) ([]*api.DeviceUpdate, error) {
	q := `SELECT ` + deviceUpdateCols + ` FROM device_updates WHERE 1=1`
	var args []any
	if deploymentID != "" {
		q += ` AND deployment_id=?`
		args = append(args, deploymentID)
	}
	if deviceID != "" {
		q += ` AND device_id=?`
		args = append(args, deviceID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY updated_at DESC`, args...)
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

// ResetFailedUpdates forgets failed and rolled-back attempts in a deployment so
// those devices are offered the update again. It returns how many were reset.
func (s *Store) ResetFailedUpdates(ctx context.Context, deploymentID string) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM device_updates WHERE deployment_id=? AND status IN (?,?)`,
		deploymentID, api.UpdateFailed, api.UpdateRolledBack)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// CancelPendingUpdates settles the updates a deployment offered that no
// device has started, when it ends. It returns how many there were.
func (s *Store) CancelPendingUpdates(ctx context.Context, deploymentID, why string, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE device_updates SET status=?, message=?, updated_at=? WHERE deployment_id=? AND status=?`,
		api.UpdateCancelled, why, ts(now), deploymentID, api.UpdatePending)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// FailStaleUpdates marks updates stuck downloading or installing since cutoff
// as failed, and returns them. Pending (offered but unacknowledged) updates are
// left alone: they are simply offered again when the device next checks in.
func (s *Store) FailStaleUpdates(ctx context.Context, cutoff, now time.Time) ([]*api.DeviceUpdate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceUpdateCols+` FROM device_updates WHERE status IN (?,?) AND updated_at < ?`,
		api.UpdateDownloading, api.UpdateInstalling, ts(cutoff))
	if err != nil {
		return nil, err
	}
	var stale []*api.DeviceUpdate
	for rows.Next() {
		u, err := scanDeviceUpdate(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		stale = append(stale, u)
	}
	rows.Close()
	for _, u := range stale {
		u.Status, u.Message, u.UpdatedAt = api.UpdateFailed, "timed out after status "+u.Status, now
		if err := s.UpsertDeviceUpdate(ctx, u); err != nil {
			return nil, err
		}
	}
	return stale, nil
}

// FailedOnDevices returns what a release failed with on each device that
// failed to install it, in any rollout: the latest failure.
func (s *Store) FailedOnDevices(ctx context.Context, releaseID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, message FROM device_updates WHERE release_id=? AND status IN (?,?) ORDER BY updated_at`,
		releaseID, api.UpdateFailed, api.UpdateRolledBack)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, msg string
		if err := rows.Scan(&id, &msg); err != nil {
			return nil, err
		}
		out[id] = msg
	}
	return out, rows.Err()
}
