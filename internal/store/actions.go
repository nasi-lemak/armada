package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const actionCols = `id, device_id, type, args, status, exit_code, output, created_at, updated_at, batch_id, attempts, dispatched_at, acked_at, expires_at`

func scanAction(sc scanner) (*api.Action, error) {
	var a api.Action
	var args string
	var created, updated, dispatched, acked, expires int64
	if err := sc.Scan(&a.ID, &a.DeviceID, &a.Type, &args, &a.Status, &a.ExitCode, &a.Output, &created, &updated, &a.BatchID,
		&a.Attempts, &dispatched, &acked, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(args), &a.Args)
	a.CreatedAt, a.UpdatedAt = fromTS(created), fromTS(updated)
	a.DispatchedAt, a.AckedAt, a.ExpiresAt = optTS(dispatched), optTS(acked), optTS(expires)
	return &a, nil
}

func optTS(ms int64) *time.Time {
	if ms == 0 {
		return nil
	}
	t := fromTS(ms)
	return &t
}

func tsOpt(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return ts(*t)
}

// CreateAction queues an action.
func (s *Store) CreateAction(ctx context.Context, a *api.Action) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO actions (`+actionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.DeviceID, a.Type, mustJSON(a.Args), a.Status, a.ExitCode, a.Output, ts(a.CreatedAt), ts(a.UpdatedAt), a.BatchID,
		a.Attempts, tsOpt(a.DispatchedAt), tsOpt(a.AckedAt), tsOpt(a.ExpiresAt))
	return err
}

// BatchActionStatus maps action ID to status for a bulk operation's actions.
func (s *Store) BatchActionStatus(ctx context.Context, batchID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, status FROM actions WHERE batch_id=?`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, status string
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		out[id] = status
	}
	return out, rows.Err()
}

// BatchDevices maps device ID to action ID for a bulk operation's actions.
func (s *Store) BatchDevices(ctx context.Context, batchID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, id FROM actions WHERE batch_id=?`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var dev, id string
		if err := rows.Scan(&dev, &id); err != nil {
			return nil, err
		}
		out[dev] = id
	}
	return out, rows.Err()
}

// UnfinishedBulkOperations returns those recorded as still running.
func (s *Store) UnfinishedBulkOperations(ctx context.Context) ([]*api.BulkOperation, error) {
	return s.bulkOperations(ctx, `SELECT spec FROM bulk_operations WHERE json_extract(spec, '$.state')=?`, api.BulkRunning)
}

// PutBulkOperation records a bulk operation.
func (s *Store) PutBulkOperation(ctx context.Context, b *api.BulkOperation) error {
	return s.putDoc(ctx, "bulk_operations", b.ID, b.CreatedAt, b)
}

// GetBulkOperation loads a bulk operation.
func (s *Store) GetBulkOperation(ctx context.Context, id string) (*api.BulkOperation, error) {
	var b api.BulkOperation
	return &b, s.getDoc(ctx, "bulk_operations", id, &b)
}

// ListBulkOperations returns the most recent bulk operations, newest first.
func (s *Store) ListBulkOperations(ctx context.Context, limit int) ([]*api.BulkOperation, error) {
	return s.bulkOperations(ctx, `SELECT spec FROM bulk_operations ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
}

func (s *Store) bulkOperations(ctx context.Context, query string, args ...any) ([]*api.BulkOperation, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.BulkOperation
	for rows.Next() {
		var spec string
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		var b api.BulkOperation
		if err := json.Unmarshal([]byte(spec), &b); err != nil {
			return nil, err
		}
		out = append(out, &b)
	}
	return out, rows.Err()
}

// PruneBulkOperations forgets bulk operations older than before.
func (s *Store) PruneBulkOperations(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM bulk_operations WHERE created_at < ?`, ts(before))
	return err
}

// GetAction loads an action.
func (s *Store) GetAction(ctx context.Context, id string) (*api.Action, error) {
	return scanAction(s.db.QueryRowContext(ctx, `SELECT `+actionCols+` FROM actions WHERE id=?`, id))
}

// ListActions returns a device's actions, newest first.
func (s *Store) ListActions(ctx context.Context, deviceID string, limit int) ([]*api.Action, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+actionCols+` FROM actions WHERE device_id=? ORDER BY created_at DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Action
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ActionDelivery tunes ClaimActions.
type ActionDelivery struct {
	// Acks: the agent acknowledges actions it receives (api.CapActionAck),
	// so an action sent but not acknowledged within Lease is handed out
	// again. Without it, an action is handed out once.
	Acks  bool
	Lease time.Duration
}

// ClaimActions returns the actions to hand to a device in this check-in
// and marks them sent: queued ones, and (for agents that acknowledge)
// sent ones whose acknowledgement didn't arrive within the lease, for
// example because the check-in response was lost. Expired actions are
// left for SweepActions.
func (s *Store) ClaimActions(ctx context.Context, deviceID string, now time.Time, d ActionDelivery) ([]api.Action, error) {
	where := ` FROM actions WHERE device_id=? AND (expires_at = 0 OR expires_at > ?) AND (status=?`
	args := []any{deviceID, ts(now), api.ActionQueued}
	if d.Acks {
		where += ` OR (status=? AND acks=1 AND dispatched_at <= ?)`
		args = append(args, api.ActionSent, ts(now.Add(-d.Lease)))
	}
	where += `)`
	// Most check-ins have nothing waiting: find that out without taking
	// the writer. (An action queued after this read goes at the next
	// check-in, as one queued just after the claim would.)
	var waiting int
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+where+`)`, args...).Scan(&waiting); err != nil {
		return nil, err
	}
	if waiting == 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+actionCols+where+` ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	var out []api.Action
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		a.Status, a.Attempts, a.DispatchedAt = api.ActionSent, a.Attempts+1, &now
		out = append(out, *a)
	}
	rows.Close()
	for _, a := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET status=?, attempts=?, dispatched_at=?, acks=?, updated_at=? WHERE id=?`,
			api.ActionSent, a.Attempts, ts(now), d.Acks, ts(now), a.ID); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// AckActions records that a device has received its actions (sent →
// running). It returns the IDs that changed; acknowledging again, or an
// action that already has a result, changes nothing.
func (s *Store) AckActions(ctx context.Context, deviceID string, ids []string, now time.Time) ([]string, error) {
	var changed []string
	for _, id := range ids {
		res, err := s.db.ExecContext(ctx, `UPDATE actions SET status=?, acked_at=?, updated_at=? WHERE id=? AND device_id=? AND status IN (?,?)`,
			api.ActionRunning, ts(now), ts(now), id, deviceID, api.ActionSent, api.ActionQueued)
		if err != nil {
			return changed, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			changed = append(changed, id)
		}
	}
	return changed, nil
}

// ActionTimeouts tunes SweepActions.
type ActionTimeouts struct {
	// Legacy: how long an action handed to an agent that doesn't
	// acknowledge may go without a result before it is unknown.
	Legacy time.Duration
	// Running: how long an acknowledged action may go without a result.
	Running time.Duration
}

// SweepActions gives up on actions that won't complete: never handed out
// before they expired (expired); handed out, possibly received, but no
// result in time (unknown). It returns the actions it changed.
func (s *Store) SweepActions(ctx context.Context, now time.Time, t ActionTimeouts) ([]*api.Action, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+actionCols+`, acks FROM actions WHERE status IN (?,?,?)`,
		api.ActionQueued, api.ActionSent, api.ActionRunning)
	if err != nil {
		return nil, err
	}
	type change struct {
		a              *api.Action
		status, output string
	}
	var changes []change
	for rows.Next() {
		var acks bool
		a, err := scanAction(scanFunc(func(dest ...any) error { return rows.Scan(append(dest, &acks)...) }))
		if err != nil {
			rows.Close()
			return nil, err
		}
		expired := a.ExpiresAt != nil && !now.Before(*a.ExpiresAt)
		switch {
		case a.Status == api.ActionQueued && expired:
			changes = append(changes, change{a, api.ActionExpired, "expired before the device checked in to receive it"})
		case a.Status == api.ActionSent && acks && expired:
			changes = append(changes, change{a, api.ActionUnknown, fmt.Sprintf("handed to the device %d time(s) but it never confirmed receiving it before the action expired; it may or may not have run", a.Attempts)})
		case a.Status == api.ActionSent && !acks && a.DispatchedAt != nil && now.Sub(*a.DispatchedAt) >= t.Legacy:
			changes = append(changes, change{a, api.ActionUnknown, "sent to the device, but no result came back; this agent version doesn't confirm receipt, so whether it ran is unknown"})
		case a.Status == api.ActionRunning && a.AckedAt != nil && now.Sub(*a.AckedAt) >= t.Running:
			changes = append(changes, change{a, api.ActionUnknown, "the device received it but no result came back in time; a late result will still be recorded"})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*api.Action, 0, len(changes))
	for _, c := range changes {
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET status=?, output=?, updated_at=? WHERE id=? AND status=?`,
			c.status, c.output, ts(now), c.a.ID, c.a.Status); err != nil {
			return nil, err
		}
		c.a.Status, c.a.Output, c.a.UpdatedAt = c.status, c.output, now
		out = append(out, c.a)
	}
	return out, tx.Commit()
}

type scanFunc func(dest ...any) error

func (f scanFunc) Scan(dest ...any) error { return f(dest...) }

// CompleteAction stores the agent's result for an action. A result for an
// action that already has one of its own (a duplicate report) changes
// nothing and returns false; a late result replaces expired or unknown.
func (s *Store) CompleteAction(ctx context.Context, id, deviceID string, r api.ActionResult, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE actions SET status=?, exit_code=?, output=?, updated_at=? WHERE id=? AND device_id=?
		AND status NOT IN (?,?,?)`,
		r.Status, r.ExitCode, r.Output, ts(now), id, deviceID, api.ActionSucceeded, api.ActionFailed, api.ActionRejected)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return true, nil
	}
	if a, err := s.GetAction(ctx, id); err != nil {
		return false, err
	} else if a.DeviceID != deviceID {
		return false, ErrNotFound
	}
	return false, nil
}

// RunningReboots returns reboots devices were told to do since a time and
// haven't reported back on.
func (s *Store) RunningReboots(ctx context.Context, since time.Time) ([]*api.Action, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+actionCols+` FROM actions WHERE status IN (?,?) AND type=? AND updated_at >= ?`,
		api.ActionSent, api.ActionRunning, api.ActionReboot, ts(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Action
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
