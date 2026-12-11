package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const appCols = `package, name, signers, licensing, license_ttl_seconds, created_at, updated_at`

func scanApp(sc scanner) (*api.App, error) {
	var a api.App
	var signers string
	var licensing int
	var created, updated int64
	if err := sc.Scan(&a.Package, &a.Name, &signers, &licensing, &a.LicenseTTLSeconds, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(signers), &a.Signers)
	if a.Signers == nil {
		a.Signers = []string{}
	}
	a.Licensing = licensing != 0
	a.CreatedAt, a.UpdatedAt = fromTS(created), fromTS(updated)
	return &a, nil
}

// UpsertApp creates or replaces an app registration.
func (s *Store) UpsertApp(ctx context.Context, a *api.App) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO apps (`+appCols+`) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(package) DO UPDATE SET name=excluded.name, signers=excluded.signers, licensing=excluded.licensing,
		license_ttl_seconds=excluded.license_ttl_seconds, updated_at=excluded.updated_at`,
		a.Package, a.Name, mustJSON(a.Signers), boolInt(a.Licensing), a.LicenseTTLSeconds, ts(a.CreatedAt), ts(a.UpdatedAt))
	return err
}

// GetApp loads an app registration.
func (s *Store) GetApp(ctx context.Context, pkg string) (*api.App, error) {
	return scanApp(s.db.QueryRowContext(ctx, `SELECT `+appCols+` FROM apps WHERE package=?`, pkg))
}

// ListApps returns all registered apps.
func (s *Store) ListApps(ctx context.Context) ([]*api.App, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+appCols+` FROM apps ORDER BY package`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteApp removes an app registration.
func (s *Store) DeleteApp(ctx context.Context, pkg string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM apps WHERE package=?`, pkg)
	if err != nil {
		return err
	}
	return expectOne(res)
}

const monitorCols = `id, name, selector, spec, enabled, created_at, updated_at`

func scanMonitor(sc scanner) (*api.Monitor, error) {
	var m api.Monitor
	var sel, spec string
	var enabled int
	var created, updated int64
	if err := sc.Scan(&m.ID, &m.Name, &sel, &spec, &enabled, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(sel), &m.Selector)
	_ = json.Unmarshal([]byte(spec), &m.Check)
	m.Enabled = enabled != 0
	m.CreatedAt, m.UpdatedAt = fromTS(created), fromTS(updated)
	return &m, nil
}

// UpsertMonitor creates or replaces a monitor.
func (s *Store) UpsertMonitor(ctx context.Context, m *api.Monitor) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO monitors (`+monitorCols+`) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, selector=excluded.selector, spec=excluded.spec,
		enabled=excluded.enabled, updated_at=excluded.updated_at`,
		m.ID, m.Name, mustJSON(m.Selector), mustJSON(m.Check), boolInt(m.Enabled), ts(m.CreatedAt), ts(m.UpdatedAt))
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// GetMonitor loads a monitor.
func (s *Store) GetMonitor(ctx context.Context, id string) (*api.Monitor, error) {
	return scanMonitor(s.db.QueryRowContext(ctx, `SELECT `+monitorCols+` FROM monitors WHERE id=?`, id))
}

// ListMonitors returns all monitors by name.
func (s *Store) ListMonitors(ctx context.Context) ([]*api.Monitor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+monitorCols+` FROM monitors ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Monitor
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteMonitor removes a monitor.
func (s *Store) DeleteMonitor(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM monitors WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}
