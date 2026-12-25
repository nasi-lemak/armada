package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const releaseCols = `id, package, version, channel, os, arch, sha256, size, signature, notes, created_at, version_code, manifest, security_version`

func scanRelease(sc scanner) (*api.Release, error) {
	var r api.Release
	var created int64
	var manifest string
	if err := sc.Scan(&r.ID, &r.Package, &r.Version, &r.Channel, &r.OS, &r.Arch, &r.SHA256, &r.Size, &r.Signature, &r.Notes, &created, &r.VersionCode, &manifest, &r.SecurityVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.CreatedAt = fromTS(created)
	if manifest != "" {
		r.Manifest = json.RawMessage(manifest)
	}
	return &r, nil
}

// CreateRelease stores release metadata.
func (s *Store) CreateRelease(ctx context.Context, r *api.Release) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO releases (`+releaseCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Package, r.Version, r.Channel, r.OS, r.Arch, r.SHA256, r.Size, r.Signature, r.Notes, ts(r.CreatedAt), r.VersionCode, string(r.Manifest), r.SecurityVersion)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// SetReleaseManifest stores a release's signed manifest, unless it already
// has one (it reports whether it was stored).
func (s *Store) SetReleaseManifest(ctx context.Context, id string, manifest []byte) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE releases SET manifest=? WHERE id=? AND manifest=''`, string(manifest), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GetRelease loads a release by ID.
func (s *Store) GetRelease(ctx context.Context, id string) (*api.Release, error) {
	return scanRelease(s.db.QueryRowContext(ctx, `SELECT `+releaseCols+` FROM releases WHERE id=?`, id))
}

// ListReleases returns releases, newest first, optionally filtered by package.
func (s *Store) ListReleases(ctx context.Context, pkg string) ([]*api.Release, error) {
	q := `SELECT ` + releaseCols + ` FROM releases`
	var args []any
	if pkg != "" {
		q += ` WHERE package=?`
		args = append(args, pkg)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Release
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ErrInUse is returned when deleting a release referenced by a deployment.
var ErrInUse = errors.New("release is referenced by a deployment")

// DeleteRelease removes a release that no deployment references.
func (s *Store) DeleteRelease(ctx context.Context, id string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployments WHERE release_id=?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrInUse
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM releases WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}
