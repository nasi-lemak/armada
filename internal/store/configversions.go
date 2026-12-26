package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/nasi-lemak/armada/internal/api"
)

// MaxConfigVersions is how many versions of each profile are kept.
const MaxConfigVersions = 50

// AddConfigVersion records a profile as saved, numbering it after the
// previous version, and drops versions beyond MaxConfigVersions.
func (s *Store) AddConfigVersion(ctx context.Context, v *api.ConfigProfileVersion) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var last sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM config_profile_versions WHERE profile_id=?`, v.ProfileID).Scan(&last); err != nil {
		return err
	}
	v.Version = int(last.Int64) + 1
	p := *v.Profile
	p.Compliance, p.Trial = nil, nil
	if _, err := tx.ExecContext(ctx, `INSERT INTO config_profile_versions (profile_id, version, spec, saved_by, saved_at, note) VALUES (?,?,?,?,?,?)`,
		v.ProfileID, v.Version, mustJSON(p), v.SavedBy, ts(v.SavedAt), v.Note); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM config_profile_versions WHERE profile_id=? AND version<=?`, v.ProfileID, v.Version-MaxConfigVersions); err != nil {
		return err
	}
	return tx.Commit()
}

// ListConfigVersions returns a profile's versions, newest first, without
// the profiles themselves.
func (s *Store) ListConfigVersions(ctx context.Context, profileID string) ([]*api.ConfigProfileVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, saved_by, saved_at, note FROM config_profile_versions WHERE profile_id=? ORDER BY version DESC`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.ConfigProfileVersion
	for rows.Next() {
		v := &api.ConfigProfileVersion{ProfileID: profileID}
		var at int64
		if err := rows.Scan(&v.Version, &v.SavedBy, &at, &v.Note); err != nil {
			return nil, err
		}
		v.SavedAt = fromTS(at)
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetConfigVersion returns one version with its profile.
func (s *Store) GetConfigVersion(ctx context.Context, profileID string, version int) (*api.ConfigProfileVersion, error) {
	v := &api.ConfigProfileVersion{ProfileID: profileID, Version: version}
	var spec string
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT spec, saved_by, saved_at, note FROM config_profile_versions WHERE profile_id=? AND version=?`,
		profileID, version).Scan(&spec, &v.SavedBy, &at, &v.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	v.SavedAt = fromTS(at)
	v.Profile = &api.ConfigProfile{}
	if err := json.Unmarshal([]byte(spec), v.Profile); err != nil {
		return nil, err
	}
	return v, nil
}
