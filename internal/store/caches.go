package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// AddArtifactCache registers a site cache. A device runs at most one.
func (s *Store) AddArtifactCache(ctx context.Context, c *api.ArtifactCache) error {
	serves, err := json.Marshal(c.Serves)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO artifact_caches (id, name, device_id, url, serves, created_at, created_by) VALUES (?,?,?,?,?,?,?)`,
		c.ID, c.Name, c.DeviceID, c.URL, string(serves), ts(c.CreatedAt), c.CreatedBy)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// ArtifactCaches lists the site caches by name.
func (s *Store) ArtifactCaches(ctx context.Context) ([]*api.ArtifactCache, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.name, c.device_id, d.name, c.url, c.serves, c.created_at, c.created_by, c.report, c.report_at
		FROM artifact_caches c JOIN devices d ON d.id = c.device_id ORDER BY c.name, c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*api.ArtifactCache{}
	for rows.Next() {
		c := &api.ArtifactCache{}
		var serves, report string
		var created, reportAt int64
		if err := rows.Scan(&c.ID, &c.Name, &c.DeviceID, &c.DeviceName, &c.URL, &serves, &created, &c.CreatedBy, &report, &reportAt); err != nil {
			return nil, err
		}
		c.CreatedAt = fromTS(created)
		if err := json.Unmarshal([]byte(serves), &c.Serves); err != nil {
			return nil, err
		}
		if report != "" && reportAt > 0 {
			c.Report = &api.CacheReport{}
			if json.Unmarshal([]byte(report), c.Report) != nil {
				c.Report = nil
			} else {
				t := fromTS(reportAt)
				c.ReportAt = &t
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteArtifactCache removes a site cache.
func (s *Store) DeleteArtifactCache(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM artifact_caches WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetCacheReport records a site cache's state from its device's check-in.
// It reports whether the device is a registered cache.
func (s *Store) SetCacheReport(ctx context.Context, deviceID string, r *api.CacheReport, at time.Time) (bool, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE artifact_caches SET report=?, report_at=? WHERE device_id=?`, string(data), ts(at), deviceID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Offer is a release offered to a device: what a site cache may fetch.
type Offer struct {
	ReleaseID string
	DeviceID  string
	ParentID  string // the gateway, for a peripheral
}

// OffersOfFile lists the devices offered a release whose file has this
// SHA-256 (the same file may be uploaded as several releases).
func (s *Store) OffersOfFile(ctx context.Context, sha256 string) ([]Offer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT u.release_id, u.device_id, COALESCE(d.parent_id, '')
		FROM releases r JOIN device_updates u ON u.release_id = r.id JOIN devices d ON d.id = u.device_id
		WHERE r.sha256 = ?`, sha256)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Offer
	for rows.Next() {
		var o Offer
		if err := rows.Scan(&o.ReleaseID, &o.DeviceID, &o.ParentID); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
