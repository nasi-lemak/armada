package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// OS package inventories are stored once per distinct set (devices built
// from one image share one), keyed by the hash the agent computes.

// PutDeviceSoftware records a device's inventory, and drops the set it
// replaced if no other device has it.
func (s *Store) PutDeviceSoftware(ctx context.Context, deviceID, hash string, inv *api.SoftwareInventory, now time.Time) error {
	pk, err := gzipJSON(inv.Packages)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM device_software WHERE device_id=?`, deviceID).Scan(&old); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO software_sets (hash, ecosystem, format, os, package_count, packages, created_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(hash) DO NOTHING`, hash, inv.Ecosystem, inv.Format, inv.OS, len(inv.Packages), pk, ts(now)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_software (device_id, hash, updated_at) VALUES (?,?,?)
		ON CONFLICT(device_id) DO UPDATE SET hash=excluded.hash, updated_at=excluded.updated_at`, deviceID, hash, ts(now)); err != nil {
		return err
	}
	if old != "" && old != hash {
		if _, err := tx.ExecContext(ctx, `DELETE FROM software_sets WHERE hash=? AND NOT EXISTS (SELECT 1 FROM device_software WHERE hash=?)`, old, old); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteDeviceSoftware forgets a device's inventory.
func (s *Store) DeleteDeviceSoftware(ctx context.Context, deviceID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM device_software WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	return s.PruneSoftwareSets(ctx)
}

// PruneSoftwareSets removes inventory sets no device references.
func (s *Store) PruneSoftwareSets(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM software_sets WHERE NOT EXISTS (SELECT 1 FROM device_software d WHERE d.hash=software_sets.hash)`)
	return err
}

// DeviceSoftwareHash is the hash of the inventory held for a device, or ""
// if there's none.
func (s *Store) DeviceSoftwareHash(ctx context.Context, deviceID string) (string, error) {
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM device_software WHERE device_id=?`, deviceID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return h, err
}

// SoftwareRef says which inventory a device has.
type SoftwareRef struct {
	DeviceID  string
	Hash      string
	UpdatedAt time.Time
}

// SoftwareRefs lists every device's inventory reference.
func (s *Store) SoftwareRefs(ctx context.Context) ([]SoftwareRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, hash, updated_at FROM device_software`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SoftwareRef
	for rows.Next() {
		var r SoftwareRef
		var at int64
		if err := rows.Scan(&r.DeviceID, &r.Hash, &at); err != nil {
			return nil, err
		}
		r.UpdatedAt = fromTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeviceSoftwareRef is one device's reference (nil if it has none).
func (s *Store) DeviceSoftwareRef(ctx context.Context, deviceID string) (*SoftwareRef, error) {
	r := SoftwareRef{DeviceID: deviceID}
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT hash, updated_at FROM device_software WHERE device_id=?`, deviceID).Scan(&r.Hash, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.UpdatedAt = fromTS(at)
	return &r, nil
}

// SoftwareSet loads an inventory by hash (nil if it isn't held).
func (s *Store) SoftwareSet(ctx context.Context, hash string) (*api.SoftwareInventory, error) {
	inv := &api.SoftwareInventory{}
	var pk []byte
	err := s.db.QueryRowContext(ctx, `SELECT ecosystem, format, os, packages FROM software_sets WHERE hash=?`, hash).Scan(&inv.Ecosystem, &inv.Format, &inv.OS, &pk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := gunzipJSON(pk, &inv.Packages); err != nil {
		return nil, err
	}
	return inv, nil
}

// SoftwareSetInfo is a set's summary without its packages.
type SoftwareSetInfo struct {
	Hash, Ecosystem, Format, OS string
	Packages                    int
}

// SoftwareSetInfos summarises every stored set by hash.
func (s *Store) SoftwareSetInfos(ctx context.Context) (map[string]SoftwareSetInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hash, ecosystem, format, os, package_count FROM software_sets`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SoftwareSetInfo{}
	for rows.Next() {
		var i SoftwareSetInfo
		if err := rows.Scan(&i.Hash, &i.Ecosystem, &i.Format, &i.OS, &i.Packages); err != nil {
			return nil, err
		}
		out[i.Hash] = i
	}
	return out, rows.Err()
}

// ---- vulnerability records ----

// VulnPutResult counts what PutVulns changed.
type VulnPutResult struct{ Added, Updated, Unchanged, Withdrawn int }

// PutVulns stores vulnerability records, keeping the newer copy of each,
// and removes the withdrawn ones; all in one transaction.
func (s *Store) PutVulns(ctx context.Context, vs []*vuln.Vuln, withdrawn []string) (VulnPutResult, error) {
	var res VulnPutResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	for _, v := range vs {
		var mod int64
		err := tx.QueryRowContext(ctx, `SELECT modified FROM vulns WHERE id=?`, v.ID).Scan(&mod)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return res, err
		}
		if exists && ts(v.Modified) <= mod {
			res.Unchanged++
			continue
		}
		data, err := gzipJSON(v)
		if err != nil {
			return res, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vulns (id, modified, data) VALUES (?,?,?)
			ON CONFLICT(id) DO UPDATE SET modified=excluded.modified, data=excluded.data`, v.ID, ts(v.Modified), data); err != nil {
			return res, err
		}
		if exists {
			res.Updated++
		} else {
			res.Added++
		}
	}
	for _, id := range withdrawn {
		r, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE id=?`, id)
		if err != nil {
			return res, err
		}
		n, _ := r.RowsAffected()
		res.Withdrawn += int(n)
	}
	return res, tx.Commit()
}

// Vulns loads every stored vulnerability record.
func (s *Store) Vulns(ctx context.Context) ([]*vuln.Vuln, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM vulns`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*vuln.Vuln
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		v := &vuln.Vuln{}
		if err := gunzipJSON(data, v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// AddVulnImport records an import.
func (s *Store) AddVulnImport(ctx context.Context, im api.VulnImport) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vuln_imports (at, actor, file, records, added, updated, skipped, withdrawn) VALUES (?,?,?,?,?,?,?,?)`,
		ts(im.At), im.Actor, im.File, im.Records, im.Added, im.Updated, im.Skipped, im.Withdraw)
	return err
}

// VulnImports lists the latest imports, newest first.
func (s *Store) VulnImports(ctx context.Context, limit int) ([]api.VulnImport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, actor, file, records, added, updated, skipped, withdrawn FROM vuln_imports ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.VulnImport{}
	for rows.Next() {
		var im api.VulnImport
		var at int64
		if err := rows.Scan(&at, &im.Actor, &im.File, &im.Records, &im.Added, &im.Updated, &im.Skipped, &im.Withdraw); err != nil {
			return nil, err
		}
		im.At = fromTS(at)
		out = append(out, im)
	}
	return out, rows.Err()
}

func gzipJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gunzipJSON(b []byte, v any) error {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer zr.Close()
	// Bounded: stored sets are at most a few MB uncompressed.
	return json.NewDecoder(io.LimitReader(zr, 64<<20)).Decode(v)
}
