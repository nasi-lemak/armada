package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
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

// Records are stored twice over: the record's own details (id, summary,
// severity) once in vulns, and one row per affected package in
// vuln_targets, indexed by (ecosystem, package). Matching a device reads
// only the rows for its packages, so memory doesn't grow with the size of
// the imported data (all of Ubuntu's records are about 70,000 records and
// several GB of JSON).

// PutVulns stores vulnerability records, keeping the newer copy of each,
// and removes the withdrawn ones; all in one transaction.
func (s *Store) PutVulns(ctx context.Context, vs []*vuln.Vuln, withdrawn []string) (VulnPutResult, error) {
	var res VulnPutResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	var z zipper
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
		if err := putVuln(ctx, tx, &z, v); err != nil {
			return res, err
		}
		if exists {
			res.Updated++
		} else {
			res.Added++
		}
	}
	for _, id := range withdrawn {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_targets WHERE vuln_id=?`, id); err != nil {
			return res, err
		}
		r, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE id=?`, id)
		if err != nil {
			return res, err
		}
		n, _ := r.RowsAffected()
		res.Withdrawn += int(n)
	}
	return res, tx.Commit()
}

// putVuln writes one record: its details, and a row per affected package.
func putVuln(ctx context.Context, tx *sql.Tx, z *zipper, v *vuln.Vuln) error {
	meta := *v
	meta.Affected = nil
	data, err := z.json(meta)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO vulns (id, modified, data) VALUES (?,?,?)
		ON CONFLICT(id) DO UPDATE SET modified=excluded.modified, data=excluded.data`, v.ID, ts(v.Modified), data); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_targets WHERE vuln_id=?`, v.ID); err != nil {
		return err
	}
	for _, t := range v.Affected {
		td, err := z.json(t)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_targets (ecosystem, package, vuln_id, data) VALUES (?,?,?,?)`,
			t.Ecosystem, t.Name, v.ID, td); err != nil {
			return err
		}
	}
	return nil
}

// zipper compresses JSON reusing one gzip writer (a new writer costs
// hundreds of KB; an import writes hundreds of thousands of rows).
type zipper struct {
	buf bytes.Buffer
	zw  *gzip.Writer
}

func (z *zipper) json(v any) ([]byte, error) {
	z.buf.Reset()
	if z.zw == nil {
		z.zw = gzip.NewWriter(&z.buf)
	} else {
		z.zw.Reset(&z.buf)
	}
	if err := json.NewEncoder(z.zw).Encode(v); err != nil {
		return nil, err
	}
	if err := z.zw.Close(); err != nil {
		return nil, err
	}
	return bytes.Clone(z.buf.Bytes()), nil
}

// VulnStats counts stored records, in all and per ecosystem.
func (s *Store) VulnStats(ctx context.Context) (int, map[string]int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vulns`).Scan(&total); err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, COUNT(DISTINCT vuln_id) FROM vuln_targets GROUP BY ecosystem`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	ecos := map[string]int{}
	for rows.Next() {
		var eco string
		var n int
		if err := rows.Scan(&eco, &n); err != nil {
			return 0, nil, err
		}
		ecos[eco] = n
	}
	return total, ecos, rows.Err()
}

// VulnCandidates returns the records' entries for packages in an
// ecosystem (vuln.Source).
func (s *Store) VulnCandidates(ctx context.Context, ecosystem string, names []string) ([]vuln.Candidate, error) {
	var out []vuln.Candidate
	metas := map[string]*vuln.Vuln{}
	const batch = 400
	for len(names) > 0 {
		n := min(batch, len(names))
		part := names[:n]
		names = names[n:]
		args := make([]any, 0, n+1)
		args = append(args, ecosystem)
		for _, name := range part {
			args = append(args, name)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT t.vuln_id, t.data, v.data FROM vuln_targets t JOIN vulns v ON v.id=t.vuln_id
			WHERE t.ecosystem=? AND t.package IN (`+strings.TrimSuffix(strings.Repeat("?,", n), ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var td, vd []byte
			if err := rows.Scan(&id, &td, &vd); err != nil {
				rows.Close()
				return nil, err
			}
			c := vuln.Candidate{Vuln: metas[id]}
			if c.Vuln == nil {
				c.Vuln = &vuln.Vuln{}
				if err := gunzipJSON(vd, c.Vuln); err != nil {
					rows.Close()
					return nil, err
				}
				metas[id] = c.Vuln
			}
			if err := gunzipJSON(td, &c.Target); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, c)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// splitVulnRecords moves the affected packages of records stored whole
// (before migration 36) into vuln_targets.
func splitVulnRecords(ctx context.Context, tx *sql.Tx) error {
	var z zipper
	last := ""
	for {
		rows, err := tx.QueryContext(ctx, `SELECT id, data FROM vulns WHERE id > ? ORDER BY id LIMIT 1000`, last)
		if err != nil {
			return err
		}
		var vs []*vuln.Vuln
		for rows.Next() {
			var data []byte
			if err := rows.Scan(&last, &data); err != nil {
				rows.Close()
				return err
			}
			v := &vuln.Vuln{}
			if err := gunzipJSON(data, v); err != nil {
				rows.Close()
				return err
			}
			vs = append(vs, v)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(vs) == 0 {
			return nil
		}
		for _, v := range vs {
			if err := putVuln(ctx, tx, &z, v); err != nil {
				return err
			}
		}
	}
}

// rateVulnsBySummary gives stored advisories without a rating the one in
// their title (see vuln.RateBySummary). Imports skip unchanged records, so
// importing again wouldn't.
func rateVulnsBySummary(ctx context.Context, tx *sql.Tx) error {
	var z zipper
	last := ""
	for {
		rows, err := tx.QueryContext(ctx, `SELECT id, data FROM vulns WHERE id > ? AND (id LIKE 'ALSA-%' OR id LIKE 'RLSA-%' OR id LIKE 'RHSA-%') ORDER BY id LIMIT 1000`, last)
		if err != nil {
			return err
		}
		var changed []*vuln.Vuln
		n := 0
		for rows.Next() {
			var data []byte
			if err := rows.Scan(&last, &data); err != nil {
				rows.Close()
				return err
			}
			n++
			v := &vuln.Vuln{}
			if err := gunzipJSON(data, v); err != nil {
				rows.Close()
				return err
			}
			if vuln.RateBySummary(v) {
				changed = append(changed, v)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, v := range changed {
			data, err := z.json(v)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE vulns SET data=? WHERE id=?`, data, v.ID); err != nil {
				return err
			}
		}
		if n == 0 {
			return nil
		}
	}
}

// VulnsModified returns when each of the records held was last modified;
// records not held are missing from the result.
func (s *Store) VulnsModified(ctx context.Context, ids []string) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(ids))
	const batch = 400
	for len(ids) > 0 {
		n := min(batch, len(ids))
		args := make([]any, n)
		for i, id := range ids[:n] {
			args[i] = id
		}
		ids = ids[n:]
		rows, err := s.db.QueryContext(ctx, `SELECT id, modified FROM vulns WHERE id IN (`+strings.TrimSuffix(strings.Repeat("?,", n), ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var mod int64
			if err := rows.Scan(&id, &mod); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = fromTS(mod)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SoftwareEcosystems lists the ecosystems devices' inventories are for.
func (s *Store) SoftwareEcosystems(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ecosystem FROM software_sets
		WHERE ecosystem<>'' AND EXISTS (SELECT 1 FROM device_software d WHERE d.hash=software_sets.hash)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VulnSeen is a vulnerability found on a device at a severity level.
type VulnSeen struct{ ID, Level string }

// MarkVulnsSeen records the ones not found before as found now, and
// returns when each was first found.
func (s *Store) MarkVulnsSeen(ctx context.Context, found map[VulnSeen]bool, now time.Time) (map[VulnSeen]time.Time, error) {
	out := make(map[VulnSeen]time.Time, len(found))
	rows, err := s.db.QueryContext(ctx, `SELECT vuln_id, level, seen_at FROM vuln_seen`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v VulnSeen
		var at int64
		if err := rows.Scan(&v.ID, &v.Level, &at); err != nil {
			rows.Close()
			return nil, err
		}
		if found[v] {
			out[v] = fromTS(at)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(out) == len(found) {
		return out, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for v := range found {
		if _, known := out[v]; known {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vuln_seen (vuln_id, level, seen_at) VALUES (?,?,?)`, v.ID, v.Level, ts(now)); err != nil {
			return nil, err
		}
		out[v] = fromTS(ts(now))
	}
	return out, tx.Commit()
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
