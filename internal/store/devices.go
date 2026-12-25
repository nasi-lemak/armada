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

const deviceCols = `id, name, channel, labels, info, metrics, packages, agent_status, enrolled_at, last_seen_at, attestation, license_revoked, health, parent_id, lifecycle, lifecycle_info, inventory, customer_since, bound_key`

func scanDevice(sc scanner) (*api.Device, error) {
	var d api.Device
	var labels, info, metrics, packages, attestation, health, lifeInfo, inventory, boundKey string
	var enrolled, seen, customerSince int64
	var revoked int
	if err := sc.Scan(&d.ID, &d.Name, &d.Channel, &labels, &info, &metrics, &packages, &d.AgentStatus, &enrolled, &seen, &attestation, &revoked, &health, &d.ParentID, &d.Lifecycle, &lifeInfo, &inventory, &customerSince, &boundKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(labels), &d.Labels)
	_ = json.Unmarshal([]byte(info), &d.Info)
	_ = json.Unmarshal([]byte(metrics), &d.Metrics)
	_ = json.Unmarshal([]byte(packages), &d.Packages)
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	if d.Packages == nil {
		d.Packages = map[string]string{}
	}
	d.EnrolledAt, d.LastSeenAt = fromTS(enrolled), fromTS(seen)
	if attestation != "" {
		d.Attestation = &api.DeviceAttestation{}
		_ = json.Unmarshal([]byte(attestation), d.Attestation)
	}
	d.LicenseRevoked = revoked != 0
	_ = json.Unmarshal([]byte(health), &d.Checks)
	d.Health = api.WorstHealth(d.Checks)
	if d.Lifecycle == "" {
		d.Lifecycle = api.LifecycleActive
	}
	if lifeInfo != "" {
		d.LifecycleInfo = &api.LifecycleInfo{}
		_ = json.Unmarshal([]byte(lifeInfo), d.LifecycleInfo)
	}
	if inventory != "" {
		d.Inventory = &api.Inventory{}
		_ = json.Unmarshal([]byte(inventory), d.Inventory)
	}
	if boundKey != "" {
		d.HardwareKey = &api.DeviceHardwareKey{}
		// Unreadable, it stays a key, one no signature fits: a bound device
		// never becomes an unbound one by accident.
		_ = json.Unmarshal([]byte(boundKey), d.HardwareKey)
	}
	if customerSince > 0 {
		t := fromTS(customerSince)
		d.CustomerSince = &t
	}
	return &d, nil
}

// TransferDevice moves a device to another customer: it saves the new
// labels, records when (so the new customer doesn't see the old one's
// history), and cancels actions the device hasn't been handed yet, so the
// old customer's requests don't run for the new one. It returns the
// cancelled actions.
func (s *Store) TransferDevice(ctx context.Context, id string, labels map[string]string, at time.Time, note string) ([]string, error) {
	defer s.devs.invalidate()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE devices SET labels=?, customer_since=? WHERE id=?`, mustJSON(labels), ts(at), id)
	if err != nil {
		return nil, err
	}
	if err := expectOne(res); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM actions WHERE device_id=? AND status=?`, id, api.ActionQueued)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, a := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET status=?, output=?, updated_at=? WHERE id=? AND status=?`,
			api.ActionExpired, note, ts(at), a, api.ActionQueued); err != nil {
			return nil, err
		}
	}
	return ids, tx.Commit()
}

// SetDeviceHealth stores a device's latest check results.
func (s *Store) SetDeviceHealth(ctx context.Context, id string, checks []api.CheckResult) error {
	if checks == nil {
		checks = []api.CheckResult{}
	}
	health := mustJSON(checks)
	return s.writeDevice(id, func() error {
		_, err := s.db.ExecContext(ctx, `UPDATE devices SET health=? WHERE id=?`, health, id)
		return err
	}, func(d *api.Device) { applyHealth(d, health) })
}

// DeviceHardwareKey returns the device's attested public key (base64 PKIX DER), if any.
func (s *Store) DeviceHardwareKey(ctx context.Context, id string) (string, error) {
	var k string
	err := s.db.QueryRowContext(ctx, `SELECT hw_key FROM devices WHERE id=?`, id).Scan(&k)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return k, err
}

// SetLicenseRevoked revokes or reinstates a device's app licenses.
func (s *Store) SetLicenseRevoked(ctx context.Context, id string, revoked bool) error {
	return s.writeDevice(id, func() error {
		res, err := s.db.ExecContext(ctx, `UPDATE devices SET license_revoked=? WHERE id=?`, boolInt(revoked), id)
		if err != nil {
			return err
		}
		return expectOne(res)
	}, func(d *api.Device) { d.LicenseRevoked = revoked })
}

// GetDevice loads a device by ID.
func (s *Store) GetDevice(ctx context.Context, id string) (*api.Device, error) {
	return s.withGroups(ctx)(scanDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = ?`, id)))
}

// withGroups fills in a loaded device's groups.
func (s *Store) withGroups(ctx context.Context) func(*api.Device, error) (*api.Device, error) {
	return func(d *api.Device, err error) (*api.Device, error) {
		if err == nil {
			s.setGroups(ctx, d)
		}
		return d, err
	}
}

// GetDeviceByKeyHash authenticates a device: from memory when it can (the
// key index and the device cache), from the database otherwise.
func (s *Store) GetDeviceByKeyHash(ctx context.Context, keyHash string) (*api.Device, error) {
	id, err := s.deviceIDForKey(ctx, keyHash)
	if err != nil {
		return nil, err
	}
	d, ok := s.devs.cachedDevice(id)
	if ok {
		s.setGroups(ctx, d)
	} else if d, err = s.GetDevice(ctx, id); err != nil {
		return nil, err
	}
	if d.Lifecycle == api.LifecycleRetired { // its key was destroyed
		return nil, ErrNotFound
	}
	return d, nil
}

// ListDevices returns the fleet's devices ordered by name: every device but
// retired ones, which are kept only as records.
func (s *Store) ListDevices(ctx context.Context) ([]*api.Device, error) {
	return s.listCached(ctx, func(d *api.Device) bool { return d.Lifecycle != api.LifecycleRetired })
}

// ListAllDevices returns every device, retired ones included.
func (s *Store) ListAllDevices(ctx context.Context) ([]*api.Device, error) {
	return s.listCached(ctx, func(*api.Device) bool { return true })
}

// SetDeviceLifecycle stores devices' identity (name, channel, labels) and
// lifecycle in one transaction. Retiring a device destroys its key (it can
// never authenticate again), forgets its hardware key and revokes its
// licenses.
func (s *Store) SetDeviceLifecycle(ctx context.Context, devs ...*api.Device) error {
	defer s.devs.invalidate()
	var retired []string
	for _, d := range devs {
		if d.Lifecycle == api.LifecycleRetired {
			retired = append(retired, d.ID)
		}
	}
	if len(retired) == 0 {
		return s.setDeviceLifecycle(ctx, devs)
	}
	return s.changeKeys(func() ([]string, string, error) { return retired, "", s.setDeviceLifecycle(ctx, devs) })
}

func (s *Store) setDeviceLifecycle(ctx context.Context, devs []*api.Device) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range devs {
		info := ""
		if d.LifecycleInfo != nil {
			info = mustJSON(d.LifecycleInfo)
		}
		res, err := tx.ExecContext(ctx, `UPDATE devices SET name=?, channel=?, labels=?, customer_since=?, lifecycle=?, lifecycle_info=? WHERE id=?`,
			d.Name, d.Channel, mustJSON(d.Labels), tsOrZero(d.CustomerSince), d.Lifecycle, info, d.ID)
		if err != nil {
			return err
		}
		if err := expectOne(res); err != nil {
			return err
		}
		if d.Lifecycle == api.LifecycleRetired {
			d.LicenseRevoked, d.HardwareKey = true, nil
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET key_hash=?, hw_key='', bound_key='', license_revoked=1 WHERE id=?`, "retired:"+d.ID, d.ID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ListPeripherals returns the devices a gateway reports (not retired).
func (s *Store) ListPeripherals(ctx context.Context, gatewayID string) ([]*api.Device, error) {
	return s.listCached(ctx, func(d *api.Device) bool { return d.ParentID == gatewayID && d.Lifecycle != api.LifecycleRetired })
}

func (s *Store) listDevices(ctx context.Context, q string, args ...any) ([]*api.Device, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var out []*api.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	// Groups only once the rows are closed: there is one connection, and
	// loading the groups may need it.
	for _, d := range out {
		s.setGroups(ctx, d)
	}
	return out, nil
}

// RecordHeartbeat stores what a device reported.
func (s *Store) RecordHeartbeat(ctx context.Context, id string, info api.DeviceInfo, m api.Metrics, pkgs map[string]string, status string, now time.Time) error {
	return s.RecordCheckIn(ctx, id, CheckIn{Info: info, Metrics: m, Packages: pkgs, Status: status, At: now})
}

// CheckIn is what a device reported in a check-in.
type CheckIn struct {
	Info     api.DeviceInfo
	Metrics  api.Metrics
	Packages map[string]string
	Status   string
	At       time.Time
	// Health, if not nil, replaces the device's check results (an empty
	// list clears them).
	Health []api.CheckResult
}

// RecordCheckIn stores a check-in, its health included, in one write.
func (s *Store) RecordCheckIn(ctx context.Context, id string, c CheckIn) error {
	infoJ, metricsJ, pkgsJ, seen := mustJSON(c.Info), mustJSON(c.Metrics), mustJSON(c.Packages), ts(c.At)
	q, args := `UPDATE devices SET info=?, metrics=?, packages=?, agent_status=?, last_seen_at=?`, []any{infoJ, metricsJ, pkgsJ, c.Status, seen}
	var health string
	if c.Health != nil {
		health = mustJSON(c.Health)
		q, args = q+`, health=?`, append(args, health)
	}
	return s.writeDevice(id, func() error {
		res, err := s.db.ExecContext(ctx, q+` WHERE id=?`, append(args, id)...)
		if err != nil {
			return err
		}
		return expectOne(res)
	}, func(d *api.Device) {
		applyHeartbeat(d, infoJ, metricsJ, pkgsJ, c.Status, seen)
		if c.Health != nil {
			applyHealth(d, health)
		}
	})
}

// SetDeviceInventory stores what people record about a device.
func (s *Store) SetDeviceInventory(ctx context.Context, id string, inv *api.Inventory) error {
	invJ := inventoryJSON(inv)
	return s.writeDevice(id, func() error {
		res, err := s.db.ExecContext(ctx, `UPDATE devices SET inventory=? WHERE id=?`, invJ, id)
		if err != nil {
			return err
		}
		return expectOne(res)
	}, func(d *api.Device) {
		d.Inventory = nil
		if invJ != "" {
			d.Inventory = &api.Inventory{}
			_ = json.Unmarshal([]byte(invJ), d.Inventory)
		}
	})
}

func inventoryJSON(inv *api.Inventory) string {
	if inv.Empty() {
		return ""
	}
	return mustJSON(inv)
}

// UpdateDeviceMeta changes admin-controlled fields. customerSince is when
// the device got its current customer (nil: from the start).
func (s *Store) UpdateDeviceMeta(ctx context.Context, id, name, channel string, labels map[string]string, customerSince *time.Time) error {
	defer s.devs.invalidate() // the name decides the order
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET name=?, channel=?, labels=?, customer_since=? WHERE id=?`, name, channel, mustJSON(labels), tsOrZero(customerSince), id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// DeleteDevice removes a device and its history. Its key stops working immediately.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	defer s.devs.invalidate()
	if err := s.changeKeys(func() ([]string, string, error) {
		res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, id)
		if err != nil {
			return nil, "", err
		}
		return []string{id}, "", expectOne(res)
	}); err != nil {
		return err
	}
	// Its package inventory went with it (cascade); drop the set if no
	// other device shares it.
	return s.PruneSoftwareSets(ctx)
}

func expectOne(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
