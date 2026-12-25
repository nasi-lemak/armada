package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// PutServicePlan creates or replaces a service plan.
func (s *Store) PutServicePlan(ctx context.Context, p *api.ServicePlan) error {
	doc := *p
	doc.Counts = nil // computed on read
	return s.putDoc(ctx, "service_plans", p.ID, p.CreatedAt, &doc)
}

// GetServicePlan loads a service plan.
func (s *Store) GetServicePlan(ctx context.Context, id string) (*api.ServicePlan, error) {
	var p api.ServicePlan
	return &p, s.getDoc(ctx, "service_plans", id, &p)
}

// ListServicePlans returns all service plans, oldest first.
func (s *Store) ListServicePlans(ctx context.Context) ([]*api.ServicePlan, error) {
	return listDocs[api.ServicePlan](ctx, s, "service_plans")
}

// DeleteServicePlan removes a service plan. Its records stay: they are the
// devices' history.
func (s *Store) DeleteServicePlan(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "service_plans", id)
}

// ServiceKey is one device under one plan.
type ServiceKey struct{ PlanID, DeviceID string }

// ServiceState is what a device's next due date under a plan depends on.
type ServiceState struct {
	LastDone string // date of the latest service; empty: never
	// The latest postponement: the day it was decided and the new date.
	PostponedOn, PostponedUntil string
}

// serviceCache keeps every ServiceState: the overview, the device pages and
// the alert rules ask for due dates far more often than anyone records a
// service. Writes drop it. The map is never modified once installed.
type serviceCache struct {
	mu     sync.Mutex
	states map[ServiceKey]ServiceState // nil: not loaded
	gen    uint64                      // bumped by every write
}

func (c *serviceCache) invalidate() {
	c.mu.Lock()
	c.gen++
	c.states = nil
	c.mu.Unlock()
}

// ServiceStates returns the state of every device with records under a
// plan. Callers must not modify the map. Devices deleted since may still
// be in it.
func (s *Store) ServiceStates(ctx context.Context) (map[ServiceKey]ServiceState, error) {
	c := &s.service
	c.mu.Lock()
	states, gen := c.states, c.gen
	c.mu.Unlock()
	if states != nil {
		return states, nil
	}
	states, err := s.loadServiceStates(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.gen == gen { // else something was recorded while this read ran
		c.states = states
	}
	c.mu.Unlock()
	return states, nil
}

func (s *Store) loadServiceStates(ctx context.Context) (map[ServiceKey]ServiceState, error) {
	states := map[ServiceKey]ServiceState{}
	read := func(query string, set func(st *ServiceState, date, until string)) error {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k ServiceKey
			var date, until string
			var seq int64
			if err := rows.Scan(&k.PlanID, &k.DeviceID, &date, &until, &seq); err != nil {
				return err
			}
			st := states[k]
			set(&st, date, until)
			states[k] = st
		}
		return rows.Err()
	}
	if err := read(`SELECT plan_id, device_id, MAX(date), '', 0 FROM service_records
		WHERE kind='done' AND plan_id<>'' GROUP BY plan_id, device_id`,
		func(st *ServiceState, date, _ string) { st.LastDone = date }); err != nil {
		return nil, err
	}
	// SQLite takes date and until from the row that has MAX(seq).
	err := read(`SELECT plan_id, device_id, date, until, MAX(seq) FROM service_records
		WHERE kind='postponed' AND plan_id<>'' GROUP BY plan_id, device_id`,
		func(st *ServiceState, date, until string) { st.PostponedOn, st.PostponedUntil = date, until })
	return states, err
}

// AddServiceRecords saves records: all of them or none.
func (s *Store) AddServiceRecords(ctx context.Context, recs []*api.ServiceRecord) error {
	defer s.service.invalidate()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range recs {
		doc := *r
		doc.DeviceName = "" // set on read
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_records (id, device_id, plan_id, kind, date, until, created_at, spec)
			VALUES (?,?,?,?,?,?,?,?)`, r.ID, r.DeviceID, r.PlanID, r.Kind, r.Date, r.Until, ts(r.CreatedAt), mustJSON(&doc)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetServiceRecord loads one record.
func (s *Store) GetServiceRecord(ctx context.Context, id string) (*api.ServiceRecord, error) {
	var spec string
	err := s.db.QueryRowContext(ctx, `SELECT spec FROM service_records WHERE id=?`, id).Scan(&spec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	var r api.ServiceRecord
	return &r, json.Unmarshal([]byte(spec), &r)
}

// DeleteServiceRecord removes a record entered by mistake.
func (s *Store) DeleteServiceRecord(ctx context.Context, id string) error {
	defer s.service.invalidate()
	return s.deleteDoc(ctx, "service_records", id)
}

// DeviceServiceRecords returns a device's records entered after since (zero:
// all), newest work first.
func (s *Store) DeviceServiceRecords(ctx context.Context, deviceID string, since time.Time, limit int) ([]*api.ServiceRecord, error) {
	return s.serviceRecords(ctx, `WHERE device_id=? AND created_at>? ORDER BY date DESC, seq DESC LIMIT ?`, deviceID, sinceTS(since), limit)
}

// DeviceServiceRecordsEntered returns a device's records entered at or
// before until (zero: now), the latest entered first.
func (s *Store) DeviceServiceRecordsEntered(ctx context.Context, deviceID string, until time.Time, limit int) ([]*api.ServiceRecord, error) {
	at := int64(1<<63 - 1)
	if !until.IsZero() {
		at = ts(until)
	}
	return s.serviceRecords(ctx, `WHERE device_id=? AND created_at<=? ORDER BY created_at DESC, seq DESC LIMIT ?`, deviceID, at, limit)
}

// ServicesDone returns the work done from one date to another (inclusive),
// oldest first.
func (s *Store) ServicesDone(ctx context.Context, from, to string) ([]*api.ServiceRecord, error) {
	return s.serviceRecords(ctx, `WHERE kind='done' AND date>=? AND date<=? ORDER BY date, seq`, from, to)
}

func sinceTS(t time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return ts(t)
}

func (s *Store) serviceRecords(ctx context.Context, where string, args ...any) ([]*api.ServiceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT spec FROM service_records `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*api.ServiceRecord{}
	for rows.Next() {
		var spec string
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		r := new(api.ServiceRecord)
		if err := json.Unmarshal([]byte(spec), r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
