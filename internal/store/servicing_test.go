package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The cached states are what the records say, after every write, also when
// reads and writes run at the same time.
func TestServiceStates(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := range 4 {
		enrollTest(t, s, fmt.Sprintf("dev_%d", i), fmt.Sprintf("kiosk-%d", i))
	}
	rec := func(id, dev, plan, kind, date, until string) *api.ServiceRecord {
		return &api.ServiceRecord{ID: id, DeviceID: dev, PlanID: plan, Kind: kind, Date: date, Until: until, CreatedAt: now}
	}
	state := func(plan, dev string) ServiceState {
		t.Helper()
		m, err := s.ServiceStates(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m[ServiceKey{plan, dev}]
	}
	add := func(recs ...*api.ServiceRecord) error { return s.AddServiceRecords(ctx, recs) }
	if st := state("p1", "dev_0"); st != (ServiceState{}) {
		t.Fatalf("empty: %+v", st)
	}
	if err := add(rec("a", "dev_0", "p1", api.ServiceDone, "2027-03-01", ""), rec("b", "dev_0", "p1", api.ServiceDone, "2027-01-01", ""),
		rec("c", "dev_0", "p2", api.ServiceDone, "2028-01-01", ""), rec("d", "dev_0", "", api.ServiceDone, "2029-01-01", "")); err != nil {
		t.Fatal(err)
	}
	if st := state("p1", "dev_0"); st != (ServiceState{LastDone: "2027-03-01"}) {
		t.Errorf("latest by date: %+v", st)
	}
	// The postponement entered last counts, though another reaches further.
	if err := add(rec("e", "dev_0", "p1", api.ServicePostponed, "2027-08-01", "2027-12-01")); err != nil {
		t.Fatal(err)
	}
	if err := add(rec("f", "dev_0", "p1", api.ServicePostponed, "2027-08-02", "2027-10-01")); err != nil {
		t.Fatal(err)
	}
	if st := state("p1", "dev_0"); st != (ServiceState{"2027-03-01", "2027-08-02", "2027-10-01"}) {
		t.Errorf("postponed: %+v", st)
	}
	if err := s.DeleteServiceRecord(ctx, "f"); err != nil {
		t.Fatal(err)
	}
	if st := state("p1", "dev_0"); st.PostponedUntil != "2027-12-01" {
		t.Errorf("after deleting the last postponement: %+v", st)
	}
	// All or none: the second record's device doesn't exist.
	if err := add(rec("g", "dev_1", "p1", api.ServiceDone, "2027-05-01", ""), rec("h", "dev_none", "p1", api.ServiceDone, "2027-05-01", "")); err == nil {
		t.Fatal("a record for an unknown device was saved")
	}
	if st := state("p1", "dev_1"); st != (ServiceState{}) {
		t.Errorf("half of a refused request was saved: %+v", st)
	}

	// Whoever records a service sees it in the next read.
	var wg sync.WaitGroup
	for d := range 4 {
		wg.Go(func() {
			dev := fmt.Sprintf("dev_%d", d)
			for i := range 25 {
				date := now.AddDate(0, 0, i).Format(time.DateOnly)
				if err := s.AddServiceRecords(ctx, []*api.ServiceRecord{rec(fmt.Sprintf("%s-%d", dev, i), dev, "p9", api.ServiceDone, date, "")}); err != nil {
					t.Error(err)
					return
				}
				m, err := s.ServiceStates(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if got := m[ServiceKey{"p9", dev}].LastDone; got != date {
					t.Errorf("%s reads %q after recording %s", dev, got, date)
					return
				}
			}
		})
	}
	wg.Wait()
}
