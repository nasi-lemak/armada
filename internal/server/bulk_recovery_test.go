package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// bulkRig is a server on dir with three devices.
func bulkRig(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	s, ts := bulkServer(t, dir)
	for _, n := range []string{"a", "b", "c"} {
		joined(t, ts, n)
	}
	return s, ts, dir
}

func bulkServer(t *testing.T, dir string) (*Server, *httptest.Server) {
	t.Helper()
	s, err := New(dirConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); s.Close() })
	return s, ts
}

func countActions(t *testing.T, s *Server) (n int) {
	t.Helper()
	if err := s.store.DB().QueryRow(`SELECT COUNT(*) FROM actions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The answer got lost and the request is sent again: it runs once.
func TestBulkSentAgain(t *testing.T) {
	s, ts, _ := bulkRig(t)
	req := api.BulkRequest{Operation: api.ActionReboot, All: true, Expect: intp(3), RequestID: "r1"}
	var first, again api.BulkOperation
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", req, &first); code != 201 || len(first.Applied) != 3 || first.State != api.BulkDone {
		t.Fatalf("%d %+v", code, first)
	}
	// Even though another device has joined since.
	joined(t, ts, "d")
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", req, &again); code != 200 || again.ID != first.ID || len(again.Applied) != 3 {
		t.Errorf("again: %d %+v", code, again)
	}
	if n := countActions(t, s); n != 3 {
		t.Errorf("%d reboots queued for 3 devices", n)
	}
	other := req
	other.Operation = api.ActionRestartAgent
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", other, nil); code != 409 {
		t.Errorf("another operation under the same request ID: %d", code)
	}
	req.RequestID, req.Expect = "r2", intp(4)
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", req, nil); code != 201 {
		t.Errorf("a new request: %d", code)
	}
}

// The browser goes away halfway: the operation is finished and on record.
func TestBulkRequesterLeaves(t *testing.T) {
	s, _, _ := bulkRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := s.runBulk(ctx, bulkAdmin, &api.BulkRequest{Operation: api.ActionReboot, All: true}, false); err != nil {
		t.Fatal(err)
	}
	ops, err := s.store.ListBulkOperations(context.Background(), 5)
	if err != nil || len(ops) != 1 || len(ops[0].Applied) != 3 || len(ops[0].Failed) != 0 {
		t.Fatalf("%v %+v", err, ops)
	}
}

var bulkAdmin = &principal{name: "admin", grants: []api.Grant{{Role: api.RoleAdmin}}}

// Some devices can't be changed: they are failed, not skipped, and the
// others go on.
func TestBulkPartlyFails(t *testing.T) {
	s, ts, _ := bulkRig(t)
	if _, err := s.store.DB().Exec(`CREATE TRIGGER no_b BEFORE INSERT ON actions
		WHEN (SELECT name FROM devices WHERE id=NEW.device_id)='b' BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	var b api.BulkOperation
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", api.BulkRequest{Operation: api.ActionReboot, All: true, Expect: intp(3)}, &b); code != 201 {
		t.Fatal(code)
	}
	if len(b.Applied) != 2 || len(b.Skipped) != 0 || len(b.Failed) != 1 || b.Failed[0].Name != "b" || b.Failed[0].Reason == "" {
		t.Errorf("%+v", b)
	}
}

// The last write fails, after the changes: the answer still tells what was
// done, and the record follows.
func TestBulkRecordComesLater(t *testing.T) {
	s, ts, _ := bulkRig(t)
	if _, err := s.store.DB().Exec(`CREATE TRIGGER no_end BEFORE UPDATE ON bulk_operations BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	var b api.BulkOperation
	if code := call(t, ts, admin, "POST", "/api/v1/bulk", api.BulkRequest{Operation: api.ActionReboot, All: true, Expect: intp(3)}, &b); code != 201 || len(b.Applied) != 3 {
		t.Fatalf("%d %+v", code, b)
	}
	if _, err := s.store.DB().Exec(`DROP TRIGGER no_end`); err != nil {
		t.Fatal(err)
	}
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.store.GetBulkOperation(context.Background(), b.ID); err != nil || got.State != api.BulkDone || got.Applied[0].ActionID == "" {
		t.Errorf("%v %+v", err, got)
	}
}

// The server dies after the second device. After its restart the record
// says which were reached.
func TestBulkInterrupted(t *testing.T) {
	for _, op := range []api.BulkRequest{
		{Operation: api.ActionReboot, All: true},
		{Operation: api.BulkSetLabels, Labels: map[string]string{"floor": "2"}, All: true},
	} {
		t.Run(op.Operation, func(t *testing.T) {
			s, ts, dir := bulkRig(t)
			// Everything the third device's change writes panics, as if the
			// process had ended there: no later write happens.
			n := 0
			func() {
				defer func() {
					if recover() == nil {
						t.Error("didn't stop")
					}
				}()
				s.bulkFault = func() {
					if n++; n == 3 {
						panic("killed")
					}
				}
				s.runBulk(context.Background(), bulkAdmin, &op, false)
			}()
			ts.Close()
			s.Close()
			s, ts = bulkServer(t, dir)
			var ops []api.BulkOperation
			if code := call(t, ts, admin, "GET", "/api/v1/bulk", nil, &ops); code != 200 || len(ops) != 1 {
				t.Fatalf("%d %+v", code, ops)
			}
			b := ops[0]
			if b.State != api.BulkInterrupted {
				t.Errorf("state %q", b.State)
			}
			if op.Operation == api.ActionReboot {
				if len(b.Applied) != 2 || len(b.Failed) != 1 || !strings.HasPrefix(b.Failed[0].Reason, "not done") || b.Progress[api.ActionQueued] != 2 {
					t.Errorf("%+v", b)
				}
			} else if len(b.Applied) != 0 || len(b.Failed) != 3 || !strings.HasPrefix(b.Failed[0].Reason, "not known") {
				t.Errorf("%+v", b)
			}
			if left, err := s.store.UnfinishedBulkOperations(context.Background()); err != nil || len(left) != 0 {
				t.Errorf("%v %+v", err, left)
			}
		})
	}
}

// The server dies during a scheduled reboot: it doesn't reboot the fleet a
// second time when it is back.
func TestScheduledRunInterrupted(t *testing.T) {
	s, ts, dir := bulkRig(t)
	var sa api.ScheduledAction
	if code := call(t, ts, admin, "POST", "/api/v1/scheduled-actions", api.ScheduledAction{Name: "nightly", Operation: api.ActionReboot, All: true, At: "03:00", Enabled: true}, &sa); code != 201 {
		t.Fatal(code)
	}
	due := sa.NextRunAt.Add(time.Minute)
	func() {
		defer func() { recover() }()
		s.bulkFault = func() { panic("killed") }
		s.scheduleTick(context.Background(), due)
		t.Error("didn't stop")
	}()
	ts.Close()
	s.Close()
	s, _ = bulkServer(t, dir)
	if err := s.scheduleTick(context.Background(), due.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := countActions(t, s); n != 0 {
		t.Errorf("ran again: %d reboots", n)
	}
	got, err := s.store.GetScheduledAction(context.Background(), sa.ID)
	if err != nil || got.LastRun == nil || !strings.Contains(got.LastRun.Error, "interrupted") || !got.NextRunAt.After(due) {
		t.Errorf("%v %+v", err, got)
	}
}
