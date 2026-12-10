package server

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// An engine tick that read a deployment before an admin aborted it must not
// write its decision over the abort.
func TestEngineDoesNotUndoAbort(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	ctx := context.Background()
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "riscv64") // fits nobody: the stage will be held
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{5, 100}, StageDurationSeconds: 60, AutoAdvance: true, MaxFailureRate: 0.5}}, &d)

	stale, err := s.store.GetDeployment(ctx, d.ID) // what the engine read
	if err != nil {
		t.Fatal(err)
	}
	var aborted api.Deployment
	if c := call(t, ts, admin, "POST", "/api/v1/deployments/"+d.ID+"/abort", nil, &aborted); c != 200 || aborted.Status != api.DeploymentAborted {
		t.Fatalf("abort: %d %s", c, aborted.Status)
	}
	if aborted.Revision <= stale.Revision {
		t.Fatalf("revision %d after abort, was %d", aborted.Revision, stale.Revision)
	}
	// Soak time is up; the engine, working from its old copy, would mark
	// the stage held. Its write is refused, without an error.
	clock = clock.Add(time.Hour)
	if err := s.evaluateDeployment(ctx, stale, clock); err != nil {
		t.Fatal(err)
	}
	got, _ := s.store.GetDeployment(ctx, d.ID)
	if got.Status != api.DeploymentAborted || got.Revision != aborted.Revision || strings.HasPrefix(got.StatusReason, blockedPrefix) {
		t.Fatalf("engine overwrote the abort: %s %q rev %d", got.Status, got.StatusReason, got.Revision)
	}
	var det deploymentDetail
	call(t, ts, admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
	if n := countEvents(det.Events, "deployment.blocked"); n != 0 {
		t.Fatalf("%d deployment.blocked events for a write that didn't happen", n)
	}

	// Even with the current revision, the store-level guard refuses to move
	// a final deployment.
	got.Status = api.DeploymentRunning
	if err := s.saveDeployment(ctx, got, api.DeploymentAborted); err == nil {
		t.Fatal("aborted → running was saved")
	}
	// And a write from an old revision is ErrStale.
	stale.StatusReason = "whatever"
	if err := s.store.UpdateDeploymentState(ctx, stale); !errors.Is(err, store.ErrStale) {
		t.Fatalf("stale write: %v", err)
	}
	stale.ID = "dep_missing"
	if err := s.store.UpdateDeploymentState(ctx, stale); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing deployment: %v", err)
	}
}

// Repeating an operation that is already done succeeds and changes nothing,
// so a client can retry after a lost response.
func TestDeploymentOpsAreIdempotent(t *testing.T) {
	_, ts := setup(t)
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "riscv64")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{5, 100}, StageDurationSeconds: 60}}, &d)
	path := "/api/v1/deployments/" + d.ID + "/"
	op := func(name string) api.Deployment {
		t.Helper()
		var out api.Deployment
		if c := call(t, ts, admin, "POST", path+name, nil, &out); c != 200 {
			t.Fatalf("%s: %d", name, c)
		}
		return out
	}
	p1 := op("pause")
	p2 := op("pause")
	if p1.Status != api.DeploymentPaused || p2.Revision != p1.Revision {
		t.Fatalf("second pause changed the deployment: %+v → %+v", p1, p2)
	}
	r1 := op("resume")
	r2 := op("resume")
	if r1.Status != api.DeploymentRunning || r2.Revision != r1.Revision || !r2.StageStartedAt.Equal(r1.StageStartedAt) {
		t.Fatalf("second resume changed the deployment (or restarted the soak): %+v → %+v", r1, r2)
	}
	a1 := op("abort")
	a2 := op("abort")
	if a1.Status != api.DeploymentAborted || a2.Revision != a1.Revision {
		t.Fatalf("second abort changed the deployment")
	}
	var det deploymentDetail
	call(t, ts, admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
	for typ, want := range map[string]int{"deployment.pause": 1, "deployment.resume": 1, "deployment.abort": 1} {
		if n := countEvents(det.Events, typ); n != want {
			t.Errorf("%d %s events, want %d", n, typ, want)
		}
	}
	// What can't be done is still refused.
	var e api.ErrorResponse
	if c := callAny(t, ts, admin, "POST", path+"pause", nil, &e); c != 409 || !strings.Contains(e.Error, "already aborted") {
		t.Fatalf("pause after abort: %d %q", c, e.Error)
	}
	if c := callAny(t, ts, admin, "POST", path+"complete", nil, &e); c != 409 {
		t.Fatalf("complete after abort: %d", c)
	}
	if c := callAny(t, ts, admin, "POST", path+"explode", nil, &e); c != 404 {
		t.Fatalf("unknown op: %d", c)
	}
}

// Concurrent operations and engine ticks: every one either applies to the
// deployment as it then is, or is refused; the final status is one the
// state machine can reach, and a final status is never left.
func TestConcurrentDeploymentOps(t *testing.T) {
	s, ts := setup(t)
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "riscv64")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{5, 100}, StageDurationSeconds: 1, AutoAdvance: true}}, &d)
	path := "/api/v1/deployments/" + d.ID + "/"
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 10 {
				name := []string{"pause", "resume", "pause", "resume"}[(i+j)%4]
				var e api.ErrorResponse
				if c := callAny(t, ts, admin, "POST", path+name, nil, &e); c != 200 && c != 409 {
					t.Errorf("%s: %d %s", name, c, e.Error)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			if err := s.Tick(context.Background()); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
	var a api.Deployment
	if c := call(t, ts, admin, "POST", path+"abort", nil, &a); c != 200 || a.Status != api.DeploymentAborted {
		t.Fatalf("abort: %d %s", c, a.Status)
	}
	s.Tick(context.Background())
	var e api.ErrorResponse
	if c := callAny(t, ts, admin, "POST", path+"resume", nil, &e); c != 409 {
		t.Fatalf("resume after abort: %d", c)
	}
	got, _ := s.store.GetDeployment(context.Background(), d.ID)
	if got.Status != api.DeploymentAborted || got.Revision != a.Revision {
		t.Fatalf("after abort: %s rev %d (abort was rev %d)", got.Status, got.Revision, a.Revision)
	}
}

// Reports that arrive late or twice don't change how an update ended; the
// device's own outcome still replaces a server-side timeout.
func TestLateUpdateReports(t *testing.T) {
	_, ts := setup(t)
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var keys []string
	for range 2 {
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
		keys = append(keys, er.DeviceKey)
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}}}, &d)
	for _, k := range keys {
		var hr api.HeartbeatResponse
		call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": "1.0"}}, &hr)
		if hr.Update == nil {
			t.Fatal("no update offered")
		}
	}
	report := func(k, status string) string {
		t.Helper()
		var u api.DeviceUpdate
		if c := call(t, ts, k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: status}, &u); c != 200 {
			t.Fatalf("report %s: %d", status, c)
		}
		return u.Status
	}
	// Device 0: failed (say, timed out), then a late progress report, then
	// it reports success after all.
	report(keys[0], api.UpdateFailed)
	if got := report(keys[0], api.UpdateInstalling); got != api.UpdateFailed {
		t.Fatalf("late progress replaced failed: %s", got)
	}
	if got := report(keys[0], api.UpdateSucceeded); got != api.UpdateSucceeded {
		t.Fatalf("success after a timeout: %s", got)
	}
	if got := report(keys[0], api.UpdateFailed); got != api.UpdateSucceeded {
		t.Fatalf("a late failure replaced success: %s", got)
	}
	// Device 1: rolled back is final.
	report(keys[1], api.UpdateRolledBack)
	for _, st := range []string{api.UpdateDownloading, api.UpdateFailed, api.UpdateSucceeded} {
		if got := report(keys[1], st); got != api.UpdateRolledBack {
			t.Fatalf("%s replaced rolled_back: %s", st, got)
		}
	}
}
