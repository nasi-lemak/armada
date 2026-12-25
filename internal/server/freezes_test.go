package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func enrollLabelled(t *testing.T, call2 func(token, method, path string, in, out any) int, labels ...map[string]string) []string {
	t.Helper()
	var keys []string
	for _, l := range labels {
		var tok api.EnrollmentToken
		call2(admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: l}, &tok)
		var er api.EnrollResponse
		call2("", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
		keys = append(keys, er.DeviceKey)
	}
	return keys
}

func TestRolloutFreeze(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	c := func(token, method, path string, in, out any) int {
		t.Helper()
		return call(t, ts, token, method, path, in, out)
	}
	keys := enrollLabelled(t, c, map[string]string{"site": "a"}, map[string]string{"site": "a"}, map[string]string{"site": "b"})
	hb := func(k, v string) *api.UpdateInstruction {
		t.Helper()
		var hr api.HeartbeatResponse
		c(k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(k, "1.0")
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var d api.Deployment
	c(admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}}}, &d)

	// Device 0 is offered the update before the freeze; it keeps it.
	if hb(keys[0], "1.0") == nil {
		t.Fatal("no offer before the freeze")
	}
	// Viewers can't freeze; a reason is required.
	var e api.ErrorResponse
	if code := callAny(t, ts, admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{}, &e); code != 400 {
		t.Fatalf("freeze without a reason: %d", code)
	}
	var f api.RolloutFreeze
	if code := c(admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "incident 42: bad batch"}, &f); code != 201 || !f.Active || !f.FleetWide() {
		t.Fatalf("freeze: %d %+v", code, f)
	}
	if hb(keys[0], "1.0") == nil {
		t.Fatal("an update already offered was withdrawn by the freeze")
	}
	if hb(keys[1], "1.0") != nil || hb(keys[2], "1.0") != nil {
		t.Fatal("a new update was offered during a fleet-wide freeze")
	}
	var det deploymentDetail
	c(admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
	if det.Frozen == nil || det.Frozen.ID != f.ID {
		t.Fatalf("deployment doesn't show the freeze: %+v", det.Frozen)
	}
	if code := callAny(t, ts, admin, "POST", "/api/v1/deployments/"+d.ID+"/advance", nil, &e); code != 409 {
		t.Fatalf("advance during a freeze: %d", code)
	}
	var list api.FreezeList
	c(admin, "GET", "/api/v1/freezes", nil, &list)
	if len(list.Freezes) != 1 || !list.Freezes[0].Active || list.Limits.InFlight != 1 {
		t.Fatalf("list: %+v", list)
	}

	// Lift it: updates flow again. Lifting twice is fine.
	var lifted api.RolloutFreeze
	c(admin, "POST", "/api/v1/freezes/"+f.ID+"/lift", nil, &lifted)
	if lifted.LiftedAt == nil || lifted.LiftedBy == "" {
		t.Fatalf("lift: %+v", lifted)
	}
	if code := c(admin, "POST", "/api/v1/freezes/"+f.ID+"/lift", nil, nil); code != 200 {
		t.Fatalf("second lift: %d", code)
	}
	if hb(keys[1], "1.0") == nil {
		t.Fatal("no offer after the freeze was lifted")
	}

	// A scoped freeze (site=b) holds only that site.
	f = api.RolloutFreeze{}
	c(admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Selector: api.Selector{Labels: map[string]string{"site": "b"}}, Reason: "site b network work"}, &f)
	if hb(keys[2], "1.0") != nil {
		t.Fatal("offered to a device in a frozen site")
	}
	var det2 deploymentDetail
	c(admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det2)
	if det2.Frozen != nil {
		t.Fatal("a scoped freeze shown as fleet-wide")
	}
	// It ends by itself at ends_at.
	end := clock.Add(time.Hour)
	c(admin, "POST", "/api/v1/freezes/"+f.ID+"/lift", nil, nil)
	c(admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Selector: api.Selector{Labels: map[string]string{"site": "b"}}, Reason: "until the hour", EndsAt: &end}, &f)
	if hb(keys[2], "1.0") != nil {
		t.Fatal("offered during a timed freeze")
	}
	clock = clock.Add(2 * time.Hour)
	if hb(keys[2], "1.0") == nil {
		t.Fatal("not offered after the freeze ended")
	}

	evs, _ := s.store.ListEvents(context.Background(), "", "", 1000)
	if countEvents(evs, "rollouts.frozen") != 3 || countEvents(evs, "rollouts.unfrozen") != 2 {
		t.Fatalf("events: %d frozen, %d unfrozen", countEvents(evs, "rollouts.frozen"), countEvents(evs, "rollouts.unfrozen"))
	}
	// Old, finished freezes are pruned; active ones never are.
	c(admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "long-running freeze"}, &f)
	clock = clock.Add(200 * 24 * time.Hour)
	if err := s.pruneFreezes(context.Background(), clock); err != nil {
		t.Fatal(err)
	}
	all, _ := s.store.ListFreezes(context.Background())
	if len(all) != 1 || all[0].ID != f.ID {
		t.Fatalf("after prune: %d freezes", len(all))
	}
}

// A fleet-wide freeze also holds the engine: no stage advances and no
// scheduled rollout starts until it is lifted.
func TestFreezeHoldsEngine(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	ctx := context.Background()
	c := func(token, method, path string, in, out any) int {
		t.Helper()
		return call(t, ts, token, method, path, in, out)
	}
	keys := enrollLabelled(t, c, map[string]string{}, map[string]string{})
	hb := func(k, v string) *api.UpdateInstruction {
		var hr api.HeartbeatResponse
		c(k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(k, "1.0")
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var d api.Deployment
	c(admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{1, 100}, StageDurationSeconds: 60, AutoAdvance: true, MinStageDevices: 1}}, &d)
	start := clock.Add(30 * time.Minute)
	rel2 := uploadFor(t, ts, "other", "1.0.0", "linux", "amd64")
	var sched api.Deployment
	c(admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel2.ID, Strategy: &api.Strategy{Stages: []int{100}, StartAt: &start}}, &sched)
	if sched.Status != api.DeploymentScheduled {
		t.Fatalf("scheduled deployment is %s", sched.Status)
	}
	// The canary device installs and is verified.
	var canary string
	for _, k := range keys {
		if hb(k, "1.0") != nil {
			canary = k
		}
	}
	if canary == "" {
		t.Fatal("no canary")
	}
	hb(canary, "2.0.0")
	var f api.RolloutFreeze
	c(admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "change freeze for the holidays"}, &f)
	clock = clock.Add(time.Hour)
	hb(canary, "2.0.0")
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := s.store.GetDeployment(ctx, d.ID)
	if got.StageIndex != 0 {
		t.Fatal("the engine advanced a stage during a fleet-wide freeze")
	}
	if got, _ := s.store.GetDeployment(ctx, sched.ID); got.Status != api.DeploymentScheduled {
		t.Fatalf("a scheduled rollout started during a freeze: %s", got.Status)
	}
	c(admin, "POST", "/api/v1/freezes/"+f.ID+"/lift", nil, nil)
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.store.GetDeployment(ctx, d.ID); got.StageIndex != 1 {
		t.Fatalf("not advanced after the freeze was lifted: stage %d %q", got.StageIndex, got.StatusReason)
	}
	if got, _ := s.store.GetDeployment(ctx, sched.ID); got.Status != api.DeploymentRunning {
		t.Fatalf("scheduled rollout not started after the freeze: %s", got.Status)
	}
}

func TestConcurrencyLimits(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) {
		c.MaxConcurrentUpdates = 3
		c.MaxConcurrentPerLabel = map[string]int{"site": 1}
	})
	clock := time.Now().UTC()
	var mu sync.Mutex
	s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	c := func(token, method, path string, in, out any) int {
		t.Helper()
		return call(t, ts, token, method, path, in, out)
	}
	// Two devices in site a, two in b, one in c, one in d, two without a site.
	keys := enrollLabelled(t, c, map[string]string{"site": "a"}, map[string]string{"site": "a"},
		map[string]string{"site": "b"}, map[string]string{"site": "b"}, map[string]string{"site": "c"},
		map[string]string{"site": "d"}, map[string]string{}, map[string]string{})
	hb := func(k, v string) *api.UpdateInstruction {
		var hr api.HeartbeatResponse
		call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(k, "1.0")
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var d api.Deployment
	c(admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}}}, &d)

	// Every device checks in at once: exactly 3 get offers (the fleet
	// limit), never two from the same site.
	var offered sync.Map
	var n atomic.Int32
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if hb(k, "1.0") != nil {
				offered.Store(k, true)
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 3 {
		t.Fatalf("%d devices offered the update with a fleet limit of 3", n.Load())
	}
	sites := map[string]int{}
	for i, k := range keys {
		if _, ok := offered.Load(k); ok {
			site := []string{"a", "a", "b", "b", "c", "d", "", ""}[i]
			if sites[site]++; site != "" && sites[site] > 1 {
				t.Fatalf("two devices of site %s updating at once", site)
			}
		}
	}
	// The offered devices start; one finishes: one more slot opens.
	var first string
	for _, k := range keys {
		if _, ok := offered.Load(k); ok {
			if c(k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: api.UpdateDownloading}, nil) != 200 {
				t.Fatal("report")
			}
			first = k
		}
	}
	more := func() int {
		got := 0
		for _, k := range keys {
			if _, ok := offered.Load(k); ok {
				continue
			}
			if hb(k, "1.0") != nil {
				offered.Store(k, true)
				got++
			}
		}
		return got
	}
	if got := more(); got != 0 {
		t.Fatalf("%d more offered while the limit is full", got)
	}
	c(first, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: api.UpdateSucceeded}, nil)
	if got := more(); got != 1 {
		t.Fatalf("%d offered after one finished, want 1", got)
	}
	// An offer the device never starts stops holding its slot after a
	// while; one being installed keeps it however long it takes (until the
	// update timeout fails it).
	var list api.FreezeList
	c(admin, "GET", "/api/v1/freezes", nil, &list)
	if list.Limits.MaxConcurrent != 3 || list.Limits.PerLabel["site"] != 1 || list.Limits.InFlight != 3 {
		t.Fatalf("limits: %+v", list.Limits)
	}
	advance(offerHold + time.Minute)
	if got := more(); got != 1 {
		t.Fatalf("%d offered once an unstarted offer expired, want 1", got)
	}
}

func TestRolloutMaxConcurrent(t *testing.T) {
	_, ts := setup(t)
	c := func(token, method, path string, in, out any) int {
		t.Helper()
		return call(t, ts, token, method, path, in, out)
	}
	keys := enrollLabelled(t, c, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{})
	hb := func(k, v string) *api.UpdateInstruction {
		var hr api.HeartbeatResponse
		c(k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(k, "1.0")
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var e api.ErrorResponse
	if code := callAny(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxConcurrent: -1}}, &e); code != 400 {
		t.Fatalf("negative max_concurrent: %d", code)
	}
	var d api.Deployment
	c(admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxConcurrent: 2}}, &d)
	n := 0
	for _, k := range keys {
		if hb(k, "1.0") != nil {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d offered with max_concurrent 2", n)
	}
}
