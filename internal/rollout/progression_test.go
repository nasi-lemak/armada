package rollout

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func gated(stages ...int) *api.Deployment {
	return &api.Deployment{ID: "dep_1", Version: "2.0", Status: api.DeploymentRunning,
		Strategy: api.Strategy{Stages: stages, StageDurationSeconds: 60, AutoAdvance: true, MaxFailureRate: 0.2, MinSamples: 5}}
}

func verified(n int) api.CohortStats { return api.CohortStats{Size: n, Verified: n} }

// The failure-rate pause, acknowledged failures and the final stage behave
// as before.
func TestEvaluateFailureRate(t *testing.T) {
	d := gated(10, 100)
	d.Stats = api.DeploymentStats{Succeeded: 2, Failed: 2}
	if ev := Evaluate(d, 10, verified(2)); ev.Pause || ev.Advance {
		t.Fatalf("too few samples / too early: %+v", ev)
	}
	d.Stats = api.DeploymentStats{Succeeded: 3, Failed: 2}
	if ev := Evaluate(d, 10, verified(3)); !ev.Pause {
		t.Fatalf("40%% failure should pause: %+v", ev)
	}
	d.AcknowledgedFailures = 2
	if ev := Evaluate(d, 10, verified(3)); ev.Pause {
		t.Fatalf("acknowledged failures should not pause: %+v", ev)
	}
	d.Stats = api.DeploymentStats{Succeeded: 10}
	if ev := Evaluate(d, 61, verified(10)); !ev.Advance {
		t.Fatalf("should advance after soak with verified successes: %+v", ev)
	}
	d.StageIndex = 1
	if ev := Evaluate(d, 1000, verified(10)); ev.Advance || ev.Blocked != "" {
		t.Fatalf("should not advance past last stage: %+v", ev)
	}
}

// Regression: soak time alone used to advance a stage, so a canary in which
// nobody updated promoted the release to the next stage.
func TestEvaluateNeverAdvancesOnTimeAlone(t *testing.T) {
	d := gated(5, 25, 100)
	for name, c := range map[string]api.CohortStats{
		"empty stage":         {},
		"all offline":         {Size: 3, Offline: 3},
		"all waiting":         {Size: 2, Waiting: 2},
		"all excluded":        {Size: 2, Excluded: 2},
		"only already there":  {Size: 2, AlreadyCurrent: 2},
		"installing":          {Size: 1, Installing: 1},
		"observing":           {Size: 1, Observing: 1},
		"went offline":        {Size: 1, Unknown: 1},
		"one failed, none ok": {Size: 1, Failed: 1},
	} {
		ev := Evaluate(d, 1<<40, c)
		if ev.Advance {
			t.Errorf("%s: advanced with no verified success: %+v", name, ev)
		}
		if ev.Blocked == "" && !ev.Pause {
			t.Errorf("%s: soak time is up, expected a blocked reason: %+v", name, ev)
		}
	}
	if ev := Evaluate(d, 1<<40, api.CohortStats{}); !strings.HasPrefix(ev.Blocked, "cohort:") {
		t.Errorf("empty stage should be blocked by the cohort gate, got %q", ev.Blocked)
	}
}

func TestEvaluateSoakStillRequired(t *testing.T) {
	d := gated(10, 100)
	if ev := Evaluate(d, 59, verified(5)); ev.Advance || ev.Blocked != "" {
		t.Fatalf("advanced or blocked before the soak time: %+v", ev)
	}
	d.Strategy.AutoAdvance = false
	if ev := Evaluate(d, 1000, verified(5)); ev.Advance || ev.Blocked != "" {
		t.Fatalf("advanced without auto-advance: %+v", ev)
	}
}

func TestGates(t *testing.T) {
	d := gated(10, 50, 100)
	d.Strategy.MinSuccesses = 3
	d.Strategy.MinCompletionPercent = 80
	d.Strategy.MaxUnresolvedPercent = 20
	c := api.CohortStats{Size: 10, Verified: 3, Failed: 1, Installing: 1, Waiting: 5}
	failed := map[string]bool{}
	for _, g := range FailedGates(Gates(d, c, 1000, false)) {
		failed[g.Gate] = true
	}
	// completion 4/10 < 80%; unresolved 1 of 5 offered = 20% is within the limit.
	if !failed["completion"] || failed["successes"] || failed["unresolved"] || failed["soak"] || failed["cohort"] {
		t.Fatalf("failed gates %v", failed)
	}
	c.Installing = 2 // 2 of 6 offered = 33% > 20%
	if fg := FailedGates(Gates(d, c, 1000, false)); len(fg) != 2 || fg[1].Gate != "unresolved" {
		t.Fatalf("expected completion and unresolved to fail: %+v", fg)
	}
	// Manual advances skip the soak gate only.
	for _, g := range Gates(d, verified(10), 0, true) {
		if g.Gate == "soak" {
			t.Fatal("manual gates include soak")
		}
		if !g.OK {
			t.Fatalf("gate %s failed with full evidence: %s", g.Gate, g.Detail)
		}
	}
	if fg := FailedGates(Gates(d, api.CohortStats{}, 0, true)); len(fg) == 0 {
		t.Fatal("manual advance of an empty stage passed every gate")
	}
}

func TestEvaluateUnresolvedDefaultWaitsForEveryone(t *testing.T) {
	d := gated(10, 100)
	ev := Evaluate(d, 1000, api.CohortStats{Size: 3, Verified: 2, AwaitingReboot: 1})
	if ev.Advance || !strings.HasPrefix(ev.Blocked, "unresolved:") {
		t.Fatalf("advanced while a device was still rebooting into the update: %+v", ev)
	}
}

func TestEvaluateRollbackAndOfflinePause(t *testing.T) {
	d := gated(10, 100)
	d.Strategy.MaxFailureRate = 1 // only the new limits apply
	d.Strategy.MinSamples = 2
	r := 0.25
	d.Strategy.MaxRollbackRate = &r
	if ev := Evaluate(d, 0, api.CohortStats{Size: 4, Verified: 2, RolledBack: 2}); !ev.Pause || !strings.Contains(ev.Reason, "rollback") {
		t.Fatalf("expected rollback pause: %+v", ev)
	}
	d.Strategy.MaxRollbackRate = nil
	o := 0.1
	d.Strategy.MaxOfflineRate = &o
	ev := Evaluate(d, 0, api.CohortStats{Size: 4, Verified: 3, Unknown: 1, OfflineAfterUpdate: 1})
	if !ev.Pause || !strings.Contains(ev.Reason, "offline") {
		t.Fatalf("expected offline pause: %+v", ev)
	}
}

func TestTally(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	d := gated(10, 100)
	d.Strategy.ObserveSeconds = 600
	prog := func(status, msg string, at time.Time) *api.DeviceUpdate {
		return &api.DeviceUpdate{Status: status, Message: msg, UpdatedAt: at}
	}
	devs := []CohortDevice{
		{InStage: false}, // not in the cohort
		{InStage: true, Unfit: true},
		{InStage: true, Installed: "2.0", Online: true},
		{InStage: true, Online: true},
		{InStage: true},
		{InStage: true, Online: true, Progress: prog(api.UpdatePending, "", now)},
		{InStage: true, Online: true, Progress: prog(api.UpdateDownloading, "", now)},
		{InStage: true, Online: true, Progress: prog(api.UpdateInstalling, "", now)},
		{InStage: true, Progress: prog(api.UpdateInstalling, "rebooting to activate 2.0", now)},
		{InStage: true, Progress: prog(api.UpdateInstalling, "", now)},                                                       // offline mid-install
		{InStage: true, Online: true, LastSeen: now, Progress: prog(api.UpdateSucceeded, "", now.Add(-time.Minute))},         // observing
		{InStage: true, Online: true, LastSeen: now, Progress: prog(api.UpdateSucceeded, "", now.Add(-time.Hour))},           // verified
		{InStage: false, LastSeen: now.Add(-50 * time.Minute), Progress: prog(api.UpdateSucceeded, "", now.Add(-time.Hour))}, // verified, then went quiet
		{InStage: true, Progress: prog(api.UpdateFailed, "", now)},
		{InStage: true, Progress: prog(api.UpdateRolledBack, "", now)},
	}
	got := Tally(d, devs, now)
	want := api.CohortStats{Size: 14, Excluded: 1, AlreadyCurrent: 1, Waiting: 1, Offline: 1, Pending: 1, Downloading: 1,
		Installing: 1, AwaitingReboot: 1, Observing: 1, Verified: 2, Failed: 1, RolledBack: 1, Unknown: 1, OfflineAfterUpdate: 3}
	if got != want {
		t.Fatalf("tally\n got %+v\nwant %+v", got, want)
	}
	sum := got.Excluded + got.AlreadyCurrent + got.Waiting + got.Offline + got.Reached()
	if sum != got.Size {
		t.Fatalf("buckets add up to %d, size %d", sum, got.Size)
	}
	d.Strategy.ObserveSeconds = 0
	if c := Tally(d, devs[10:11], now); c.Verified != 1 {
		t.Fatalf("without an observation period a success is verified at once: %+v", c)
	}
}

func TestStageCutoffSmallFleet(t *testing.T) {
	d := gated(5, 100)
	// Find a bucket layout where no device falls under 5%.
	buckets := []int{40, 12, 77}
	if c := StageCutoff(d, buckets); c != 13 {
		t.Fatalf("cutoff %d, want 13 (just past the lowest bucket)", c)
	}
	d.Strategy.MinStageDevices = 2
	if c := StageCutoff(d, buckets); c != 41 {
		t.Fatalf("cutoff %d, want 41", c)
	}
	d.Strategy.MinStageDevices = 10 // more than exist: everyone
	if c := StageCutoff(d, buckets); c != 78 {
		t.Fatalf("cutoff %d, want 78", c)
	}
	if c := StageCutoff(d, []int{1, 3}); c != 5 {
		t.Fatalf("cutoff %d: a stage that already has enough devices keeps its percentage", c)
	}
	d.StageIndex = 1
	if c := StageCutoff(d, buckets); c != 100 {
		t.Fatalf("final stage cutoff %d", c)
	}
	// InStage honours the widened cutoff.
	d.StageIndex = 0
	d.Strategy.MinStageDevices = 1
	var ids []string
	var bs []int
	for i := 0; len(ids) < 3; i++ {
		id := fmt.Sprintf("dev_%d", i)
		if b := Bucket(d.ID, id); b >= 5 {
			ids, bs = append(ids, id), append(bs, b)
		}
	}
	d.StageCutoff = StageCutoff(d, bs)
	in := 0
	for _, id := range ids {
		if InStage(d, id) {
			in++
		}
	}
	if in != 1 {
		t.Fatalf("%d of 3 devices in the widened canary, want exactly 1", in)
	}
}

func TestValidateStrategyGates(t *testing.T) {
	bad := 1.5
	for _, s := range []api.Strategy{
		{MinSuccesses: -1}, {MinCompletionPercent: 101}, {MaxUnresolvedPercent: -1},
		{ObserveSeconds: -5}, {MinStageDevices: -1}, {MaxRollbackRate: &bad}, {MaxOfflineRate: &bad},
	} {
		if err := ValidateStrategy(&s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

// Devices that took the release and vanished hold the stage back, though
// each of them reported success.
func TestContactGate(t *testing.T) {
	d := &api.Deployment{Strategy: api.Strategy{Stages: []int{10, 100}, AutoAdvance: true, StageDurationSeconds: 60, MaxFailureRate: 0.2}}
	limit := 0.6
	for _, c := range []struct {
		verified, offline int
		limit             *float64
		advance           bool
	}{
		{1, 0, nil, true}, {1, 1, nil, false}, {2, 1, nil, false}, {3, 1, nil, true}, {4, 4, nil, false},
		{4, 2, &limit, true}, {4, 3, &limit, false},
	} {
		d.Strategy.MaxOfflineRate = c.limit
		ev := Evaluate(d, 3600, api.CohortStats{Size: 4, Verified: c.verified, OfflineAfterUpdate: c.offline})
		if ev.Advance != c.advance {
			t.Errorf("%d updated, %d of them offline: %+v", c.verified, c.offline, ev)
		}
		if !c.advance && c.limit == nil && !strings.HasPrefix(ev.Blocked, "contact: ") {
			t.Errorf("blocked: %q", ev.Blocked)
		}
	}
}
