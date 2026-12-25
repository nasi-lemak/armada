package main

import (
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRecorderPercentiles(t *testing.T) {
	r := newRecorder()
	for i := 1; i <= 100; i++ {
		r.add("hb", time.Duration(i)*time.Millisecond, nil)
	}
	r.add("hb", 0, errors.New("boom"))
	l := r.summary(10 * time.Second)["hb"]
	if l.Count != 100 || l.Errors != 1 || l.P50ms != 50 || l.P95ms != 95 || l.P99ms != 99 || l.MaxMs != 100 || l.PerSec != 10 {
		t.Errorf("summary: %+v", l)
	}
}

// TestSmallRun runs the whole load test briefly against a real server.
func TestSmallRun(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the server")
	}
	bin := filepath.Join(t.TempDir(), "armada-server"+exeSuffix())
	c := exec.Command("go", "build", "-o", bin, "../../cmd/armada-server")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	engineInterval = 2 * time.Second // evaluate the rollout often: the run is short
	// The rollout has three stages of at least 10 seconds each, so it
	// needs more than 30 seconds.
	r, err := runSize(bin, 20, 50*time.Second, time.Second, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	hb := r.Requests["heartbeat"]
	if hb.Count < 20*40 || hb.Errors != 0 || r.ServerErrors != 0 {
		t.Errorf("heartbeats: %+v, server errors %d", hb, r.ServerErrors)
	}
	if r.RolloutDone != 20 || r.RolloutSeconds == 0 {
		t.Errorf("rollout reached %d/20 devices (%.0f s)", r.RolloutDone, r.RolloutSeconds)
	}
	// The server's CPU and memory are read from /proc, so only on Linux.
	if r.DBMB == 0 || runtime.GOOS == "linux" && r.PeakRSSMB == 0 {
		t.Errorf("no server measurements: %+v", r)
	}
}
