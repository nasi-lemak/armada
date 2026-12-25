package server

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A server restart in the middle of a rollout stage neither advances it nor
// loses what the stage has shown: the same devices are in the canary, their
// progress is kept, and the stage advances once the evidence is in, as it
// would have without the restart.
func TestRestartMidStage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{admin}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := time.Now().UTC()
	start := func() (*Server, *httptest.Server) {
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return clock }
		return s, httptest.NewServer(s.Handler())
	}
	s, ts := start()
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var keys []string
	for range 6 {
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
		keys = append(keys, er.DeviceKey)
	}
	hb := func(ts *httptest.Server, k, v string) *api.UpdateInstruction {
		t.Helper()
		var hr api.HeartbeatResponse
		call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(ts, k, "1.0")
	}
	rel := upload(t, ts, "app", "2.0.0")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{1, 100}, StageDurationSeconds: 600, AutoAdvance: true, MinStageDevices: 2, ObserveSeconds: 300}}, &d)
	canary := map[string]bool{}
	for _, k := range keys {
		if hb(ts, k, "1.0") != nil {
			canary[k] = true
		}
	}
	// At least 2 (devices can share a bucket), never everyone.
	if len(canary) < 2 || len(canary) == len(keys) {
		t.Fatalf("canary of %d", len(canary))
	}
	// One canary device installs; the others are mid-install.
	var done string
	var installing []string
	for k := range canary {
		if done == "" {
			done = k
		} else {
			installing = append(installing, k)
		}
	}
	hb(ts, done, "2.0.0")
	for _, k := range installing {
		call(t, ts, k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: api.UpdateInstalling}, nil)
	}
	clock = clock.Add(2 * time.Minute)
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := s.store.GetDeployment(context.Background(), d.ID)
	beforeUps, _ := s.store.ListDeviceUpdates(context.Background(), d.ID, "")

	// Restart.
	ts.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	s, ts = start()
	defer func() { ts.Close(); s.Close() }()
	ctx := context.Background()
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := s.store.GetDeployment(ctx, d.ID)
	if after.StageIndex != before.StageIndex || after.Status != api.DeploymentRunning || !after.StageStartedAt.Equal(before.StageStartedAt) {
		t.Fatalf("restart changed the stage: %+v → %+v", before, after)
	}
	afterUps, _ := s.store.ListDeviceUpdates(ctx, d.ID, "")
	if len(afterUps) != len(beforeUps) {
		t.Fatalf("%d device updates before the restart, %d after", len(beforeUps), len(afterUps))
	}
	for i := range beforeUps {
		if afterUps[i].DeviceID != beforeUps[i].DeviceID || afterUps[i].Status != beforeUps[i].Status {
			t.Fatalf("progress changed across the restart: %+v → %+v", beforeUps[i], afterUps[i])
		}
	}
	// The same canary: devices outside it still aren't offered the update,
	// the one mid-install is still offered it.
	for _, k := range keys {
		u := hb(ts, k, map[bool]string{true: "2.0.0", false: "1.0"}[k == done])
		switch {
		case canary[k] && k != done && u == nil:
			t.Fatal("the device mid-install lost its update in the restart")
		case !canary[k] && u != nil:
			t.Fatal("a device outside the canary was offered the update after the restart")
		}
	}
	// The soak time passes; the others finish; the success is
	// verified: the stage advances on the restarted server.
	for _, k := range installing {
		call(t, ts, k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: api.UpdateSucceeded}, nil)
	}
	clock = clock.Add(10 * time.Minute)
	for k := range canary {
		hb(ts, k, "2.0.0")
	}
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.store.GetDeployment(ctx, d.ID); got.StageIndex != 1 {
		t.Fatalf("not advanced after the restart with the evidence in: stage %d %q", got.StageIndex, got.StatusReason)
	}
}
