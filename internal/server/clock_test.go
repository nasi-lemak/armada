package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A device whose clock is two hours ahead: the times it reports are put
// right, and its clock shows up as a problem.
func TestDeviceClockIsOff(t *testing.T) {
	srv, ts := setup(t)
	dev := joined(t, ts, "till-1")
	now := time.Now().UTC()
	srv.now = func() time.Time { return now }
	if _, err := srv.store.DB().Exec(`UPDATE devices SET enrolled_at=?`, now.Add(-24*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	beat := func(off time.Duration, edit func(*api.HeartbeatRequest)) *api.Device {
		t.Helper()
		sent := now.Add(off)
		req := api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, SentAt: &sent, Health: []api.CheckResult{{Name: "memory", Kind: "memory", Status: api.HealthOK}}}
		if edit != nil {
			edit(&req)
		}
		var resp api.HeartbeatResponse
		if code := call(t, ts, dev.DeviceKey, "POST", "/api/v1/agent/heartbeat", req, &resp); code != 200 {
			t.Fatal(code)
		}
		if resp.ServerTime == nil || resp.ServerTime.Sub(now).Abs() > time.Second {
			t.Fatalf("server time: %v", resp.ServerTime)
		}
		d, err := srv.store.GetDevice(context.Background(), dev.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	clock := func(d *api.Device) api.CheckResult {
		for _, c := range d.Checks {
			if c.Name == "clock" {
				return c
			}
		}
		t.Fatal("no clock check")
		return api.CheckResult{}
	}
	if c := clock(beat(20*time.Second, nil)); c.Status != api.HealthOK {
		t.Errorf("20 s: %+v", c)
	}
	if c := clock(beat(-3*time.Minute, nil)); c.Status != api.HealthWarning || !strings.HasPrefix(c.Message, "3 min behind") {
		t.Errorf("-3 min: %+v", c)
	}
	// Cut off for ten minutes, with one reading taken halfway.
	now = now.Add(10 * time.Minute)
	const ahead = 2 * time.Hour
	since, at := now.Add(ahead-9*time.Minute), now.Add(ahead-5*time.Minute)
	v := 42.0
	d := beat(ahead, func(r *api.HeartbeatRequest) {
		r.Connectivity = &api.ConnectivityReport{Since: &since, FailedAttempts: 3, LastError: "no route"}
		r.Backlog = []api.BacklogSample{{At: at, Health: []api.CheckResult{{Name: "memory", Kind: "memory", Status: api.HealthOK, Value: &v}}}}
	})
	if c := clock(d); c.Status != api.HealthCritical || !strings.HasPrefix(c.Message, "2.0 h ahead of") {
		t.Errorf("+2 h: %+v", c)
	}
	outs, err := srv.store.ListOutages(context.Background(), now.Add(-time.Hour), now.Add(time.Second), dev.DeviceID)
	if err != nil || len(outs) != 1 || outs[0].Seconds != 9*60 {
		t.Errorf("outage: %v %+v", err, outs)
	}
	var n int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM samples WHERE value=42 AND ts BETWEEN ? AND ?`, now.Add(-5*time.Minute).Unix()-1, now.Add(-5*time.Minute).Unix()+1).Scan(&n); err != nil || n != 1 {
		t.Errorf("the reading taken while cut off: %d %v", n, err)
	}
}
