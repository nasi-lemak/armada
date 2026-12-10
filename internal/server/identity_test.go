package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestDeviceIdentityAlerts(t *testing.T) {
	e := setupAlerts(t)
	e.rule(t, api.AlertRule{Name: "Copied device", Condition: api.ConditionDeviceIdentity, NotifyResolved: true})
	beat := func(machine string, n *api.CheckInNumber) int {
		t.Helper()
		return call(t, e.ts, e.key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", MachineID: machine}, Number: n}, nil)
	}
	num := func(epoch, seq int64) *api.CheckInNumber { return &api.CheckInNumber{Epoch: epoch, Seq: seq} }
	identity := func() *api.IdentityAlert {
		t.Helper()
		var det struct{ Identity *api.IdentityAlert }
		call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID, nil, &det)
		return det.Identity
	}
	clear := func(in api.IdentityClearRequest) int {
		t.Helper()
		return call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/identity/clear", in, nil)
	}
	noRotate := false

	for _, n := range []*api.CheckInNumber{num(1, 1), num(1, 2), nil, num(2, 1), num(2, 2)} {
		if code := beat("m-1", n); code != 200 {
			t.Fatalf("heartbeat %+v: %d", n, code)
		}
	}
	// One check-in out of order (a slow request) isn't a copy; nor is one a
	// day later.
	beat("m-1", num(2, 1))
	e.clock = e.clock.Add(25 * time.Hour)
	beat("m-1", num(1, 9))
	e.tick(t)
	none(t, e.hook)
	if a := identity(); a != nil {
		t.Fatalf("identity alert after isolated out-of-order check-ins: %+v", a)
	}
	if code := clear(api.IdentityClearRequest{Reason: "nothing to clear", RotateKey: &noRotate}); code != 409 {
		t.Fatalf("clearing without an alert: %d", code)
	}

	// A second copy keeps numbering below the first.
	beat("m-1", num(2, 3))
	beat("m-1", num(1, 10))
	a := identity()
	if a == nil || !strings.Contains(a.Reason, "went back in sequence 2 times") {
		t.Fatalf("identity after two copies: %+v", a)
	}
	e.tick(t)
	if r := notification(t, next(t, e.hook)); r.Status != "firing" || !strings.Contains(r.Summary, "identity in question") {
		t.Fatalf("notification: %+v", r)
	}
	var events []api.Event
	call(t, e.ts, admin, "GET", "/api/v1/events?type=device.identity_suspect", nil, &events)
	if len(events) != 1 {
		t.Fatalf("events: %+v", events)
	}
	// Alert mode: the device keeps working, and the first reason is kept.
	if code := beat("m-2", num(2, 4)); code != 200 {
		t.Fatalf("heartbeat in alert mode: %d", code)
	}
	if b := identity(); b.Reason != a.Reason {
		t.Fatalf("reason changed: %q", b.Reason)
	}
	call(t, e.ts, admin, "GET", "/api/v1/events?type=device.identity_suspect", nil, &events)
	if len(events) != 1 {
		t.Fatalf("an event for each suspicious check-in: %d", len(events))
	}

	// Block mode refuses the device everywhere until an admin clears it.
	e.s.cfg.DeviceCloneAction = CloneBlock
	for _, path := range []string{"/api/v1/agent/heartbeat", "/api/v1/agent/whoami"} {
		method := map[bool]string{true: "POST", false: "GET"}[strings.HasSuffix(path, "heartbeat")]
		if code := call(t, e.ts, e.key, method, path, api.HeartbeatRequest{}, nil); code != 403 {
			t.Fatalf("%s while blocked: %d", path, code)
		}
	}
	if code := clear(api.IdentityClearRequest{Reason: "x"}); code != 400 {
		t.Fatalf("clear without a reason: %d", code)
	}
	if code := clear(api.IdentityClearRequest{Reason: "re-imaged kiosk, copy wiped", RotateKey: &noRotate}); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	// Numbering starts again, so the surviving copy's check-ins are fine
	// even though they are numbered below the ones before.
	for _, n := range []*api.CheckInNumber{num(1, 1), num(1, 2)} {
		if code := beat("m-2", n); code != 200 {
			t.Fatalf("heartbeat %+v after clearing: %d", n, code)
		}
	}
	e.tick(t)
	if r := notification(t, next(t, e.hook)); r.Status != "resolved" {
		t.Fatalf("after clearing: %+v", r)
	}

	// Two copies started in the same epoch (cloned while running) fall
	// behind each other's counters.
	beat("m-2", num(1, 10))
	beat("m-2", num(1, 3))
	if code := beat("m-2", num(1, 4)); code != 403 {
		t.Fatalf("copies within one epoch: %d", code)
	}
	if code := clear(api.IdentityClearRequest{Reason: "lab clone powered off", RotateKey: &noRotate}); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	if code := beat("m-2", num(1, 1)); code != 200 {
		t.Fatalf("heartbeat after clearing: %d", code)
	}

	// Other hardware with the same key: caught at once, and refused.
	if code := beat("m-3", num(1, 2)); code != 403 {
		t.Fatalf("heartbeat from other hardware while blocking: %d", code)
	}
	if a := identity(); a == nil || !strings.Contains(a.Reason, "machine ID m-3") {
		t.Fatalf("identity after a machine ID change: %+v", a)
	}
	// Clearing gives the device a new key by default.
	if code := clear(api.IdentityClearRequest{Reason: "motherboard replaced"}); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	var det struct {
		KeyRotation *api.KeyRotation `json:"key_rotation"`
	}
	call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID, nil, &det)
	if det.KeyRotation == nil || !det.KeyRotation.Pending {
		t.Fatalf("key rotation after clearing: %+v", det.KeyRotation)
	}
	call(t, e.ts, admin, "GET", "/api/v1/events?type=device.identity_cleared", nil, &events)
	if len(events) != 3 || !strings.Contains(events[0].Message, "gets a new key") {
		t.Fatalf("cleared events: %+v", events)
	}
}
