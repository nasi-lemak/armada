package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestActionExpiryThroughEngine(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux"}}, &er)
	path := "/api/v1/devices/" + er.DeviceID + "/actions"

	if c := call(t, ts, admin, "POST", path, api.CreateActionRequest{Type: api.ActionReboot, ExpiresInSeconds: -1}, nil); c != 400 {
		t.Fatalf("negative expiry: %d", c)
	}
	var short, long api.Action
	call(t, ts, admin, "POST", path, api.CreateActionRequest{Type: api.ActionReboot, ExpiresInSeconds: 60}, &short)
	call(t, ts, admin, "POST", path, api.CreateActionRequest{Type: api.ActionNetCheck}, &long)
	if short.ExpiresAt == nil || short.ExpiresAt.Sub(clock) != time.Minute || long.ExpiresAt == nil || long.ExpiresAt.Sub(clock) < 6*24*time.Hour {
		t.Fatalf("expiry: %v %v", short.ExpiresAt, long.ExpiresAt)
	}

	clock = clock.Add(2 * time.Minute)
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	var acts []api.Action
	call(t, ts, admin, "GET", path, nil, &acts)
	st := map[string]api.Action{}
	for _, a := range acts {
		st[a.ID] = a
	}
	if st[short.ID].Status != api.ActionExpired || st[long.ID].Status != api.ActionQueued {
		t.Fatalf("after expiry: %s %s", st[short.ID].Status, st[long.ID].Status)
	}
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=action.expired", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "reboot expired") {
		t.Fatalf("events: %+v", evs)
	}

	// The device checks in: only the live action is handed out, and an
	// agent may report an outcome it can't know as "unknown".
	var hr api.HeartbeatResponse
	call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Capabilities: []string{api.CapActionAck}, Info: api.DeviceInfo{OS: "linux"}}, &hr)
	if len(hr.Actions) != 1 || hr.Actions[0].ID != long.ID {
		t.Fatalf("handed out: %+v", hr.Actions)
	}
	if c := call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/actions/ack", api.ActionAckRequest{IDs: []string{long.ID}}, nil); c != 204 {
		t.Fatalf("ack: %d", c)
	}
	if c := call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/actions/"+long.ID+"/result", api.ActionResult{Status: api.ActionUnknown, Output: "interrupted"}, nil); c != 204 {
		t.Fatalf("unknown result: %d", c)
	}
	if c := call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/actions/"+long.ID+"/result", api.ActionResult{Status: "running"}, nil); c != 400 {
		t.Fatalf("agent set a non-final status: %d", c)
	}
}
