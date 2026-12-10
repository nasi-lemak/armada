package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestDeviceKeyRotation(t *testing.T) {
	s, ts := setup(t)
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "kiosk", Info: api.DeviceInfo{OS: "linux"}}, &er)
	beat := func(key string) (int, api.HeartbeatResponse) {
		var resp api.HeartbeatResponse
		code := call(t, ts, key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, &resp)
		return code, resp
	}
	if code, resp := beat(er.DeviceKey); code != 200 || resp.NewDeviceKey != "" {
		t.Fatalf("before rotation: %d %q", code, resp.NewDeviceKey)
	}
	var kr api.KeyRotation
	if code := call(t, ts, admin, "POST", "/api/v1/devices/"+er.DeviceID+"/rotate-key", nil, &kr); code != 200 || !kr.Pending {
		t.Fatalf("rotate: %d %+v", code, kr)
	}
	// The next check-in gets a new key; the old one still works meanwhile.
	_, r1 := beat(er.DeviceKey)
	if !strings.HasPrefix(r1.NewDeviceKey, "dk_") {
		t.Fatalf("no new key: %+v", r1)
	}
	// The answer was lost: the device checks in with the old key again and
	// gets another; the first one is void.
	code, r2 := beat(er.DeviceKey)
	if code != 200 || r2.NewDeviceKey == "" || r2.NewDeviceKey == r1.NewDeviceKey {
		t.Fatalf("second issue: %d %+v", code, r2)
	}
	if code, _ := beat(r1.NewDeviceKey); code != 401 {
		t.Errorf("a superseded new key works: %d", code)
	}
	// Using the new key completes the rotation; the old key is dead.
	if code, resp := beat(r2.NewDeviceKey); code != 200 || resp.NewDeviceKey != "" {
		t.Fatalf("with the new key: %d %+v", code, resp)
	}
	if code, _ := beat(er.DeviceKey); code != 401 {
		t.Errorf("old key still works: %d", code)
	}
	var det struct {
		KeyRotation *api.KeyRotation `json:"key_rotation"`
	}
	call(t, ts, admin, "GET", "/api/v1/devices/"+er.DeviceID, nil, &det)
	if det.KeyRotation == nil || det.KeyRotation.Pending || det.KeyRotation.CompletedAt == nil || det.KeyRotation.RequestedBy != "admin token" {
		t.Errorf("device's rotation: %+v", det.KeyRotation)
	}
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=device.key_*", nil, &evs)
	if len(evs) != 2 {
		t.Errorf("events: %+v", evs)
	}

	// Automatic rotation by age.
	s.cfg.DeviceKeyMaxAge = 24 * time.Hour
	s.keyAgeTick(t.Context())
	if kr, _ := s.store.KeyRotation(t.Context(), er.DeviceID); kr.Pending {
		t.Fatal("a key rotated just now was rotated again")
	}
	s.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	s.keyAgeTick(t.Context())
	if kr, _ := s.store.KeyRotation(t.Context(), er.DeviceID); !kr.Pending || kr.RequestedBy != "key age" {
		t.Errorf("old key not rotated: %+v", kr)
	}

	// Support staff can't rotate keys.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "l1@vendor.com", Role: api.RoleSupport, Password: "support-password-1"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "l1@vendor.com", Password: "support-password-1"}, &lr)
	if code := call(t, ts, lr.Token, "POST", "/api/v1/devices/"+er.DeviceID+"/rotate-key", nil, nil); code != 403 {
		t.Errorf("support rotated a key: %d", code)
	}
}
