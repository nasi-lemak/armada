package server

import (
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestSelfHealingRules(t *testing.T) {
	_, ts := setup(t)
	for name, bad := range map[string]api.SelfHealingRule{
		"no check":         {Name: "x", Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "myapp"}},
		"odd service":      {Name: "x", Check: "service myapp", Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "myapp; reboot"}},
		"no command":       {Name: "x", Check: "disk /", Fix: api.SelfHealingAct{Type: api.FixCommand}},
		"unknown fix":      {Name: "x", Check: "disk /", Fix: api.SelfHealingAct{Type: "reboot"}},
		"too many retries": {Name: "x", Check: "disk /", Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "a"}, MaxAttempts: 100},
		"bad severity":     {Name: "x", Check: "disk /", MinStatus: "ok", Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "a"}},
	} {
		if code := call(t, ts, admin, "POST", "/api/v1/self-healing", bad, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	var rule api.SelfHealingRule
	if code := call(t, ts, admin, "POST", "/api/v1/self-healing", api.SelfHealingRule{Name: "restart kiosk", Enabled: true, Check: "service kiosk*",
		Selector: api.Selector{Labels: map[string]string{"customer": "acme"}},
		Fix:      api.SelfHealingAct{Type: api.FixRestartService, Service: "kiosk.service"}}, &rule); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if rule.MinStatus != api.HealthCritical || rule.MaxAttempts != 3 || rule.CooldownMinutes != 10 {
		t.Errorf("defaults: %+v", rule)
	}

	// Devices the rule covers get it in their check-in answer.
	enroll := func(customer string) api.EnrollResponse {
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: customer + "-kiosk", Info: api.DeviceInfo{OS: "linux"}}, &er)
		return er
	}
	acme, globex := enroll("acme"), enroll("globex")
	var resp api.HeartbeatResponse
	call(t, ts, acme.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, &resp)
	if len(resp.SelfHealing) != 1 || resp.SelfHealing[0].Fix.Service != "kiosk.service" || resp.SelfHealing[0].Check != "service kiosk*" {
		t.Fatalf("acme gets %+v", resp.SelfHealing)
	}
	resp = api.HeartbeatResponse{}
	call(t, ts, globex.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, &resp)
	if len(resp.SelfHealing) != 0 {
		t.Errorf("globex gets %+v", resp.SelfHealing)
	}

	// What the device reports lands in its timeline and the activity log.
	now := time.Now().UTC()
	call(t, ts, acme.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, SelfHealing: []api.SelfHealingReport{
		{Rule: "restart kiosk", Check: "service kiosk", At: now, Result: "fixed", Message: "restart kiosk.service"},
		{Rule: "restart kiosk", Check: "service kiosk", At: now, Result: "bogus"},
	}}, nil)
	var tl api.Timeline
	call(t, ts, admin, "GET", "/api/v1/devices/"+acme.DeviceID+"/timeline?kinds=self-healing", nil, &tl)
	if len(tl.Entries) != 1 || !strings.Contains(tl.Entries[0].Title, `self-healing fixed "service kiosk"`) {
		t.Errorf("timeline: %+v", tl.Entries)
	}

	// Client accounts don't manage fleet-wide fixes.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Role: api.RoleOperator,
		Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}, Password: "acme-password-1"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "acme-password-1"}, &lr)
	if code := call(t, ts, lr.Token, "GET", "/api/v1/self-healing", nil, nil); code != 403 {
		t.Errorf("client lists rules: %d", code)
	}
	if code := call(t, ts, admin, "DELETE", "/api/v1/self-healing/"+rule.ID, nil, nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
}
