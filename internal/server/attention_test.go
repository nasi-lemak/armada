package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The overview's action list: what is broken, who it touches, what waits
// for approval and what to do next, most urgent first, and only what the
// caller may see.
func TestAttention(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) { c.RolloutApproval = "second-person" })
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	enroll := func(name, customer string) (string, string) {
		t.Helper()
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
		var er api.EnrollResponse
		if c := call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er); c != 200 {
			t.Fatalf("enroll %s: %d", name, c)
		}
		return er.DeviceID, er.DeviceKey
	}
	beat := func(key string, checks ...api.CheckResult) {
		t.Helper()
		if c := call(t, ts, key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Health: checks}, nil); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
	}
	_, acme1Key := enroll("acme-till-1", "acme")
	acme2, acme2Key := enroll("acme-till-2", "acme")
	_, g1 := enroll("globex-kiosk-1", "globex")
	_, g2 := enroll("globex-kiosk-2", "globex")
	for _, k := range []string{acme1Key, acme2Key, g1, g2} {
		beat(k)
	}
	get := func(tok string) api.Attention {
		t.Helper()
		var a api.Attention
		if c := call(t, ts, tok, "GET", "/api/v1/attention", nil, &a); c != 200 {
			t.Fatalf("attention: %d", c)
		}
		return a
	}
	byKind := func(a api.Attention) map[string][]api.AttentionItem {
		m := map[string][]api.AttentionItem{}
		for _, it := range a.Items {
			m[it.Kind] = append(m[it.Kind], it)
		}
		return m
	}

	// A healthy fleet: nothing to do.
	if a := get(admin); len(a.Items) != 0 || len(a.Customers) != 0 || a.CustomerLabel != "customer" {
		t.Fatalf("healthy fleet: %+v", a)
	}

	// Things go wrong: Globex's site goes dark, one Acme till overheats and
	// raises an alert, the other's identity is copied; a rollout waits for
	// approval and deployments are frozen.
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hook.Close()
	var ch api.NotificationChannel
	call(t, ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "ops", Type: "webhook", Webhook: &api.WebhookConfig{URL: hook.URL}}, &ch)
	if c := call(t, ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "Overheating", Enabled: true, Condition: api.ConditionHealth,
		MinSeverity: api.HealthCritical, Channels: []string{ch.ID}}, nil); c != 201 {
		t.Fatalf("rule: %d", c)
	}
	clock = clock.Add(2 * s.cfg.OfflineAfter)
	beat(acme1Key, api.CheckResult{Name: "temperature cpu", Kind: "temperature", Status: api.HealthCritical, Message: "97°C"})
	beat(acme2Key)
	if err := s.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.SetIdentityAlert(t.Context(), acme2, "check-in numbers went backwards", clock); err != nil {
		t.Fatal(err)
	}
	rel := upload(t, ts, "pos", "2.0.0")
	var dep api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{Name: "POS 2.0 everywhere", ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}}}, &dep)
	if dep.Status != api.DeploymentAwaitingApproval {
		t.Fatalf("deployment: %+v", dep)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "peak trading"}, nil); c != 201 {
		t.Fatalf("freeze: %d", c)
	}

	a := get(admin)
	k := byKind(a)
	// Most urgent first: every critical item before any warning, warnings before info.
	rank := map[string]int{api.AttentionCritical: 0, api.AttentionWarning: 1, api.AttentionInfo: 2}
	for i := 1; i < len(a.Items); i++ {
		if rank[a.Items[i-1].Severity] > rank[a.Items[i].Severity] {
			t.Fatalf("not most urgent first: %+v", a.Items)
		}
	}
	if it := k["identity"]; len(it) != 1 || it[0].Severity != api.AttentionCritical || it[0].Count != 1 ||
		!strings.Contains(it[0].Detail, "acme-till-2") || it[0].Link != "#/devices/"+acme2 || len(it[0].Customers) != 1 || it[0].Customers[0] != "acme" {
		t.Errorf("identity: %+v", it)
	}
	// Both Globex devices are offline: one site outage, not two faults.
	if it := k["offline"]; len(it) != 1 || it[0].Severity != api.AttentionCritical || it[0].Count != 2 ||
		!strings.Contains(it[0].Detail, "Every device of globex") || !strings.Contains(it[0].Action, "site") {
		t.Errorf("offline: %+v", it)
	}
	// The overheating till has an alert: it is listed once, as that, with
	// when it began and where its runbook is.
	if it := k["health"]; len(it) != 0 {
		t.Errorf("health repeats what an alert says: %+v", it)
	}
	if it := k["alerts"]; len(it) != 1 || it[0].Severity != api.AttentionCritical || it[0].Count != 1 || it[0].Customers[0] != "acme" ||
		!strings.Contains(it[0].Action, "Acknowledge") || !strings.Contains(it[0].Title, "acme-till-1") || it[0].Since == nil ||
		it[0].RunbookURL != "/#/runbooks/health" {
		t.Errorf("alerts: %+v", it)
	}
	if it := k["approval"]; len(it) != 1 || it[0].Severity != api.AttentionWarning || it[0].Link != "#/deployments/"+dep.ID ||
		!strings.Contains(it[0].Detail, "POS 2.0 everywhere") || !strings.Contains(it[0].Action, "other than its creator") {
		t.Errorf("approval: %+v", it)
	}
	if it := k["freeze"]; len(it) != 1 || it[0].Severity != api.AttentionInfo || !strings.Contains(it[0].Detail, "every device (peak trading)") {
		t.Errorf("freeze: %+v", it)
	}
	for _, it := range a.Items {
		if it.Action == "" || it.Title == "" {
			t.Errorf("item without a title or next step: %+v", it)
		}
	}
	// Customers, most affected first: Acme (critical health, an alert, a
	// copied identity) before Globex (two offline).
	if len(a.Customers) != 2 || a.Customers[0].Customer != "acme" || a.Customers[0].Identity != 1 || a.Customers[0].HealthCritical != 1 ||
		a.Customers[0].Alerts != 1 || a.Customers[1].Customer != "globex" || a.Customers[1].Offline != 2 || a.Customers[1].Devices != 2 {
		t.Errorf("customers: %+v", a.Customers)
	}

	// An Acme client account sees Acme's problems only: nothing about
	// Globex, rollouts or freezes.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Password: "attention-pass-1",
		Grants: []api.Grant{{Role: api.RoleOperator, Scope: acmeScope}}}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "attention-pass-1"}, &lr)
	ca := get(lr.Token)
	raw, _ := json.Marshal(ca)
	if strings.Contains(string(raw), "globex") || strings.Contains(string(raw), "POS 2.0") || strings.Contains(string(raw), "peak trading") {
		t.Errorf("client account sees other customers or fleet matters: %s", raw)
	}
	ck := byKind(ca)
	if len(ck["identity"]) != 1 || len(ck["health"]) != 0 || len(ck["alerts"]) != 1 || len(ck["offline"]) != 0 || len(ck["approval"]) != 0 || len(ck["freeze"]) != 0 {
		t.Errorf("client account items: %+v", ca.Items)
	}
	if len(ca.Customers) != 1 || ca.Customers[0].Customer != "acme" {
		t.Errorf("client account customers: %+v", ca.Customers)
	}

	// Once things recover, the list empties again.
	clock = clock.Add(time.Minute)
	for _, key := range []string{acme2Key, g1, g2} {
		beat(key)
	}
	beat(acme1Key, api.CheckResult{Name: "temperature cpu", Kind: "temperature", Status: api.HealthOK, Message: "61°C"})
	if err := s.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.store.ClearIdentityAlert(t.Context(), acme2)
	k = byKind(get(admin))
	for _, kind := range []string{"identity", "offline", "health", "alerts"} {
		if len(k[kind]) != 0 {
			t.Errorf("%s after recovery: %+v", kind, k[kind])
		}
	}
	if len(k["approval"]) != 1 || len(k["freeze"]) != 1 {
		t.Errorf("approval and freeze should remain: %+v", k)
	}
}
