package server

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The authorization matrix runs every API route (from the route table, so
// new routes are covered without editing this test) against:
//   - no credentials: 401;
//   - each fleet-wide role below the route's least role: 403;
//   - a client account limited to customer=acme on fleet-only routes: 403;
//   - another customer's operator, with every ID acme owns put in the path:
//     never a success, and acme's things are unchanged afterwards;
//   - and every list that other customer can read must not mention acme.

// fillPath puts id in every ID-like parameter and harmless values elsewhere.
func fillPath(pattern, id string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	path = pathParam.ReplaceAllStringFunc(path, func(m string) string {
		switch m {
		case "{op}":
			return "pause"
		case "{version}":
			return "1"
		case "{target}", "{name}", "{package}", "{serial}":
			return "x"
		}
		return id
	})
	return method, path
}

// rawCall makes a request and returns the status and body.
func rawCall(t *testing.T, base, token, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, base+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAuthorizationMatrix(t *testing.T) {
	r := newPermRig(t)
	ts := r.ts
	var acmeName = "acme-1"

	acmeOp := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope})
	globexOp := r.user("it@globex.com", api.Grant{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	byRole := map[string]string{
		api.RoleViewer:   r.user("viewer@vendor.com", api.Grant{Role: api.RoleViewer}),
		api.RoleSupport:  r.user("support@vendor.com", api.Grant{Role: api.RoleSupport}),
		api.RoleOperator: r.user("operator@vendor.com", api.Grant{Role: api.RoleOperator}),
	}

	// Things acme's operator owns.
	owned := map[string]string{"device": r.acme}
	create := func(kind, path string, body any) {
		t.Helper()
		var out struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		}
		c, raw := rawCall(t, ts.URL, acmeOp, "POST", path, body)
		json.Unmarshal([]byte(raw), &out)
		if c >= 300 || out.ID == "" {
			t.Fatalf("acme creates %s: %d %s", kind, c, raw)
		}
		owned[kind] = out.ID
	}
	create("action", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "reboot"})
	create("channel", "/api/v1/channels", api.NotificationChannel{Name: "acme-pager", Type: "webhook", Webhook: &api.WebhookConfig{URL: "https://hooks.acme.example/alerts"}})
	create("alert-rule", "/api/v1/alert-rules", api.AlertRule{Name: "acme-offline", Enabled: true, Condition: api.ConditionDeviceOffline, OfflineMinutes: 10, Selector: acmeScope})
	create("maintenance", "/api/v1/maintenance", api.Maintenance{Name: "acme works", Selector: api.Selector{DeviceIDs: []string{r.acme}}, StartsAt: r.s.now(), EndsAt: ptr(r.s.now().Add(time.Hour))})
	create("schedule", "/api/v1/scheduled-actions", api.ScheduledAction{Name: "acme-nightly", Operation: "reboot", Selector: acmeScope, At: "03:00", Enabled: true})
	create("event-hook", "/api/v1/event-hooks", api.EventHook{Name: "acme-siem", URL: "https://siem.acme.example/in", Enabled: true})
	create("report-schedule", "/api/v1/report-schedules", api.ReportSchedule{Name: "acme-weekly", Period: "weekly", Recipients: []string{"boss@acme.example"}})
	create("cert-policy", "/api/v1/cert-policies", api.CertPolicy{Name: "acme-certs", RenewDays: 30, ReminderDays: 7, Selector: acmeScope})
	create("service-plan", "/api/v1/service-plans", api.ServicePlan{Name: "acme-cleaning", Every: 1, Unit: "months", Selector: acmeScope})
	var recs []api.ServiceRecord
	if c, raw := rawCall(t, ts.URL, acmeOp, "POST", "/api/v1/service-records", api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: owned["service-plan"]}); c != 201 || json.Unmarshal([]byte(raw), &recs) != nil {
		t.Fatalf("acme records a service: %d %s", c, raw)
	}
	owned["service-record"] = recs[0].ID
	one := 1
	create("bulk", "/api/v1/bulk", api.BulkRequest{Operation: api.BulkWake, Selector: api.Selector{DeviceIDs: []string{r.acme}}, Expect: &one})

	// What acme sees, to check nothing changed afterwards.
	acmeState := func() string {
		var sb strings.Builder
		for _, p := range []string{"/api/v1/devices/" + r.acme, "/api/v1/devices/" + r.acme + "/actions", "/api/v1/channels", "/api/v1/alert-rules",
			"/api/v1/maintenance", "/api/v1/scheduled-actions", "/api/v1/event-hooks", "/api/v1/report-schedules", "/api/v1/cert-policies", "/api/v1/bulk",
			"/api/v1/service-plans", "/api/v1/devices/" + r.acme + "/servicing"} {
			_, b := rawCall(t, ts.URL, acmeOp, "GET", p, nil)
			sb.WriteString(p + " " + regexp.MustCompile(`"(last_seen|updated_at|next_run_at|next_attempt_at)":"[^"]*"`).ReplaceAllString(b, "") + "\n")
		}
		return sb.String()
	}
	before := acmeState()

	ids := []string{}
	for _, id := range owned {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	leaks := append([]string{acmeName}, ids...)
	routes := slices.Clone(r.s.apiRoutes)
	for _, rt := range routes {
		var body any
		method, _ := fillPath(rt.pattern, "x")
		if method != "GET" && method != "DELETE" {
			body = map[string]any{}
		}
		// No credentials.
		_, p := fillPath(rt.pattern, "x")
		if c, _ := rawCall(t, ts.URL, "", method, p, body); c != 401 {
			t.Errorf("%s without credentials: %d, want 401", rt.pattern, c)
		}
		// Roles below the route's.
		for role, tok := range byRole {
			if api.RoleRank(role) < api.RoleRank(rt.minRole) {
				if c, b := rawCall(t, ts.URL, tok, method, p, body); c != 403 {
					t.Errorf("%s as %s: %d %s, want 403", rt.pattern, role, c, b)
				}
			}
		}
		// Client accounts never reach fleet-only routes.
		if !rt.clients {
			if c, b := rawCall(t, ts.URL, acmeOp, method, p, body); c != 403 {
				t.Errorf("%s as a client account: %d %s, want 403", rt.pattern, c, b)
			}
			continue
		}
		// Another customer: every acme ID, in every ID slot.
		if strings.Contains(rt.pattern, "{") {
			for _, id := range ids {
				_, p := fillPath(rt.pattern, id)
				if c, b := rawCall(t, ts.URL, globexOp, method, p, body); c < 400 {
					t.Errorf("globex %s %s (acme's %s): %d %s", method, p, id, c, truncate(b, 200))
				}
			}
			continue
		}
		// Lists globex can read don't mention acme.
		if method == "GET" {
			c, b := rawCall(t, ts.URL, globexOp, method, p, nil)
			for _, leak := range leaks {
				if c < 300 && strings.Contains(b, leak) {
					t.Errorf("globex GET %s mentions acme's %q", p, leak)
				}
			}
		}
	}
	if after := acmeState(); after != before {
		t.Errorf("acme's things changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if len(owned) < 10 {
		t.Fatalf("only %d acme things to try", len(owned))
	}
}

func ptr[T any](v T) *T { return &v }
