package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// incidentRig is a fleet of devices with alerts put in directly, on a clock
// the test sets.
type incidentRig struct {
	s    *Server
	ts   *httptest.Server
	mu   sync.Mutex // deliveries in the background read the clock
	at   time.Time
	ids  map[string]string
	keys map[string]string
}

func (r *incidentRig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.at
}

func (r *incidentRig) set(t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = t
}

func (r *incidentRig) pass(d time.Duration) { r.set(r.clock().Add(d)) }

func newIncidentRig(t *testing.T) *incidentRig {
	s, ts := setup(t)
	r := &incidentRig{s: s, ts: ts, at: time.Now().UTC().Truncate(time.Millisecond), ids: map[string]string{}, keys: map[string]string{}}
	s.now = r.clock
	return r
}

func (r *incidentRig) enroll(t *testing.T, labels map[string]string, pkgs map[string]string, names ...string) {
	t.Helper()
	var tok api.EnrollmentToken
	call(t, r.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: labels}, &tok)
	info := api.DeviceInfo{OS: "linux", Arch: "amd64"}
	for _, n := range names {
		var en api.EnrollResponse
		if c := call(t, r.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: n, Info: info}, &en); c/100 != 2 {
			t.Fatalf("enroll: %d", c)
		}
		call(t, r.ts, en.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: info, Packages: pkgs}, nil)
		r.ids[n], r.keys[n] = en.DeviceID, en.DeviceKey
	}
}

func (r *incidentRig) alert(t *testing.T, a api.Alert, device string) {
	t.Helper()
	a.DeviceName, a.DeviceID, a.Count = device, r.ids[device], 1
	a.UpdatedAt = a.StartedAt
	a.Status, a.Severity = api.AlertFiring, api.HealthCritical
	if a.ResolvedAt != nil {
		a.Status = api.AlertResolved
	}
	if a.Key == "" {
		a.Key = a.RuleID + "/" + a.DeviceID
	}
	if err := r.s.store.PutAlert(t.Context(), &a); err != nil {
		t.Fatal(err)
	}
}

func (r *incidentRig) login(t *testing.T, email string, g api.Grant) string {
	t.Helper()
	if c := call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: email, Password: "a-long-password", Grants: []api.Grant{g}}, nil); c != 201 {
		t.Fatalf("user: %d", c)
	}
	var lr api.LoginResponse
	call(t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "a-long-password"}, &lr)
	return lr.Token
}

func (r *incidentRig) incident(t *testing.T, token, id string) api.IncidentDetail {
	t.Helper()
	var d api.IncidentDetail
	if c := call(t, r.ts, token, "GET", "/api/v1/incidents/"+id, nil, &d); c != 200 {
		t.Fatalf("incident %s: %d", id, c)
	}
	return d
}

// A site outage's page: found by any of its alerts, resolved ones included;
// kept apart from an earlier outage of the same site; with what the devices
// share and what changed on them in the day before.
func TestIncidentPage(t *testing.T) {
	r := newIncidentRig(t)
	r.enroll(t, map[string]string{"customer": "acme", "site": "sg"}, map[string]string{"pos": "2.0.0"}, "a1", "a2", "a3")
	r.enroll(t, map[string]string{"customer": "acme", "site": "kl"}, map[string]string{"pos": "1.0.0"}, "a4", "a5")
	r.enroll(t, map[string]string{"customer": "globex", "site": "xx"}, map[string]string{"pos": "1.0.0"}, "g1", "g2")

	r.pass(72 * time.Hour)
	start := r.clock()
	for _, ago := range []time.Duration{30 * time.Hour, 2 * time.Hour} {
		r.set(start.Add(-ago))
		for _, n := range []string{"a1", "a2"} {
			r.s.logEvent(t.Context(), "config.applied", r.ids[n], "", fmt.Sprintf("%s: configuration \"tills\" version %d applied", n, int(ago.Hours())))
		}
		r.s.logEvent(t.Context(), "config.applied", r.ids["g1"], "", "g1: configuration \"globex\" applied")
	}
	r.s.logEvent(t.Context(), "rollouts.frozen", "", "", "rollouts frozen: stocktake")
	r.s.logEvent(t.Context(), "deployment.started", "", "dep_elsewhere", "deployment \"Globex\" started")
	r.s.logEvent(t.Context(), "alert.acknowledged", r.ids["a1"], "", "a symptom, not a change")
	r.set(start)

	min := func(n int) time.Time { return start.Add(time.Duration(n) * time.Minute) }
	at := func(n int) *time.Time { v := min(n); return &v }
	site := api.Alert{RuleID: "rul_site", RuleName: "Site down", Condition: api.ConditionSiteOutage, Key: "rul_site/site=sg"}
	off := api.Alert{RuleID: "rul_off", RuleName: "Offline", Condition: api.ConditionDeviceOffline, GroupedUnder: site.Key}
	put := func(a api.Alert, id, dev string, from int, to *time.Time) {
		a.ID, a.StartedAt, a.ResolvedAt = id, min(from), to
		a.Summary = dev + ": offline"
		r.alert(t, a, dev)
	}
	// Yesterday evening's outage of the same site, then this one.
	put(site, "alr_old", "", -600, at(-500))
	put(off, "alr_old1", "a1", -602, at(-500))
	put(site, "alr_site", "", 0, nil)
	put(off, "alr_1", "a1", -2, nil)
	put(off, "alr_2", "a2", 0, at(10))
	put(off, "alr_3", "a3", 5, nil)
	// Another device of the same rule, on its own.
	other := off
	other.GroupedUnder = ""
	put(other, "alr_g1", "g1", 0, nil)
	r.set(min(20))

	for _, id := range []string{"alr_site", "alr_1", "alr_2"} {
		d := r.incident(t, admin, id)
		if d.RootAlertID != "alr_site" || d.Alerts != 4 || d.Firing != 3 || d.ResolvedAt != nil || len(d.Affected) != 3 || d.AlertList[0].ID != "alr_site" ||
			!slices.Equal(d.Customers, []string{"acme"}) || !d.StartedAt.Equal(min(-2)) {
			t.Fatalf("%s: %+v", id, d)
		}
		for _, a := range d.Affected {
			if a.Recovered != (a.Name == "a2") {
				t.Fatalf("recovered: %+v", d.Affected)
			}
		}
	}
	d := r.incident(t, admin, "alr_1")
	if d.Compared != 4 || len(d.Common) < 2 || d.Common[0].Affected != 3 || d.Common[0].Others != 0 {
		t.Fatalf("in common: %+v of %d", d.Common, d.Compared)
	}
	for _, c := range d.Common {
		if c.Kind == "platform" {
			t.Fatalf("every device has the platform; it tells nothing: %+v", d.Common)
		}
	}
	if !slices.ContainsFunc(d.Common, func(c api.CommonTrait) bool { return c.Name == "pos" && c.Value == "2.0.0" }) {
		t.Fatalf("the version only they have is missing: %+v", d.Common)
	}
	var changes []string
	for _, c := range d.Before {
		changes = append(changes, fmt.Sprintf("%s %d %s", c.Type, c.Devices, c.Title))
	}
	if want := []string{`config.applied 2 configuration "tills" version 2 applied`, "rollouts.frozen 0 rollouts frozen: stocktake"}; !slices.Equal(changes, want) {
		t.Fatalf("before: %q", changes)
	}

	// The earlier outage is another incident, and over.
	d = r.incident(t, admin, "alr_old1")
	if d.Alerts != 2 || d.Firing != 0 || d.ResolvedAt == nil || !d.ResolvedAt.Equal(min(-500)) || len(d.Affected) != 1 || !d.Affected[0].Recovered {
		t.Fatalf("earlier outage: %+v", d)
	}
	if c := call(t, r.ts, admin, "GET", "/api/v1/incidents/alr_none", nil, nil); c != 404 {
		t.Fatalf("missing: %d", c)
	}
	// The device's timeline and the attention list lead here.
	var att api.Attention
	call(t, r.ts, admin, "GET", "/api/v1/attention", nil, &att)
	if !slices.ContainsFunc(att.Items, func(i api.AttentionItem) bool { return i.Link == "#/incidents/alr_site" }) {
		t.Fatalf("attention: %+v", att.Items)
	}

	// The customer sees its own devices' part, not another customer's
	// incident nor what staff changed fleet-wide.
	acme := r.login(t, "it@acme.example", api.Grant{Role: api.RoleSupport, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}})
	d = r.incident(t, acme, "alr_1")
	if len(d.Affected) != 3 || d.Summary != "3 devices at site=sg: not checking in" || d.CanShare || d.Compared != 2 || len(d.Before) != 1 || d.Before[0].Devices != 2 {
		t.Fatalf("customer's view: %+v", d)
	}
	if c := call(t, r.ts, acme, "GET", "/api/v1/incidents/alr_g1", nil, nil); c != 404 {
		t.Fatalf("another customer's incident: %d", c)
	}
}

// Notes: support and above write them; staff's are internal unless shared;
// a customer's account can't write on another customer's incident.
func TestIncidentNotes(t *testing.T) {
	r := newIncidentRig(t)
	r.enroll(t, map[string]string{"customer": "acme"}, nil, "a1", "a2")
	r.enroll(t, map[string]string{"customer": "globex"}, nil, "g1")
	for i, n := range []string{"a1", "a2", "g1"} {
		r.alert(t, api.Alert{ID: "alr_" + n, RuleID: "rul_h", RuleName: "Unhealthy", Condition: api.ConditionHealth, Summary: n + ": disk / failed",
			StartedAt: r.clock().Add(time.Duration(i) * time.Minute)}, n)
	}
	scope := func(c string) api.Selector { return api.Selector{Labels: map[string]string{"customer": c}} }
	acme := r.login(t, "it@acme.example", api.Grant{Role: api.RoleSupport, Scope: scope("acme")})
	globex := r.login(t, "it@globex.example", api.Grant{Role: api.RoleSupport, Scope: scope("globex")})
	looker := r.login(t, "eye@acme.example", api.Grant{Role: api.RoleViewer, Scope: scope("acme")})
	note := func(token, id, text string, shared bool) int {
		r.pass(time.Minute)
		return call(t, r.ts, token, "POST", "/api/v1/incidents/"+id+"/notes", api.IncidentNoteRequest{Text: text, Shared: shared}, nil)
	}
	texts := func(token, id string) string {
		var out []string
		for _, n := range r.incident(t, token, id).Notes {
			out = append(out, n.Text)
		}
		return strings.Join(out, "|")
	}
	if c := note(admin, "alr_a1", " internal: looks like the 2.1 log leak ", false); c != 201 {
		t.Fatalf("note: %d", c)
	}
	note(admin, "alr_a1", "we are on it", true)
	if c := note(acme, "alr_a2", "nobody touched them here", false); c != 201 {
		t.Fatalf("customer's note: %d", c)
	}
	for _, c := range []struct {
		token, id, text string
		want            int
	}{{looker, "alr_a1", "x", 403}, {acme, "alr_g1", "x", 404}, {admin, "alr_a1", "  ", 400}, {admin, "alr_a1", strings.Repeat("n", maxIncidentNote+1), 400}, {admin, "alr_no", "x", 404}} {
		if got := note(c.token, c.id, c.text, false); got != c.want {
			t.Errorf("note on %s: %d, want %d", c.id, got, c.want)
		}
	}
	for _, c := range []struct{ token, id, want string }{
		{admin, "alr_g1", "internal: looks like the 2.1 log leak|we are on it|nobody touched them here"},
		{acme, "alr_a1", "we are on it|nobody touched them here"},
		{looker, "alr_a2", "we are on it|nobody touched them here"},
		{globex, "alr_g1", "we are on it"}, // not what another customer wrote
	} {
		if got := texts(c.token, c.id); got != c.want {
			t.Errorf("notes on %s: %q, want %q", c.id, got, c.want)
		}
	}
	// The activity log says that, not what.
	evs, err := r.s.store.ListEvents(t.Context(), "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	said := 0
	for _, e := range evs {
		if e.Type == "alert.note" {
			said++
			if strings.Contains(e.Message, "leak") {
				t.Fatalf("an internal note is in the activity log: %q", e.Message)
			}
		}
	}
	if said != 3 {
		t.Fatalf("%d notes logged", said)
	}
	// A firing alert keeps its notes, a resolved one's go with it.
	ended := r.clock()
	r.alert(t, api.Alert{ID: "alr_a2", RuleID: "rul_h", RuleName: "Unhealthy", Condition: api.ConditionHealth, Summary: "a2: disk / failed",
		StartedAt: r.clock().Add(-time.Hour), ResolvedAt: &ended}, "a2")
	if err := r.s.store.PruneAlerts(t.Context(), r.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int{"alr_a1": 3, "alr_a2": 0} {
		if n, err := r.s.store.AlertNotes(t.Context(), []string{id}); err != nil || len(n) != want {
			t.Errorf("%s: %d notes left, %v; want %d", id, len(n), err, want)
		}
	}
}

// One "update failed" alert stands for a whole rollout; its page names every
// device that failed, and what sets them apart.
func TestIncidentOfRollout(t *testing.T) {
	r := newIncidentRig(t)
	rel := upload(t, r.ts, "pos", "2.0.0")
	r.enroll(t, map[string]string{"customer": "acme", "site": "sg"}, map[string]string{"pos": "1.0.0"}, "a1", "a2")
	r.enroll(t, map[string]string{"customer": "globex", "site": "kl"}, map[string]string{"pos": "1.0.0"}, "g1", "g2", "g3")
	var dep api.Deployment
	if c := call(t, r.ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}, &dep); c/100 != 2 {
		t.Fatalf("deployment: %d", c)
	}
	for n, k := range r.keys {
		var hb api.HeartbeatResponse
		call(t, r.ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"pos": "1.0.0"}}, &hb)
		status := map[bool]string{true: api.UpdateRolledBack, false: api.UpdateSucceeded}[strings.HasPrefix(n, "a")]
		if c := call(t, r.ts, k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: dep.ID, Status: status, Message: "exit 3"}, nil); c != 200 {
			t.Fatalf("report: %d", c)
		}
	}
	r.alert(t, api.Alert{ID: "alr_upd", RuleID: "rul_u", RuleName: "Update failed", Condition: api.ConditionUpdateFailed, DeploymentID: dep.ID,
		Summary: "2 failed updates in this rollout", StartedAt: r.clock().Add(time.Minute)}, "a1")
	d := r.incident(t, admin, "alr_upd")
	if len(d.Affected) != 2 || d.Devices != 2 || d.DeploymentID != dep.ID || len(d.Common) != 2 {
		t.Fatalf("rollout incident: %+v", d)
	}
	if !slices.ContainsFunc(d.Before, func(c api.IncidentChange) bool { return c.Type == "update.rolled_back" && c.Devices == 2 }) ||
		!slices.ContainsFunc(d.Before, func(c api.IncidentChange) bool {
			return strings.HasPrefix(c.Type, "deployment.") && c.DeploymentID == dep.ID
		}) {
		t.Fatalf("before: %+v", d.Before)
	}
	globex := r.login(t, "it@globex.example", api.Grant{Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	if c := call(t, r.ts, globex, "GET", "/api/v1/incidents/alr_upd", nil, nil); c != 404 {
		t.Fatalf("a customer none of whose devices failed: %d", c)
	}
}

// Nearly every device going silent at once points at the server first; the
// same number dropping off over a day does not.
func TestAttentionServerNetwork(t *testing.T) {
	r := newIncidentRig(t)
	names := make([]string, 12)
	for i := range names {
		names[i] = fmt.Sprintf("d%02d", i)
	}
	r.enroll(t, map[string]string{"customer": "acme"}, nil, names...)
	look := func(token string) bool {
		var a api.Attention
		call(t, r.ts, token, "GET", "/api/v1/attention", nil, &a)
		return slices.ContainsFunc(a.Items, func(i api.AttentionItem) bool { return i.Kind == "server_network" && i.Count == 11 })
	}
	beat := func(n string) {
		call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, nil)
	}
	acme := r.login(t, "it@acme.example", api.Grant{Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}})
	if look(admin) {
		t.Fatal("everything is online")
	}
	r.pass(time.Hour)
	beat("d00")
	if !look(admin) || look(acme) {
		t.Fatal("11 of 12 silent at once: staff should be sent to the server, customers not")
	}
	for i, n := range names[1:] {
		r.pass(time.Duration(20+i) * time.Minute)
		beat(n)
	}
	r.pass(time.Hour)
	beat("d00")
	if look(admin) {
		t.Fatal("devices that dropped off one by one aren't the server's network")
	}
}

// A rollout's failures are one alert for the vendor. Each customer whose
// devices failed is told about those, and nothing of anyone else's.
func TestRolloutAlertPerCustomer(t *testing.T) {
	r := newIncidentRig(t)
	rel := upload(t, r.ts, "pos", "2.0.0")
	for _, c := range []string{"acme", "globex", "initech"} {
		r.enroll(t, map[string]string{"customer": c}, map[string]string{"pos": "1.0.0"}, c+"-1", c+"-2")
	}
	hook, got := captureServer(t)
	var ch api.NotificationChannel
	call(t, r.ts, admin, "POST", "/api/v1/channels", api.NotificationChannel{Name: "ops", Type: "webhook", Webhook: &api.WebhookConfig{URL: hook.URL}}, &ch)
	if c := call(t, r.ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "Update failed", Enabled: true, Condition: api.ConditionUpdateFailed, RepeatMinutes: 5, Channels: []string{ch.ID}}, nil); c != 201 {
		t.Fatalf("rule: %d", c)
	}
	var dep api.Deployment
	call(t, r.ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}, &dep)
	for _, n := range []string{"acme-1", "globex-1", "globex-2"} {
		r.pass(6 * time.Minute)
		call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"pos": "1.0.0"}}, nil)
		if c := call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: dep.ID, Status: api.UpdateFailed, Message: "no space on " + n}, nil); c != 200 {
			t.Fatalf("report: %d", c)
		}
	}
	// The vendor: one alert, repeated with how many failed by then.
	next(t, got)
	next(t, got)
	if n := notification(t, next(t, got)); n.Count != 3 || !strings.HasPrefix(n.Summary, "3 updates failed in this rollout; the first: acme-1") {
		t.Fatalf("notification: %+v", n)
	}
	for customer, want := range map[string]struct {
		n      int
		device string
	}{"acme": {1, "acme-1"}, "globex": {2, "globex-1"}, "initech": {0, ""}} {
		tok := r.login(t, "it@"+customer+".example", api.Grant{Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"customer": customer}}})
		var alerts []api.Alert
		call(t, r.ts, tok, "GET", "/api/v1/alerts?status=firing", nil, &alerts)
		if want.n == 0 {
			if len(alerts) != 0 {
				t.Errorf("%s: %+v", customer, alerts)
			}
			continue
		}
		if len(alerts) != 1 || alerts[0].Count != want.n || alerts[0].DeviceName != want.device {
			t.Fatalf("%s: %+v", customer, alerts)
		}
		// Everywhere a customer reads: none of the others' names.
		id := r.ids[want.device]
		for _, path := range []string{"/api/v1/alerts", "/api/v1/incidents", "/api/v1/incidents/" + alerts[0].ID, "/api/v1/attention", "/api/v1/events",
			"/api/v1/devices/" + id, "/api/v1/devices/" + id + "/timeline"} {
			var raw json.RawMessage
			if c := call(t, r.ts, tok, "GET", path, nil, &raw); c != 200 {
				t.Fatalf("%s %s: %d", customer, path, c)
			}
			for _, other := range []string{"acme", "globex", "initech"} {
				if other != customer && strings.Contains(string(raw), other) {
					t.Errorf("%s reads about %s at %s: %s", customer, other, path, raw)
				}
			}
		}
		if d := r.incident(t, tok, alerts[0].ID); len(d.Affected) != want.n || d.DeploymentID != "" {
			t.Errorf("%s: %+v", customer, d)
		}
	}
	if d := r.incident(t, admin, func() string {
		var a []api.Alert
		call(t, r.ts, admin, "GET", "/api/v1/alerts", nil, &a)
		return a[0].ID
	}()); len(d.Affected) != 3 {
		t.Errorf("vendor: %+v", d)
	}
}
