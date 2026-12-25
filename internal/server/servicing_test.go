package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

func TestAddInterval(t *testing.T) {
	for _, c := range []struct {
		from  string
		every int
		unit  string
		want  string
	}{
		{"2027-01-31", 1, "months", "2027-02-28"},
		{"2028-01-31", 1, "months", "2028-02-29"},
		{"2027-08-31", 6, "months", "2028-02-29"},
		{"2027-11-15", 3, "months", "2028-02-15"},
		{"2028-02-29", 1, "years", "2029-02-28"},
		{"2027-12-31", 2, "years", "2029-12-31"},
		{"2027-12-30", 2, "weeks", "2028-01-13"},
		{"2027-02-27", 3, "days", "2027-03-02"},
	} {
		from, err := parseDate(c.from)
		if err != nil {
			t.Fatal(err)
		}
		if got := addInterval(from, c.every, c.unit).Format(time.DateOnly); got != c.want {
			t.Errorf("%s + %d %s = %s, want %s", c.from, c.every, c.unit, got, c.want)
		}
	}
	for _, s := range []string{"", "2027-02-30", "2027-1-5", "31/01/2027", "0001-01-01", "2027-01-01T00:00:00Z"} {
		if _, err := parseDate(s); err == nil {
			t.Errorf("parseDate(%q) accepted", s)
		}
	}
}

// When a device is due, from the plan, its records and a postponement.
func TestServiceDueDates(t *testing.T) {
	day := func(s string) time.Time {
		d, err := parseDate(s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	plan := api.ServicePlan{Every: 6, Unit: "months", CreatedAt: day("2027-01-10").Add(9 * time.Hour)}
	withFirst := plan
	withFirst.FirstDue = "2027-03-01"
	old, recent := &api.Device{EnrolledAt: day("2025-05-05")}, &api.Device{EnrolledAt: day("2027-04-01")}
	for name, c := range map[string]struct {
		plan      api.ServicePlan
		dev       *api.Device
		st        store.ServiceState
		due       string
		postponed bool
	}{
		"an old device counts from the plan":           {plan, old, store.ServiceState{}, "2027-07-10", false},
		"a new device counts from its enrollment":      {plan, recent, store.ServiceState{}, "2027-10-01", false},
		"first due, for devices there by then":         {withFirst, old, store.ServiceState{}, "2027-03-01", false},
		"first due doesn't make later devices overdue": {withFirst, recent, store.ServiceState{}, "2027-10-01", false},
		"an interval after the last service":           {withFirst, old, store.ServiceState{LastDone: "2027-03-20"}, "2027-09-20", false},
		"postponed":                                    {withFirst, old, store.ServiceState{PostponedOn: "2027-02-20", PostponedUntil: "2027-04-15"}, "2027-04-15", true},
		"postponed after an earlier service": {plan, old, store.ServiceState{LastDone: "2027-01-20", PostponedOn: "2027-07-01", PostponedUntil: "2027-09-01"},
			"2027-09-01", true},
		"a service ends the postponement": {plan, old, store.ServiceState{LastDone: "2027-02-25", PostponedOn: "2027-02-20", PostponedUntil: "2028-04-15"},
			"2027-08-25", false},
		"a postponement never brings the date forward": {plan, old, store.ServiceState{LastDone: "2027-01-20", PostponedOn: "2027-02-01", PostponedUntil: "2027-02-10"},
			"2027-07-20", false},
	} {
		ss := newServiceSchedule(&c.plan, day("2027-02-01"))
		due, postponed := ss.due(c.dev, c.st)
		if got := due.Format(time.DateOnly); got != c.due || postponed != c.postponed {
			t.Errorf("%s: due %s (postponed %v), want %s (%v)", name, got, postponed, c.due, c.postponed)
		}
	}

	// Overdue starts the day after the date, by the plan's own clock.
	sg := api.ServicePlan{TimeZone: "Asia/Singapore"}
	due := day("2027-03-01")
	for at, want := range map[string]string{"2027-03-01T15:59:00Z": api.ServiceSoon, "2027-03-01T16:01:00Z": api.ServiceOverdue,
		"2027-02-14T15:00:00Z": api.ServiceOK, "2027-02-14T17:00:00Z": api.ServiceSoon} {
		now, _ := time.Parse(time.RFC3339, at)
		if got, days := newServiceSchedule(&sg, now).state(due); got != want {
			t.Errorf("at %s: %s (%d days), want %s", at, got, days, want)
		}
	}
}

// svcRig is a permRig with a clock and servicing calls.
type svcRig struct {
	*permRig
	clock time.Time
}

func newSvcRig(t *testing.T) *svcRig {
	r := &svcRig{permRig: newPermRig(t)}
	// Later than the enrollments, which used the real clock.
	r.clock = time.Now().UTC().Add(time.Hour)
	r.s.now = func() time.Time { return r.clock }
	return r
}

func (r *svcRig) login(email string) string {
	r.t.Helper()
	var lr api.LoginResponse
	call(r.t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "permissions-pass-1"}, &lr)
	return lr.Token
}

func (r *svcRig) in(days int) string { return r.clock.AddDate(0, 0, days).Format(time.DateOnly) }

func (r *svcRig) plan(tok string, p api.ServicePlan) (api.ServicePlan, int) {
	r.t.Helper()
	var out api.ServicePlan
	p.Enabled = true
	code := r.do(tok, "POST", "/api/v1/service-plans", p, &out)
	return out, code
}

func (r *svcRig) record(tok string, req api.CreateServiceRecordRequest) (int, []api.ServiceRecord, string) {
	r.t.Helper()
	var recs []api.ServiceRecord
	code, body := rawCall(r.t, r.ts.URL, tok, "POST", "/api/v1/service-records", req)
	if code == 201 {
		if err := json.Unmarshal([]byte(body), &recs); err != nil {
			r.t.Fatal(err)
		}
		return code, recs, ""
	}
	return code, nil, body
}

func (r *svcRig) device(tok, id string) api.DeviceServicing {
	r.t.Helper()
	var ds api.DeviceServicing
	if code := r.do(tok, "GET", "/api/v1/devices/"+id+"/servicing", nil, &ds); code != 200 {
		r.t.Fatalf("device servicing: %d", code)
	}
	return ds
}

func (r *svcRig) list(tok, query string) api.Servicing {
	r.t.Helper()
	var l api.Servicing
	if code := r.do(tok, "GET", "/api/v1/servicing?"+query, nil, &l); code != 200 {
		r.t.Fatalf("servicing: %d", code)
	}
	return l
}

func TestServicingLifecycle(t *testing.T) {
	r := newSvcRig(t)
	p, code := r.plan(admin, api.ServicePlan{Name: "Clean the fans", Every: 3, Unit: "months", FirstDue: r.in(5),
		Instructions: "Power off first.", Checklist: []string{"Fans", " Vents "}})
	if code != 201 || !p.Enabled || p.CreatedBy == "" || !slices.Equal(p.Checklist, []string{"Fans", "Vents"}) || p.Remind() != 14 {
		t.Fatalf("create: %d %+v", code, p)
	}

	// Due soon on both devices, listed soonest first with what to do.
	l := r.list(admin, "")
	if len(l.Items) != 2 || l.Counts != (api.ServiceCounts{Devices: 2, Soon: 2}) || l.Items[0].State != api.ServiceSoon || l.Items[0].DaysLeft != 5 ||
		l.Items[0].Due != r.in(5) || l.Items[0].DeviceName != "acme-1" || l.Items[0].Customer != "acme" ||
		len(l.Plans) != 1 || l.Plans[0].Instructions != "Power off first." || !l.Plans[0].CanPostpone {
		t.Fatalf("due soon: %+v", l)
	}
	if l := r.list(admin, "state=overdue"); len(l.Items) != 0 || l.Counts.Soon != 2 {
		t.Fatalf("overdue before the date: %+v", l)
	}
	r.clock = r.clock.AddDate(0, 0, 7)
	if l := r.list(admin, "state=overdue&limit=1"); len(l.Items) != 1 || !l.Truncated || l.Items[0].DaysLeft != -2 || l.Counts.Overdue != 2 {
		t.Fatalf("overdue: %+v", l)
	}

	// Every item of the checklist needs an answer, and only those.
	res := func(fans, vents string) []api.ServiceResult {
		return []api.ServiceResult{{Item: "Vents", Result: vents, Note: " dust "}, {Item: "Fans", Result: fans}}
	}
	for want, results := range map[string][]api.ServiceResult{
		"no result for Fans, Vents":  nil,
		"no result for Vents":        {{Item: "Fans", Result: "ok"}},
		"isn't on the checklist":     append(res("ok", "ok"), api.ServiceResult{Item: "Doors", Result: "ok"}),
		"has two results":            append(res("ok", "ok"), api.ServiceResult{Item: "Fans", Result: "problem"}),
		"ok, problem or skipped":     res("ok", "fine"),
		"every checklist item needs": {{Item: "Vents", Result: "skipped"}},
	} {
		if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: p.ID, Results: results}); code != 400 || !strings.Contains(body, want) {
			t.Errorf("results %v: %d %s, want %q", results, code, body, want)
		}
	}
	if ds := r.device(admin, r.acme); len(ds.Records) != 0 {
		t.Fatalf("a refused record was saved: %+v", ds.Records)
	}

	// Done yesterday by a contractor, with a problem found.
	code, recs, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: p.ID, Date: r.in(-1), DoneBy: "Lim & Sons",
		Note: "bearing noise", Results: res("ok", "problem")})
	if code != 201 || len(recs) != 1 {
		t.Fatalf("record: %d %s", code, body)
	}
	rec := recs[0]
	if rec.Title != "Clean the fans" || rec.Problems != 1 || rec.Results[0].Item != "Fans" || rec.Results[1].Note != "dust" || rec.DoneBy != "Lim & Sons" ||
		rec.CreatedBy == "" || !rec.Vendor {
		t.Fatalf("record: %+v", rec)
	}
	yesterday, _ := parseDate(r.in(-1))
	ds := r.device(admin, r.acme)
	if len(ds.Items) != 1 || ds.Items[0].State != api.ServiceOK || ds.Items[0].LastDone != r.in(-1) ||
		ds.Items[0].Due != addInterval(yesterday, 3, "months").Format(time.DateOnly) || len(ds.Records) != 1 || ds.Records[0].ID != rec.ID {
		t.Fatalf("after the service: %+v", ds)
	}
	if l := r.list(admin, ""); len(l.Items) != 1 || l.Items[0].DeviceID != r.globex {
		t.Fatalf("still due: %+v", l.Items)
	}
	if l := r.list(admin, "state=all&plan="+p.ID); len(l.Items) != 2 {
		t.Fatalf("all: %+v", l.Items)
	}
	if l := r.list(admin, "state=all&plan=svp_other"); len(l.Items) != 0 || l.Counts.Devices != 0 {
		t.Fatalf("another plan: %+v", l)
	}

	// Older work entered later doesn't change when it is next due.
	if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: p.ID, Date: r.in(-300), Results: res("ok", "ok")}); code != 201 {
		t.Fatalf("backdated: %d %s", code, body)
	}
	if got := r.device(admin, r.acme); got.Items[0].Due != ds.Items[0].Due || got.Records[0].ID != rec.ID {
		t.Fatalf("after backdating: %+v", got)
	}

	// Postponing: needs a reason, a later day, and lasts until it is serviced.
	pp := api.CreateServiceRecordRequest{Kind: api.ServicePostponed, DeviceIDs: []string{r.globex}, PlanID: p.ID, Until: r.in(20), Note: "store closed"}
	for want, change := range map[string]func(q *api.CreateServiceRecordRequest){
		"say why":             func(q *api.CreateServiceRecordRequest) { q.Note = " " },
		"day after today":     func(q *api.CreateServiceRecordRequest) { q.Until = r.in(0) },
		"at most 2 years":     func(q *api.CreateServiceRecordRequest) { q.Until = r.in(900) },
		"next due on":         func(q *api.CreateServiceRecordRequest) { q.DeviceIDs = []string{r.globex, r.acme} },
		"not a postponement":  func(q *api.CreateServiceRecordRequest) { q.DoneBy = "me" },
		"which plan's":        func(q *api.CreateServiceRecordRequest) { q.PlanID = "" },
		"unknown service pla": func(q *api.CreateServiceRecordRequest) { q.PlanID = "svp_x" },
	} {
		q := pp
		change(&q)
		if code, _, body := r.record(admin, q); code != 400 || !strings.Contains(body, want) {
			t.Errorf("postpone: %d %s, want %q", code, body, want)
		}
	}
	if code, _, body := r.record(admin, pp); code != 201 {
		t.Fatalf("postpone: %d %s", code, body)
	}
	if it := r.device(admin, r.globex).Items[0]; !it.Postponed || it.Due != r.in(20) || it.State != api.ServiceOK || it.LastDone != "" {
		t.Fatalf("postponed: %+v", it)
	}
	if ds := r.device(admin, r.acme); len(ds.Records) != 2 {
		t.Fatalf("the refused postponement of two devices was saved on one: %+v", ds.Records)
	}
	_, recs, _ = r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.globex}, PlanID: p.ID, Results: res("ok", "ok")})
	again := pp
	again.Until = r.in(500)
	if code, _, body := r.record(admin, again); code != 400 || !strings.Contains(body, "from the day after") {
		t.Fatalf("postponed on the day it was serviced, which would do nothing: %d %s", code, body)
	}
	if it := r.device(admin, r.globex).Items[0]; it.Postponed || it.LastDone != r.in(0) {
		t.Fatalf("serviced after postponing: %+v", it)
	}
	// A mistake: deleting the record brings the postponement back.
	if code := r.do(admin, "DELETE", "/api/v1/service-records/"+recs[0].ID, nil, nil); code != 204 {
		t.Fatalf("delete record: %d", code)
	}
	if it := r.device(admin, r.globex).Items[0]; !it.Postponed || it.Due != r.in(20) {
		t.Fatalf("after deleting the record: %+v", it)
	}

	// One-off work, on several devices at once; it changes no due date.
	if code, recs, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme, r.globex}, Title: "Replaced the power supply"}); code != 201 || len(recs) != 2 || recs[0].PlanID != "" {
		t.Fatalf("one-off: %d %s", code, body)
	}
	for want, q := range map[string]api.CreateServiceRecordRequest{
		"what was done":     {DeviceIDs: []string{r.acme}},
		"title is for":      {DeviceIDs: []string{r.acme}, PlanID: p.ID, Title: "x"},
		"in the future":     {DeviceIDs: []string{r.acme}, Title: "x", Date: r.in(3)},
		"named twice":       {DeviceIDs: []string{r.acme, r.acme}, Title: "x"},
		"unknown device":    {DeviceIDs: []string{r.acme, "dev_nope"}, Title: "x"},
		"1 to 500":          {Title: "x"},
		"done or postponed": {DeviceIDs: []string{r.acme}, Title: "x", Kind: "skipped"},
		"on the checklist":  {DeviceIDs: []string{r.acme}, Title: "x", Results: []api.ServiceResult{{Item: "a", Result: "ok"}}},
	} {
		if code, _, body := r.record(admin, q); code != 400 || !strings.Contains(body, want) {
			t.Errorf("record %+v: %d %s, want %q", q, code, body, want)
		}
	}

	// The timeline shows the work once, a problem in warning colours.
	var tl api.Timeline
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.acme+"/timeline?kinds=service", nil, &tl)
	if len(tl.Entries) != 3 {
		t.Fatalf("timeline: %+v", tl.Entries)
	}
	found := false
	for _, e := range tl.Entries {
		if strings.Contains(e.Detail, "problem: Vents: dust") && e.Tone == "warn" && strings.Contains(e.Title, "Clean the fans") && strings.Contains(e.Detail, "Lim & Sons") {
			found = true
		}
	}
	if !found {
		t.Errorf("timeline lacks the problem: %+v", tl.Entries)
	}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.globex+"/timeline?kinds=service", nil, &tl)
	if !slices.ContainsFunc(tl.Entries, func(e api.TimelineEntry) bool { return e.Type == "service.record_deleted" }) {
		t.Errorf("timeline lacks the deletion: %+v", tl.Entries)
	}

	// Out of service: nothing due, but work can be recorded at the bench.
	// Retired: neither.
	life := func(state string) {
		t.Helper()
		if code := r.do(admin, "POST", "/api/v1/devices/"+r.acme+"/lifecycle", api.LifecycleRequest{State: state, Note: "test"}, nil); code != 200 {
			t.Fatalf("lifecycle %s: %d", state, code)
		}
	}
	life(api.LifecycleRepair)
	if ds := r.device(admin, r.acme); len(ds.Items) != 0 || len(ds.Records) != 3 {
		t.Fatalf("in repair: %+v", ds)
	}
	if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: p.ID, Results: res("ok", "ok")}); code != 201 {
		t.Fatalf("record at the bench: %d %s", code, body)
	}
	life(api.LifecycleRetired)
	if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, Title: "x"}); code != 400 || !strings.Contains(body, "retired") {
		t.Fatalf("record on a retired device: %d %s", code, body)
	}

	// Turning a plan off, then deleting it: nothing due, history kept.
	p.Enabled = false
	if code := r.do(admin, "PUT", "/api/v1/service-plans/"+p.ID, p, nil); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if l := r.list(admin, "state=all"); len(l.Items) != 0 {
		t.Fatalf("disabled plan is due: %+v", l.Items)
	}
	if code := r.do(admin, "DELETE", "/api/v1/service-plans/"+p.ID, nil, nil); code != 204 {
		t.Fatalf("delete plan: %d", code)
	}
	if ds := r.device(admin, r.globex); len(ds.Records) != 2 || !slices.ContainsFunc(ds.Records, func(x *api.ServiceRecord) bool { return x.Title == "Clean the fans" }) {
		t.Fatalf("history after deleting the plan: %+v", ds.Records)
	}
	// Removing a device removes its records with it.
	if code := r.do(admin, "DELETE", "/api/v1/devices/"+r.globex, nil, nil); code != 204 && code != 200 {
		t.Fatalf("remove device: %d", code)
	}
	if recs, err := r.s.store.DeviceServiceRecords(t.Context(), r.globex, time.Time{}, 10); err != nil || len(recs) != 0 {
		t.Fatalf("records of a removed device: %v %v", recs, err)
	}
}

func TestServicePlanValidation(t *testing.T) {
	r := newSvcRig(t)
	good := api.ServicePlan{Name: "Inspect", Every: 1, Unit: "years"}
	neg := -1
	for want, change := range map[string]func(p *api.ServicePlan){
		"name":              func(p *api.ServicePlan) { p.Name = " " },
		"unit must be":      func(p *api.ServicePlan) { p.Unit = "hours" },
		"between 1 and 10":  func(p *api.ServicePlan) { p.Every = 11 },
		"every must be":     func(p *api.ServicePlan) { p.Every = 0 },
		"remind_days":       func(p *api.ServicePlan) { p.RemindDays = &neg },
		"first_due":         func(p *api.ServicePlan) { p.FirstDue = "soon" },
		"time zone":         func(p *api.ServicePlan) { p.TimeZone = "Mars/Base" },
		"twice":             func(p *api.ServicePlan) { p.Checklist = []string{"a", "a "} },
		"1 to 200":          func(p *api.ServicePlan) { p.Checklist = []string{""} },
		"at most 50":        func(p *api.ServicePlan) { p.Checklist = make([]string, 51) },
		"unknown device":    func(p *api.ServicePlan) { p.Selector.DeviceIDs = []string{"dev_x"} },
		"no device group":   func(p *api.ServicePlan) { p.Selector.Group = "grp_x" },
		"invalid label key": func(p *api.ServicePlan) { p.Selector.Labels = map[string]string{"a b": "c"} },
		"named by labels":   func(p *api.ServicePlan) { p.ClientScope.Channel = "beta" },
	} {
		p := good
		change(&p)
		if code, body := rawCall(t, r.ts.URL, admin, "POST", "/api/v1/service-plans", p); code != 400 || !strings.Contains(body, want) {
			t.Errorf("%d %s, want %q", code, body, want)
		}
	}
	// A plan naming a device that has been removed since can still be changed.
	p, _ := r.plan(admin, api.ServicePlan{Name: "Named", Every: 1, Unit: "weeks", Selector: api.Selector{DeviceIDs: []string{r.acme, r.globex}}})
	r.do(admin, "DELETE", "/api/v1/devices/"+r.acme, nil, nil)
	p.Every = 2
	if code := r.do(admin, "PUT", "/api/v1/service-plans/"+p.ID, p, nil); code != 200 {
		t.Errorf("change a plan after a device was removed: %d", code)
	}
	p.Selector.DeviceIDs = append(p.Selector.DeviceIDs, "dev_new")
	if code := r.do(admin, "PUT", "/api/v1/service-plans/"+p.ID, p, nil); code != 400 {
		t.Errorf("add an unknown device: %d", code)
	}
	// A device group in use by a plan can't be deleted.
	var g api.DeviceGroup
	if code := r.do(admin, "POST", "/api/v1/groups", api.DeviceGroup{Name: "Kiosks", Labels: map[string]string{"customer": "globex"}}, &g); code != 201 {
		t.Fatalf("group: %d", code)
	}
	if gp, code := r.plan(admin, api.ServicePlan{Name: "By group", Every: 1, Unit: "days", Selector: api.Selector{Group: g.ID}}); code != 201 || len(r.list(admin, "state=all&plan="+gp.ID).Items) != 1 {
		t.Fatalf("plan for a group: %d", code)
	}
	if code, body := rawCall(t, r.ts.URL, admin, "DELETE", "/api/v1/groups/"+g.ID, nil); code != 409 || !strings.Contains(body, "service plan By group") {
		t.Errorf("delete a group in use: %d %s", code, body)
	}
}

// Who may do what: clients manage their own plans and record work on their
// own devices; a vendor's plan shows them what is due, and no more.
func TestServicingAccess(t *testing.T) {
	r := newSvcRig(t)
	globexScope := api.Selector{Labels: map[string]string{"customer": "globex"}}
	acmeOp := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope})
	acmeSupport := r.user("help@acme.com", api.Grant{Role: api.RoleSupport, Scope: acmeScope})
	acmeViewer := r.user("boss@acme.com", api.Grant{Role: api.RoleViewer, Scope: acmeScope})
	globexOp := r.user("it@globex.com", api.Grant{Role: api.RoleOperator, Scope: globexScope})
	vendorOp := r.user("ops@vendor.com", api.Grant{Role: api.RoleOperator})

	vendor, code := r.plan(vendorOp, api.ServicePlan{Name: "Yearly check", Every: 1, Unit: "years", FirstDue: r.in(1)})
	if code != 201 {
		t.Fatalf("a fleet operator's plan: %d", code)
	}
	r.clock = r.clock.Add(time.Minute)
	// A client's plan covers only that client, whatever its selector says.
	own, code := r.plan(acmeOp, api.ServicePlan{Name: "Wipe screens", Every: 1, Unit: "weeks", FirstDue: r.in(2)})
	if code != 201 || !sameScope(own.ClientScope, acmeScope) {
		t.Fatalf("a client's plan: %d %+v", code, own)
	}
	if ds := r.device(globexOp, r.globex); len(ds.Items) != 1 || ds.Items[0].PlanID != vendor.ID {
		t.Fatalf("acme's plan reaches globex: %+v", ds.Items)
	}
	if _, code := r.plan(acmeOp, api.ServicePlan{Name: "x", Every: 1, Unit: "days", ClientScope: globexScope}); code != 403 {
		t.Errorf("acme makes a plan for globex: %d", code)
	}
	if _, code := r.plan(acmeSupport, api.ServicePlan{Name: "x", Every: 1, Unit: "days"}); code != 403 {
		t.Errorf("support makes a plan: %d", code)
	}

	// Acme sees its own plan in the list, and on its device both.
	var plans []api.ServicePlan
	r.do(acmeOp, "GET", "/api/v1/service-plans", nil, &plans)
	if len(plans) != 1 || plans[0].ID != own.ID || *plans[0].Counts != (api.ServiceCounts{Devices: 1, Soon: 1}) {
		t.Errorf("acme's plans: %+v", plans)
	}
	r.do(globexOp, "GET", "/api/v1/service-plans", nil, &plans)
	if len(plans) != 0 {
		t.Errorf("globex's plans: %+v", plans)
	}
	r.do(vendorOp, "GET", "/api/v1/service-plans", nil, &plans)
	if len(plans) != 2 || plans[0].Counts.Devices != 2 {
		t.Errorf("the vendor's plans: %+v", plans)
	}
	l := r.list(acmeViewer, "")
	if len(l.Items) != 2 || l.Items[0].DeviceID != r.acme || l.Items[1].DeviceID != r.acme || l.Counts.Devices != 1 {
		t.Errorf("what acme sees due: %+v", l)
	}
	for _, p := range r.device(acmeOp, r.acme).Plans {
		if p.CanPostpone != (p.ID == own.ID) {
			t.Errorf("acme may postpone %s: %v", p.Name, p.CanPostpone)
		}
	}
	for _, method := range []string{"PUT", "DELETE"} {
		if code := r.do(globexOp, method, "/api/v1/service-plans/"+own.ID, own, nil); code != 404 {
			t.Errorf("globex %s acme's plan: %d", method, code)
		}
		if code := r.do(acmeOp, method, "/api/v1/service-plans/"+vendor.ID, vendor, nil); code != 404 {
			t.Errorf("acme %s the vendor's plan: %d", method, code)
		}
	}
	// Whose plan it is can't be changed.
	stolen := own
	stolen.ClientScope = api.Selector{}
	var after api.ServicePlan
	if code := r.do(acmeOp, "PUT", "/api/v1/service-plans/"+own.ID, stolen, &after); code != 200 || !sameScope(after.ClientScope, acmeScope) {
		t.Errorf("acme widened its plan: %d %+v", code, after)
	}

	// Recording work takes the support role on the device, for anyone's plan.
	do := func(tok, dev, plan string) (int, []api.ServiceRecord, string) {
		return r.record(tok, api.CreateServiceRecordRequest{DeviceIDs: []string{dev}, PlanID: plan})
	}
	if code, _, _ := do(acmeViewer, r.acme, own.ID); code != 403 {
		t.Errorf("a viewer records work: %d", code)
	}
	code, recs, body := do(acmeSupport, r.acme, vendor.ID)
	if code != 201 || recs[0].Vendor || recs[0].CreatedBy != "help@acme.com" || recs[0].DoneBy != "help@acme.com" {
		t.Fatalf("support records work on its device: %d %s %+v", code, body, recs)
	}
	if code, _, body := do(acmeSupport, r.globex, vendor.ID); code != 400 || !strings.Contains(body, "unknown device") {
		t.Errorf("acme records work on globex's device: %d %s", code, body)
	}
	// The role counts per device: running acme's doesn't help on globex's.
	both := r.user("mixed@partner.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope}, api.Grant{Role: api.RoleViewer, Scope: globexScope})
	if code, _, body := do(both, r.globex, vendor.ID); code != 403 || !strings.Contains(body, "support role on globex-1") {
		t.Errorf("a viewer of globex records work there: %d %s", code, body)
	}
	if code, _, body := r.record(both, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme, r.globex}, Title: "Swept"}); code != 403 {
		t.Errorf("a viewer of one of two devices records work on both: %d %s", code, body)
	}
	// Another client's plan doesn't exist, whichever way it is asked for.
	_, _, unknown := do(globexOp, r.globex, "svp_nope")
	if code, _, body := do(globexOp, r.globex, own.ID); code != 400 || body != strings.Replace(unknown, "svp_nope", own.ID, 1) {
		t.Errorf("globex uses acme's plan: %d %s (an unknown one: %s)", code, body, unknown)
	}
	// All or nothing: one device out of reach refuses the lot.
	if code, _, _ := r.record(acmeOp, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme, r.globex}, Title: "Swept"}); code != 400 {
		t.Errorf("partly out of reach: %d", code)
	}
	if n := len(r.device(acmeOp, r.acme).Records); n != 1 {
		t.Errorf("%d records, want 1", n)
	}

	// Postponing takes the operator role and the plan.
	post := func(tok, plan string) int {
		code, _, _ := r.record(tok, api.CreateServiceRecordRequest{Kind: api.ServicePostponed, DeviceIDs: []string{r.acme}, PlanID: plan, Until: r.in(700), Note: "later"})
		return code
	}
	if a, b, c, d := post(acmeSupport, own.ID), post(acmeOp, vendor.ID), post(acmeOp, own.ID), post(vendorOp, own.ID); a != 403 || b != 403 || c != 201 || d != 201 {
		t.Errorf("postpone: support %d, the vendor's plan %d, its own %d, by the vendor %d", a, b, c, d)
	}

	// Deleting records: the operator's, but a client can't remove the vendor's.
	code, vrec, _ := do(vendorOp, r.acme, vendor.ID)
	if code != 201 || !vrec[0].Vendor {
		t.Fatalf("vendor records: %d", code)
	}
	del := func(tok, id string) int { return r.do(tok, "DELETE", "/api/v1/service-records/"+id, nil, nil) }
	if a, b, c, d := del(acmeSupport, recs[0].ID), del(globexOp, recs[0].ID), del(acmeOp, vrec[0].ID), del(acmeOp, recs[0].ID); a != 403 || b != 404 || c != 403 || d != 204 {
		t.Errorf("delete: support %d, another client %d, the vendor's record %d, its own %d", a, b, c, d)
	}

	// After a transfer the new owner sees its own servicing, not the last one's.
	r.clock = r.clock.Add(time.Hour)
	if code := r.do(admin, "POST", "/api/v1/devices/"+r.acme+"/transfer", api.TransferRequest{Customer: "globex", Reason: "sold"}, nil); code != 200 {
		t.Fatalf("transfer: %d", code)
	}
	r.clock = r.clock.AddDate(0, 0, 1) // sessions don't last that long
	globexOp, vendorOp = r.login("it@globex.com"), r.login("ops@vendor.com")
	ds := r.device(globexOp, r.acme)
	if len(ds.Records) != 0 || len(ds.Items) != 1 || ds.Items[0].LastDone != "" {
		t.Errorf("the new owner sees: %+v", ds)
	}
	if code := del(globexOp, vrec[0].ID); code != 404 {
		t.Errorf("the new owner deletes an old record: %d", code)
	}
	if ds := r.device(vendorOp, r.acme); len(ds.Records) == 0 || ds.Items[0].LastDone == "" {
		t.Errorf("the vendor lost the history: %+v", ds)
	}
	if code, _, body := do(globexOp, r.acme, vendor.ID); code != 201 {
		t.Fatalf("the new owner records work: %d %s", code, body)
	}
	if ds := r.device(globexOp, r.acme); len(ds.Records) != 1 || ds.Items[0].LastDone != r.in(0) {
		t.Errorf("the new owner's own record: %+v", ds)
	}
}

func TestServiceDueAlerts(t *testing.T) {
	e := setupAlerts(t)
	e.clock = e.clock.Add(time.Hour)
	var ids []string
	for i, c := range []string{"acme", "acme", "globex"} {
		var tok api.EnrollmentToken
		call(t, e.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": c}}, &tok)
		var er api.EnrollResponse
		call(t, e.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: fmt.Sprintf("till-%d", i), Info: api.DeviceInfo{OS: "linux"}}, &er)
		ids = append(ids, er.DeviceID)
	}
	e.clock = e.clock.Add(time.Minute) // a client sees what happened after its devices enrolled
	first := e.clock.AddDate(0, 0, 10).Format(time.DateOnly)
	var p api.ServicePlan
	call(t, e.ts, admin, "POST", "/api/v1/service-plans", api.ServicePlan{Name: "Clean", Enabled: true, Every: 1, Unit: "years", FirstDue: first, Selector: api.Selector{Labels: map[string]string{"customer": "*"}}}, &p)
	e.rule(t, api.AlertRule{Name: "Servicing late", Condition: api.ConditionServiceDue, NotifyResolved: true})
	e.tick(t)
	none(t, e.hook)

	// A client's rule: its own devices, and an alert it can see.
	acme := api.Selector{Labels: map[string]string{"customer": "acme"}}
	if code := call(t, e.ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "Ahead", Enabled: true, Condition: api.ConditionServiceDue, WithinDays: 10, ClientScope: acme}, nil); code != 201 {
		t.Fatalf("client rule: %d", code)
	}
	e.tick(t)
	call(t, e.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Role: api.RoleOperator, Scope: acme, Password: "long-password-1"}, nil)
	var lr api.LoginResponse
	call(t, e.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "long-password-1"}, &lr)
	var seen []api.Alert
	call(t, e.ts, lr.Token, "GET", "/api/v1/alerts?status=firing", nil, &seen)
	if len(seen) != 1 || !strings.Contains(seen[0].Summary, `"Clean" is due on 2 devices: till-0, till-1; the earliest is due on`) {
		t.Fatalf("acme's alert ahead of time: %+v", seen)
	}

	// Overdue: one alert per customer, not per device, even in maintenance.
	end := e.clock.AddDate(0, 0, 20)
	e.maintenance(t, admin, api.Maintenance{Selector: api.Selector{DeviceIDs: []string{ids[0]}}, EndsAt: &end})
	e.clock = e.clock.AddDate(0, 0, 11)
	e.tick(t)
	got := []string{notification(t, next(t, e.hook)).Summary, notification(t, next(t, e.hook)).Summary}
	slices.Sort(got)
	if !strings.Contains(got[0], `overdue on 1 device: till-2 (globex); the earliest was due on`) || !strings.Contains(got[1], "overdue on 2 devices: till-0, till-1 (acme)") {
		t.Fatalf("overdue: %q", got)
	}
	none(t, e.hook)
	// The vendor's alerts stay the vendor's: a client sees its own rule's.
	call(t, e.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "long-password-1"}, &lr)
	call(t, e.ts, lr.Token, "GET", "/api/v1/alerts?status=firing", nil, &seen)
	if len(seen) != 1 || seen[0].RuleName != "Ahead" {
		t.Errorf("acme sees: %+v", seen)
	}

	// One of acme's done: still firing. Both: resolved.
	done := func(id string) {
		t.Helper()
		if code := call(t, e.ts, admin, "POST", "/api/v1/service-records", api.CreateServiceRecordRequest{DeviceIDs: []string{id}, PlanID: p.ID}, nil); code != 201 {
			t.Fatalf("record: %d", code)
		}
		e.tick(t)
	}
	clientAlert := func() api.Alert {
		t.Helper()
		var all []api.Alert
		call(t, e.ts, admin, "GET", "/api/v1/alerts", nil, &all)
		for _, a := range all {
			if a.RuleName == "Ahead" {
				return a
			}
		}
		t.Fatal("the client's alert is gone")
		return api.Alert{}
	}
	done(ids[0])
	none(t, e.hook)
	// The client's alert moves on to the device still due, and maintenance
	// doesn't keep it open once that one is done too.
	if a := clientAlert(); a.DeviceID != ids[1] || a.Status != api.AlertFiring {
		t.Errorf("client alert after the first device: %+v", a)
	}
	e.maintenance(t, admin, api.Maintenance{Selector: api.Selector{DeviceIDs: []string{ids[1]}}, EndsAt: &end})
	done(ids[1])
	if a := clientAlert(); a.Status != api.AlertResolved {
		t.Errorf("client alert after both: %+v", a)
	}
	if n := notification(t, next(t, e.hook)); n.Status != api.AlertResolved || !strings.Contains(n.Summary, "acme") {
		t.Fatalf("resolved: %+v", n)
	}
	var a api.Attention
	call(t, e.ts, admin, "GET", "/api/v1/attention", nil, &a)
	i := slices.IndexFunc(a.Items, func(it api.AttentionItem) bool { return it.Kind == "servicing" })
	if i < 0 || a.Items[i].Count != 1 || a.Items[i].Severity != api.AttentionWarning || !strings.Contains(a.Items[i].Detail, "Clean: till-2") || !slices.Equal(a.Items[i].Customers, []string{"globex"}) {
		t.Fatalf("attention: %+v", a.Items)
	}
	var det struct{ Attention []api.AttentionItem }
	call(t, e.ts, admin, "GET", "/api/v1/devices/"+ids[2], nil, &det)
	if !slices.ContainsFunc(det.Attention, func(it api.AttentionItem) bool { return it.Kind == "servicing" && it.Title == "Overdue for servicing" }) {
		t.Errorf("device attention: %+v", det.Attention)
	}
}

func TestWarrantyAndPurchase(t *testing.T) {
	r := newSvcRig(t)
	set := func(id string, inv api.Inventory) int {
		return r.do(admin, "PATCH", "/api/v1/devices/"+id, map[string]any{"inventory": inv}, nil)
	}
	for _, inv := range []api.Inventory{{WarrantyUntil: "next year"}, {PurchasedOn: "2026-13-01"}, {PurchasedOn: "2027-01-02", WarrantyUntil: "2027-01-01"}} {
		if code := set(r.acme, inv); code != 400 {
			t.Errorf("%+v: %d", inv, code)
		}
	}
	if code := set(r.acme, api.Inventory{PurchasedOn: "2024-02-01", WarrantyUntil: r.in(30)}); code != 200 {
		t.Fatalf("set: %d", code)
	}
	set(r.globex, api.Inventory{WarrantyUntil: r.in(90)})
	l := r.list(admin, "")
	if len(l.Warranties) != 1 || l.Warranties[0].DeviceID != r.acme || l.Warranties[0].DaysLeft != 30 {
		t.Fatalf("ending: %+v", l.Warranties)
	}
	r.clock = r.clock.AddDate(0, 0, 45)
	if l := r.list(admin, ""); len(l.Warranties) != 2 || l.Warranties[0].DaysLeft != -15 || l.Warranties[1].DaysLeft != 45 {
		t.Fatalf("ended and ending: %+v", l.Warranties)
	}
	var det struct{ Attention []api.AttentionItem }
	r.do(admin, "GET", "/api/v1/devices/"+r.globex, nil, &det)
	if !slices.ContainsFunc(det.Attention, func(it api.AttentionItem) bool { return it.Kind == "warranty" }) {
		t.Errorf("device attention: %+v", det.Attention)
	}
	// By CSV, for a device in the fleet: other inventory stays.
	code, res := importCSV(t, r.ts, admin, "device,warranty_until\nglobex-1,2030-05-06\n", "")
	if code != http.StatusOK || !res.Applied {
		t.Fatalf("import: %d %+v", code, res)
	}
	var dd struct{ Device api.Device }
	r.do(admin, "GET", "/api/v1/devices/"+r.globex, nil, &dd)
	if dd.Device.Inventory == nil || dd.Device.Inventory.WarrantyUntil != "2030-05-06" {
		t.Errorf("after the import: %+v", dd.Device.Inventory)
	}
	if _, res := importCSV(t, r.ts, admin, "device,warranty_until\nglobex-1,06/05/2030\n", ""); res.Applied || !strings.Contains(res.Rows[0].Error, "invalid date") {
		t.Errorf("a bad date in the import: %+v", res)
	}
}

func TestServicingInReportAndOffboarding(t *testing.T) {
	r := newSvcRig(t)
	p, _ := r.plan(admin, api.ServicePlan{Name: "Clean", Every: 1, Unit: "months", FirstDue: r.in(1), Checklist: []string{"Fans"}, ClientScope: acmeScope})
	r.plan(admin, api.ServicePlan{Name: "For all", Every: 1, Unit: "months", FirstDue: r.in(2)})
	r.clock = r.clock.AddDate(0, 0, 3)
	rec := func(dev, title, date string) {
		t.Helper()
		if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{dev}, Title: title, Date: date}); code != 201 {
			t.Fatalf("record: %d %s", code, body)
		}
	}
	rec(r.acme, "Too early", r.in(-40))
	rec(r.globex, "Not acme's", r.in(-2))
	if code, _, body := r.record(admin, api.CreateServiceRecordRequest{DeviceIDs: []string{r.acme}, PlanID: p.ID, Date: r.in(-3), DoneBy: "Lim <b>",
		Results: []api.ServiceResult{{Item: "Fans", Result: "problem", Note: "loose"}}}); code != 201 {
		t.Fatalf("record: %d %s", code, body)
	}
	q := url.Values{"from": {r.in(-3)}, "to": {r.in(0)}, "label": {"customer=acme"}}
	var rep api.Report
	if code := r.do(admin, "GET", "/api/v1/reports?"+q.Encode(), nil, &rep); code != 200 {
		t.Fatalf("report: %d", code)
	}
	if len(rep.Services) != 1 || rep.Services[0].Title != "Clean" || !slices.Equal(rep.Services[0].Problems, []string{"Fans: loose"}) ||
		rep.Summary.ServicesDone != 1 || rep.Summary.ServicesOverdue != 1 {
		t.Fatalf("report: %+v %+v", rep.Services, rep.Summary)
	}
	q.Set("format", "html")
	if _, html := rawCall(t, r.ts.URL, admin, "GET", "/api/v1/reports?"+q.Encode(), nil); !strings.Contains(html, "<h2>Servicing</h2>") ||
		!strings.Contains(html, "1 done in the period, 1 overdue") || !strings.Contains(html, "Problem: Fans: loose") || strings.Contains(html, "Lim <b>") {
		t.Errorf("html report lacks the servicing")
	}

	var plan struct {
		ServicePlans []struct{ ID, Name string } `json:"service_plans"`
		Confirm      string
	}
	body := map[string]any{"labels": map[string]string{"customer": "acme"}}
	r.do(admin, "POST", "/api/v1/offboarding", body, &plan)
	if len(plan.ServicePlans) != 1 || plan.ServicePlans[0].ID != p.ID {
		t.Fatalf("offboarding plan: %+v", plan)
	}
	files := exportText(t, r.ts.URL, "customer=acme")
	if !strings.Contains(files, `"title": "Too early"`) || strings.Contains(files, "Not acme's") || !strings.Contains(files, p.ID) || strings.Contains(files, "For all") {
		t.Errorf("export lacks the servicing")
	}
	body["confirm"] = plan.Confirm
	if code := r.do(admin, "POST", "/api/v1/offboarding", body, nil); code != 200 {
		t.Fatalf("offboard: %d", code)
	}
	var left []api.ServicePlan
	r.do(admin, "GET", "/api/v1/service-plans", nil, &left)
	if len(left) != 1 || left[0].Name != "For all" {
		t.Errorf("plans left: %+v", left)
	}
}

// exportText is every file of a customer's offboarding export, joined.
func exportText(t *testing.T, base, labels string) string {
	t.Helper()
	code, body := rawCall(t, base, admin, "GET", "/api/v1/offboarding/export?labels="+url.QueryEscape(labels), nil)
	if code != 200 {
		t.Fatalf("export: %d %s", code, body)
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
	}
	return sb.String()
}
