package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// Planned servicing: plans say which devices need physical work and how
// often, records say what was done. Due dates are worked out from the two
// whenever they are needed, so changing a plan or correcting a record takes
// effect at once and there is nothing to keep in step.
//
// Fleet operators manage any plan; client operators their own client's.
// Whoever has the support role on a device records work on it, whoever's
// plan it is for: the person on site is often the client's. Moving a due
// date changes the plan's schedule, so it takes the plan's operator.

const (
	maxServicePlans       = 500
	maxServiceDevices     = 500 // in one request
	maxChecklistItems     = 50
	maxServicePostpone    = 2 * 366 // days
	deviceServiceRecords  = 200     // on the device page
	warrantyAheadDays     = 60
	warrantyEndedDays     = 30
	serviceListLimit      = 500
	maxServiceListLimit   = 10000
	maxServiceSpanInYears = 10
)

// ---- dates ----

// parseDate reads "2027-01-31" as midnight UTC, the form dates are
// calculated in here.
func parseDate(s string) (time.Time, error) {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil || t.Year() < 2000 || t.Year() > 2200 {
		return time.Time{}, fmt.Errorf("invalid date %q (use YYYY-MM-DD)", s)
	}
	return t, nil
}

// dateIn is the calendar date of a moment in a time zone.
func dateIn(t time.Time, loc *time.Location) time.Time {
	y, m, d := t.In(loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func daysBetween(from, to time.Time) int { return int(to.Sub(from).Hours() / 24) }

// addInterval moves a date by an interval. Months keep the day of the
// month where they can: a month after 31 January is the last of February.
func addInterval(t time.Time, every int, unit string) time.Time {
	switch unit {
	case "days":
		return t.AddDate(0, 0, every)
	case "weeks":
		return t.AddDate(0, 0, 7*every)
	case "years":
		every *= 12
	}
	y, m, d := t.Date()
	first := time.Date(y, m+time.Month(every), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1).Day()
	return first.AddDate(0, 0, min(d, last)-1)
}

// ---- due dates ----

// serviceSchedule is a plan ready to work out due dates for many devices.
type serviceSchedule struct {
	plan     *api.ServicePlan
	loc      *time.Location
	today    time.Time
	firstDue time.Time // zero: none
	remind   int
}

func newServiceSchedule(p *api.ServicePlan, now time.Time) *serviceSchedule {
	ss := &serviceSchedule{plan: p, loc: time.UTC, remind: p.Remind()}
	if p.TimeZone != "" {
		if loc, err := time.LoadLocation(p.TimeZone); err == nil {
			ss.loc = loc
		}
	}
	ss.today = dateIn(now, ss.loc)
	if p.FirstDue != "" {
		ss.firstDue, _ = parseDate(p.FirstDue)
	}
	return ss
}

// serviceCovers reports whether a plan is for a device, whatever state the
// device is in.
func serviceCovers(p *api.ServicePlan, d *api.Device) bool {
	return rollout.Matches(p.Selector, d) && (scopeEmpty(p.ClientScope) || rollout.Matches(p.ClientScope, d))
}

// scheduled is when the plan alone says the device is due: an interval
// after its last service, or its first date if it never had one.
func (ss *serviceSchedule) scheduled(d *api.Device, st store.ServiceState) time.Time {
	if st.LastDone != "" {
		if last, err := parseDate(st.LastDone); err == nil {
			return addInterval(last, ss.plan.Every, ss.plan.Unit)
		}
	}
	enrolled := dateIn(d.EnrolledAt, ss.loc)
	if !ss.firstDue.IsZero() && !enrolled.After(ss.firstDue) {
		return ss.firstDue
	}
	if made := dateIn(ss.plan.CreatedAt, ss.loc); made.After(enrolled) {
		enrolled = made
	}
	return addInterval(enrolled, ss.plan.Every, ss.plan.Unit)
}

// due is the date the device is due, allowing for a postponement. One
// lasts until the device is next serviced.
func (ss *serviceSchedule) due(d *api.Device, st store.ServiceState) (due time.Time, postponed bool) {
	due = ss.scheduled(d, st)
	if st.PostponedUntil == "" || (st.LastDone != "" && st.LastDone >= st.PostponedOn) {
		return due, false
	}
	if until, err := parseDate(st.PostponedUntil); err == nil && until.After(due) {
		return until, true
	}
	return due, false
}

func (ss *serviceSchedule) state(due time.Time) (state string, days int) {
	days = daysBetween(ss.today, due)
	switch {
	case days < 0:
		return api.ServiceOverdue, days
	case days <= ss.remind:
		return api.ServiceSoon, days
	}
	return api.ServiceOK, days
}

// serviceDue is one device's servicing under one plan.
type serviceDue struct {
	device    *api.Device
	plan      *api.ServicePlan
	due       time.Time
	state     string
	days      int
	postponed bool
	lastDone  string
}

func (x serviceDue) before(y serviceDue) int {
	return cmp.Or(x.due.Compare(y.due), cmp.Compare(x.device.Name, y.device.Name), cmp.Compare(x.device.ID, y.device.ID),
		cmp.Compare(x.plan.Name, y.plan.Name), cmp.Compare(x.plan.ID, y.plan.ID))
}

// serviceDues works out the servicing of devices in service under every
// enabled plan. Spares, devices in repair and retired ones aren't due:
// a spare that goes back into service is due from its own dates again.
func (s *Server) serviceDues(ctx context.Context, devs []*api.Device, now time.Time) ([]serviceDue, error) {
	plans, err := s.store.ListServicePlans(ctx)
	if err != nil || len(plans) == 0 {
		return nil, err
	}
	states, err := s.store.ServiceStates(ctx)
	if err != nil {
		return nil, err
	}
	var out []serviceDue
	for _, p := range plans {
		if !p.Enabled {
			continue
		}
		ss := newServiceSchedule(p, now)
		for _, d := range devs {
			if !d.Alerting() || !serviceCovers(p, d) {
				continue
			}
			st := states[store.ServiceKey{PlanID: p.ID, DeviceID: d.ID}]
			x := serviceDue{device: d, plan: p, lastDone: st.LastDone}
			x.due, x.postponed = ss.due(d, st)
			x.state, x.days = ss.state(x.due)
			out = append(out, x)
		}
	}
	return out, nil
}

// serviceItem is what p sees of a due service.
func (s *Server) serviceItem(p *principal, x serviceDue) api.ServiceItem {
	it := api.ServiceItem{DeviceID: x.device.ID, DeviceName: x.device.Name, Customer: s.customerOfDevice(x.device),
		PlanID: x.plan.ID, PlanName: x.plan.Name, Due: x.due.Format(time.DateOnly), DaysLeft: x.days, State: x.state,
		LastDone: x.lastDone, Postponed: x.postponed}
	if x.device.Inventory != nil {
		it.Location = x.device.Inventory.Location
	}
	if from := p.historyFrom(x.device); !from.IsZero() && it.LastDone <= from.UTC().Format(time.DateOnly) {
		it.LastDone = "" // the previous customer's, or may be: dates have no time
	}
	return it
}

// planInfos describes the plans of some items to whoever does the work.
// Like the vendor's maintenance, a vendor's plan shows a client its name and
// what the work is, not who made it or which other devices it is for.
func planInfos(p *principal, dues []serviceDue) []api.ServicePlanInfo {
	out := []api.ServicePlanInfo{}
	seen := map[string]bool{}
	for _, x := range dues {
		if seen[x.plan.ID] {
			continue
		}
		seen[x.plan.ID] = true
		_, edit := clientObjectAccess(p, x.plan.ClientScope)
		out = append(out, api.ServicePlanInfo{ID: x.plan.ID, Name: x.plan.Name, Instructions: x.plan.Instructions,
			Checklist: x.plan.Checklist, CanPostpone: edit})
	}
	return out
}

func (c *serviceCounter) add(x serviceDue) {
	c.devices[x.device.ID] = true
	switch x.state {
	case api.ServiceOverdue:
		c.overdue++
	case api.ServiceSoon:
		c.soon++
	}
}

type serviceCounter struct {
	devices       map[string]bool
	overdue, soon int
}

func newServiceCounter() *serviceCounter { return &serviceCounter{devices: map[string]bool{}} }

func (c *serviceCounter) counts() api.ServiceCounts {
	return api.ServiceCounts{Devices: len(c.devices), Overdue: c.overdue, Soon: c.soon}
}

func (s *Server) devicesInView(ctx context.Context, p *principal) ([]*api.Device, error) {
	all, err := s.store.ListAllDevices(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(d *api.Device) bool { return !p.inView(d) }), nil
}

// handleServicing lists what is due: ?state=due (overdue or soon, the
// default), overdue, or all; ?plan=ID; ?limit=.
func (s *Server) handleServicing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, q := principalFrom(ctx), r.URL.Query()
	want := cmp.Or(q.Get("state"), "due")
	if !slices.Contains([]string{"due", api.ServiceOverdue, "all"}, want) {
		writeError(w, http.StatusBadRequest, "state must be due, overdue or all")
		return
	}
	limit := serviceListLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxServiceListLimit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be between 1 and %d", maxServiceListLimit))
			return
		}
		limit = n
	}
	devs, err := s.devicesInView(ctx, p)
	if err != nil {
		s.internalError(w, err)
		return
	}
	now := s.now()
	dues, err := s.serviceDues(ctx, devs, now)
	if err != nil {
		s.internalError(w, err)
		return
	}
	n := newServiceCounter()
	shown := []serviceDue{}
	for _, x := range dues {
		if id := q.Get("plan"); id != "" && x.plan.ID != id {
			continue
		}
		n.add(x)
		if want == "all" || x.state == want || (want == "due" && x.state != api.ServiceOK) {
			shown = append(shown, x)
		}
	}
	slices.SortFunc(shown, serviceDue.before)
	out := api.Servicing{Counts: n.counts(), Items: []api.ServiceItem{}, Warranties: s.warranties(devs, now)}
	if len(shown) > limit {
		shown, out.Truncated = shown[:limit], true
	}
	for _, x := range shown {
		out.Items = append(out.Items, s.serviceItem(p, x))
	}
	out.Plans = planInfos(p, shown)
	writeJSON(w, http.StatusOK, out)
}

// warranties are the devices whose warranty ended in the last 30 days or
// ends in the next 60: long enough to claim, renew or plan a replacement.
func (s *Server) warranties(devs []*api.Device, now time.Time) []api.WarrantyItem {
	today := dateIn(now, time.UTC)
	out := []api.WarrantyItem{}
	for _, d := range devs {
		if days, ok := warrantyLeft(d, today); ok && days <= warrantyAheadDays && days >= -warrantyEndedDays {
			out = append(out, api.WarrantyItem{DeviceID: d.ID, DeviceName: d.Name, Customer: s.customerOfDevice(d),
				Until: d.Inventory.WarrantyUntil, DaysLeft: days})
		}
	}
	slices.SortFunc(out, func(a, b api.WarrantyItem) int {
		return cmp.Or(cmp.Compare(a.Until, b.Until), cmp.Compare(a.DeviceName, b.DeviceName), cmp.Compare(a.DeviceID, b.DeviceID))
	})
	return out
}

// warrantyLeft is how many days of warranty a device has left (negative:
// ended that long ago), if a date is recorded and it isn't retired.
func warrantyLeft(d *api.Device, today time.Time) (int, bool) {
	if d.Inventory == nil || d.Inventory.WarrantyUntil == "" || d.Lifecycle == api.LifecycleRetired {
		return 0, false
	}
	until, err := parseDate(d.Inventory.WarrantyUntil)
	if err != nil {
		return 0, false
	}
	return daysBetween(today, until), true
}

func (s *Server) handleDeviceServicing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	p := principalFrom(ctx)
	dues, err := s.serviceDues(ctx, []*api.Device{d}, s.now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	slices.SortFunc(dues, serviceDue.before)
	out := api.DeviceServicing{Items: []api.ServiceItem{}, Plans: planInfos(p, dues)}
	for _, x := range dues {
		out.Items = append(out.Items, s.serviceItem(p, x))
	}
	if out.Records, err = s.store.DeviceServiceRecords(ctx, d.ID, p.historyFrom(d), deviceServiceRecords+1); err != nil {
		s.internalError(w, err)
		return
	}
	if len(out.Records) > deviceServiceRecords {
		out.Records, out.Truncated = out.Records[:deviceServiceRecords], true
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- plans ----

func (s *Server) handleListServicePlans(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	plans, err := s.store.ListServicePlans(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs, err := s.devicesInView(ctx, p)
	if err != nil {
		s.internalError(w, err)
		return
	}
	dues, err := s.serviceDues(ctx, devs, s.now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	byPlan := map[string]*serviceCounter{}
	for _, x := range dues {
		if byPlan[x.plan.ID] == nil {
			byPlan[x.plan.ID] = newServiceCounter()
		}
		byPlan[x.plan.ID].add(x)
	}
	out := []*api.ServicePlan{}
	for _, pl := range plans {
		if see, _ := clientObjectAccess(p, pl.ClientScope); !see {
			continue
		}
		pl.Counts = &api.ServiceCounts{}
		if n := byPlan[pl.ID]; n != nil {
			*pl.Counts = n.counts()
		}
		out = append(out, pl)
	}
	writeJSON(w, http.StatusOK, out)
}

// checkServicePlan validates a plan's settings.
func checkServicePlan(p *api.ServicePlan) error {
	p.Name, p.Instructions = strings.TrimSpace(p.Name), strings.TrimSpace(p.Instructions)
	maxEvery := map[string]int{"days": 3653, "weeks": 522, "months": 120, "years": maxServiceSpanInYears}[p.Unit]
	switch {
	case p.Name == "" || len(p.Name) > 100:
		return errors.New("give the plan a name (up to 100 characters)")
	case len(p.Instructions) > 4000:
		return errors.New("instructions are limited to 4000 characters")
	case maxEvery == 0:
		return errors.New("unit must be days, weeks, months or years")
	case p.Every < 1 || p.Every > maxEvery:
		return fmt.Errorf("every must be between 1 and %d %s", maxEvery, p.Unit)
	case p.RemindDays != nil && (*p.RemindDays < 0 || *p.RemindDays > 365):
		return errors.New("remind_days must be between 0 and 365")
	case len(p.Checklist) > maxChecklistItems:
		return fmt.Errorf("a checklist has at most %d items", maxChecklistItems)
	case len(p.Selector.DeviceIDs) > 1000:
		return errors.New("at most 1000 device IDs; use labels or a group for more")
	}
	if p.TimeZone != "" {
		if _, err := time.LoadLocation(p.TimeZone); err != nil || p.TimeZone == "Local" {
			return fmt.Errorf("unknown time zone %q (use a name like Asia/Singapore)", p.TimeZone)
		}
	}
	if p.FirstDue != "" {
		if _, err := parseDate(p.FirstDue); err != nil {
			return fmt.Errorf("first_due: %w", err)
		}
	}
	seen := map[string]bool{}
	for i, it := range p.Checklist {
		it = strings.TrimSpace(it)
		if it == "" || len(it) > 200 {
			return errors.New("checklist items need 1 to 200 characters")
		}
		if seen[it] {
			return fmt.Errorf("the checklist has %q twice", it)
		}
		seen[it], p.Checklist[i] = true, it
	}
	return validLabels(p.Selector.Labels)
}

// checkServiceSelector checks the devices a plan names, by group or ID.
// Devices it named before (had) may have been removed since; they don't stop
// other changes.
func (s *Server) checkServiceSelector(w http.ResponseWriter, r *http.Request, sel api.Selector, had []string) bool {
	if !s.groupExists(w, r, sel) {
		return false
	}
	for _, id := range sel.DeviceIDs {
		if slices.Contains(had, id) {
			continue
		}
		d, err := s.store.GetDevice(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !principalFrom(r.Context()).sees(d)) {
			writeError(w, http.StatusBadRequest, "unknown device "+id)
			return false
		} else if err != nil {
			s.internalError(w, err)
			return false
		}
	}
	return true
}

func (s *Server) handleCreateServicePlan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	pl := api.ServicePlan{Enabled: true}
	if !readJSON(w, r, &pl) {
		return
	}
	if err := checkServicePlan(&pl); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.checkServiceSelector(w, r, pl.Selector, nil) {
		return
	}
	if api.RoleRank(p.fleetRole()) >= api.RoleRank(api.RoleOperator) {
		if err := validLabels(pl.ClientScope.Labels); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if pl.ClientScope.Group != "" || pl.ClientScope.Channel != "" || len(pl.ClientScope.DeviceIDs) > 0 {
			writeError(w, http.StatusBadRequest, "a client is named by labels (e.g. customer=acme)")
			return
		}
	} else {
		sc, err := pickClientScope(p, pl.ClientScope, false, "service plans")
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		pl.ClientScope = sc
	}
	existing, err := s.store.ListServicePlans(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(existing) >= maxServicePlans {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d service plans", maxServicePlans))
		return
	}
	now := s.now()
	pl.ID, pl.CreatedBy, pl.CreatedAt, pl.UpdatedAt, pl.Counts = newID("svp"), p.name, now, now, nil
	if err := s.store.PutServicePlan(ctx, &pl); err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "service.plan_created", "", "", fmt.Sprintf("service plan %q created: %s", pl.Name, describeServicePlan(&pl)))
	writeJSON(w, http.StatusCreated, pl)
}

func describeInterval(p *api.ServicePlan) string {
	if p.Every == 1 {
		return "every " + strings.TrimSuffix(p.Unit, "s")
	}
	return fmt.Sprintf("every %d %s", p.Every, p.Unit)
}

func describeServicePlan(p *api.ServicePlan) string {
	return describeInterval(p) + " for " + cmp.Or(describeSelector(p.Selector), "every device")
}

func (s *Server) loadServicePlan(w http.ResponseWriter, r *http.Request) (*api.ServicePlan, bool) {
	pl, err := s.store.GetServicePlan(r.Context(), r.PathValue("id"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return nil, false
	}
	see, edit := false, false
	if err == nil {
		see, edit = clientObjectAccess(principalFrom(r.Context()), pl.ClientScope)
	}
	if !see {
		writeError(w, http.StatusNotFound, "service plan not found")
		return nil, false
	}
	if !edit {
		writeError(w, http.StatusForbidden, "you can't change this service plan")
		return nil, false
	}
	return pl, true
}

func (s *Server) handleUpdateServicePlan(w http.ResponseWriter, r *http.Request) {
	old, ok := s.loadServicePlan(w, r)
	if !ok {
		return
	}
	pl := api.ServicePlan{Enabled: old.Enabled}
	if !readJSON(w, r, &pl) {
		return
	}
	if err := checkServicePlan(&pl); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.checkServiceSelector(w, r, pl.Selector, old.Selector.DeviceIDs) {
		return
	}
	// Whose plan it is doesn't change.
	pl.ID, pl.ClientScope, pl.CreatedBy, pl.CreatedAt, pl.UpdatedAt, pl.Counts = old.ID, old.ClientScope, old.CreatedBy, old.CreatedAt, s.now(), nil
	if err := s.store.PutServicePlan(r.Context(), &pl); err != nil {
		s.internalError(w, err)
		return
	}
	state := "updated"
	if old.Enabled != pl.Enabled {
		state = map[bool]string{true: "enabled", false: "disabled"}[pl.Enabled]
	}
	s.logEvent(r.Context(), "service.plan_updated", "", "", fmt.Sprintf("service plan %q %s: %s", pl.Name, state, describeServicePlan(&pl)))
	writeJSON(w, http.StatusOK, pl)
}

func (s *Server) handleDeleteServicePlan(w http.ResponseWriter, r *http.Request) {
	pl, ok := s.loadServicePlan(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteServicePlan(r.Context(), pl.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	s.logEvent(r.Context(), "service.plan_deleted", "", "", fmt.Sprintf("service plan %q deleted (what was done under it stays in the devices' history)", pl.Name))
	w.WriteHeader(http.StatusNoContent)
}

// ---- records ----

func (s *Server) handleCreateServiceRecords(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.CreateServiceRecordRequest
	if !readJSON(w, r, &req) {
		return
	}
	recs, code, err := s.planServiceRecords(ctx, principalFrom(ctx), req)
	if err != nil {
		if code == http.StatusInternalServerError {
			s.internalError(w, err)
		} else {
			writeError(w, code, err.Error())
		}
		return
	}
	if err := s.store.AddServiceRecords(ctx, recs); err != nil {
		s.internalError(w, err)
		return
	}
	for _, rec := range recs {
		typ := "service.recorded"
		if rec.Kind == api.ServicePostponed {
			typ = "service.postponed"
		}
		s.logEvent(ctx, typ, rec.DeviceID, "", rec.DeviceName+": "+describeServiceRecord(rec))
	}
	writeJSON(w, http.StatusCreated, recs)
}

func describeServiceRecord(r *api.ServiceRecord) string {
	if r.Kind == api.ServicePostponed {
		return fmt.Sprintf("%q postponed to %s: %s", r.Title, r.Until, r.Note)
	}
	msg := fmt.Sprintf("%q done on %s", r.Title, r.Date)
	if r.DoneBy != "" && r.DoneBy != r.CreatedBy {
		msg += " by " + r.DoneBy
	}
	if r.Problems > 0 {
		msg += ", " + plural(r.Problems, "problem") + " found"
	}
	return msg
}

// planServiceRecords checks a request against every device it names and
// returns the records to save. On refusal it returns the HTTP status and why.
func (s *Server) planServiceRecords(ctx context.Context, p *principal, req api.CreateServiceRecordRequest) ([]*api.ServiceRecord, int, error) {
	bad := func(format string, a ...any) ([]*api.ServiceRecord, int, error) {
		return nil, http.StatusBadRequest, fmt.Errorf(format, a...)
	}
	req.Title, req.DoneBy, req.Note = strings.TrimSpace(req.Title), strings.TrimSpace(req.DoneBy), strings.TrimSpace(req.Note)
	req.Kind = cmp.Or(req.Kind, api.ServiceDone)
	postpone := req.Kind == api.ServicePostponed
	switch {
	case !postpone && req.Kind != api.ServiceDone:
		return bad("kind must be done or postponed")
	case len(req.DeviceIDs) == 0 || len(req.DeviceIDs) > maxServiceDevices:
		return bad("name 1 to %d devices in device_ids", maxServiceDevices)
	case len(req.Title) > 100 || len(req.DoneBy) > 100 || len(req.Note) > 4000:
		return bad("title and done_by are limited to 100 characters and note to 4000")
	case req.PlanID == "" && postpone:
		return bad("say which plan's service is postponed (plan_id)")
	case req.PlanID == "" && req.Title == "":
		return bad("say what was done: plan_id, or a title for one-off work")
	case req.PlanID != "" && req.Title != "":
		return bad("title is for one-off work; a plan's service is named after the plan")
	case postpone && (req.Date != "" || len(req.Results) > 0 || req.DoneBy != ""):
		return bad("date, results and done_by describe work that was done, not a postponement")
	case postpone && len(req.Note) < 3:
		return bad("say why it is postponed (note)")
	case !postpone && req.Until != "":
		return bad("until is for postponements")
	}

	now := s.now()
	ss := newServiceSchedule(&api.ServicePlan{}, now) // one-off work: UTC days
	seePlan, editPlan := true, true
	if req.PlanID != "" {
		pl, err := s.store.GetServicePlan(ctx, req.PlanID)
		if errors.Is(err, store.ErrNotFound) {
			return bad("unknown service plan %s", req.PlanID)
		} else if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		ss = newServiceSchedule(pl, now)
		req.Title = pl.Name
		seePlan, editPlan = clientObjectAccess(p, pl.ClientScope)
	}
	date := ss.today
	if req.Date != "" {
		t, err := parseDate(req.Date)
		if err != nil {
			return bad("%v", err)
		}
		// Today somewhere on Earth: whoever records it may be ahead of the plan's time zone.
		if t.After(dateIn(now.Add(14*time.Hour), time.UTC)) {
			return bad("%s is in the future; record work once it's done", req.Date)
		}
		date = t
	}
	var until time.Time
	if postpone {
		var err error
		if until, err = parseDate(req.Until); err != nil {
			return bad("until: %v", err)
		}
		if days := daysBetween(ss.today, until); days < 1 || days > maxServicePostpone {
			return bad("postpone to a day after today, at most 2 years ahead")
		}
	}

	var states map[store.ServiceKey]store.ServiceState
	if postpone {
		var err error
		if states, err = s.store.ServiceStates(ctx); err != nil {
			return nil, http.StatusInternalServerError, err
		}
	}
	role := api.RoleSupport
	if postpone {
		role = api.RoleOperator
	}
	var devs []*api.Device
	seen := map[string]bool{}
	for _, id := range req.DeviceIDs {
		if seen[id] {
			return bad("device %s is named twice", id)
		}
		seen[id] = true
		d, err := s.store.GetDevice(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !p.sees(d)) {
			return bad("unknown device %s", id)
		} else if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		if api.RoleRank(p.roleFor(d)) < api.RoleRank(role) {
			return nil, http.StatusForbidden, fmt.Errorf("this needs the %s role on %s", role, d.Name)
		}
		if d.Lifecycle == api.LifecycleRetired {
			return bad("%s is retired", d.Name)
		}
		if req.PlanID != "" && !serviceCovers(ss.plan, d) {
			if !seePlan {
				return bad("unknown service plan %s", req.PlanID)
			}
			return bad("the plan %q isn't for %s", ss.plan.Name, d.Name)
		}
		devs = append(devs, d)
	}
	if postpone && !editPlan {
		return nil, http.StatusForbidden, errors.New("only whoever manages this plan can move its due dates; ask your vendor")
	}
	if postpone && !ss.plan.Enabled {
		return bad("the plan %q is disabled, so nothing is due under it", ss.plan.Name)
	}
	var results []api.ServiceResult
	problems := 0
	if !postpone {
		var err error
		if results, problems, err = checkServiceResults(ss.plan, req.Results); err != nil {
			return bad("%v", err)
		}
	}

	var recs []*api.ServiceRecord
	for _, d := range devs {
		rec := &api.ServiceRecord{ID: newID("svc"), DeviceID: d.ID, DeviceName: d.Name, PlanID: req.PlanID, Title: req.Title,
			Kind: req.Kind, Date: date.Format(time.DateOnly), DoneBy: req.DoneBy, Note: req.Note, Results: results, Problems: problems,
			CreatedBy: p.name, CreatedAt: now, Vendor: !p.scoped()}
		if postpone {
			st := states[store.ServiceKey{PlanID: req.PlanID, DeviceID: d.ID}]
			// Dates have no time, so a service that day would end the postponement at once.
			if today := date.Format(time.DateOnly); st.LastDone >= today {
				return bad("%s was serviced on %s: it can be postponed from the day after", d.Name, st.LastDone)
			}
			next := ss.scheduled(d, st)
			if st.LastDone >= rec.Date || !until.After(next) {
				return bad("%s is next due on %s anyway; postpone to a later day", d.Name, next.Format(time.DateOnly))
			}
			rec.Until = req.Until
		} else if rec.DoneBy == "" {
			rec.DoneBy = p.name
		}
		recs = append(recs, rec)
	}
	return recs, 0, nil
}

// checkServiceResults matches results to a plan's checklist: one for every
// item, so an item can't be missed without saying so.
func checkServiceResults(pl *api.ServicePlan, results []api.ServiceResult) (out []api.ServiceResult, problems int, err error) {
	byItem, missing := map[string]api.ServiceResult{}, []string{}
	for _, r := range results {
		r.Item, r.Note = strings.TrimSpace(r.Item), strings.TrimSpace(r.Note)
		if !slices.Contains(pl.Checklist, r.Item) {
			return nil, 0, fmt.Errorf("%q isn't on the checklist", r.Item)
		}
		if _, dup := byItem[r.Item]; dup {
			return nil, 0, fmt.Errorf("the checklist item %q has two results", r.Item)
		}
		if !slices.Contains([]string{api.CheckItemOK, api.CheckItemProblem, api.CheckItemSkipped}, r.Result) {
			return nil, 0, fmt.Errorf("the result of %q must be ok, problem or skipped", r.Item)
		}
		if len(r.Note) > 500 {
			return nil, 0, errors.New("notes on checklist items are limited to 500 characters")
		}
		byItem[r.Item] = r
	}
	for _, it := range pl.Checklist {
		r, ok := byItem[it]
		if !ok {
			missing = append(missing, it)
			continue
		}
		if r.Result == api.CheckItemProblem {
			problems++
		}
		out = append(out, r)
	}
	if len(missing) > 0 {
		return nil, 0, fmt.Errorf("no result for %s; every checklist item needs one (ok, problem or skipped)", listSome(missing, 3))
	}
	return out, problems, nil
}

// handleDeleteServiceRecord removes a record entered by mistake; what it
// said stays in the activity log.
func (s *Server) handleDeleteServiceRecord(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	rec, err := s.store.GetServiceRecord(ctx, r.PathValue("id"))
	var d *api.Device
	if err == nil {
		d, err = s.store.GetDevice(ctx, rec.DeviceID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	if err != nil || !p.sees(d) || (!p.historyFrom(d).IsZero() && !rec.CreatedAt.After(p.historyFrom(d))) {
		writeError(w, http.StatusNotFound, "service record not found")
		return
	}
	if !needDeviceRole(w, r, d, api.RoleOperator) {
		return
	}
	if rec.Vendor && p.scoped() {
		writeError(w, http.StatusForbidden, "your vendor recorded this; ask them to correct it")
		return
	}
	if err := s.store.DeleteServiceRecord(ctx, rec.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "service.record_deleted", d.ID, "", fmt.Sprintf("%s: service record deleted (%s; entered by %s)", d.Name, describeServiceRecord(rec), rec.CreatedBy))
	w.WriteHeader(http.StatusNoContent)
}
