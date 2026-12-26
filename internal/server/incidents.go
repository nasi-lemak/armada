package server

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// incidentWindow is how close together alerts of one rule with the same
// reason must start to count as one incident.
const incidentWindow = 30 * time.Minute

const (
	maxIncidentAlertIDs = 500
	maxIncidentNames    = 20
	maxBulkAck          = 1000
)

// incidentGroup is an incident being put together.
type incidentGroup struct {
	api.Incident
	all     []string // every alert's ID
	devices map[string]bool
	last    time.Time // the latest start, for chaining
	same    bool      // every alert says exactly the same
	only    string    // the summary, while there is one alert
}

// incidents groups firing alerts into incidents: a site outage alert with
// the device alerts grouped under it, and otherwise alerts of one rule with
// the same reason that started within incidentWindow of each other (a
// chain: each within the window of the one before). Most severe first.
func incidents(alerts []*api.Alert) []api.Incident {
	groups := incidentGroups(alerts)
	out := make([]api.Incident, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.Incident)
	}
	return out
}

func incidentGroups(alerts []*api.Alert) []*incidentGroup {
	sorted := slices.Clone(alerts)
	slices.SortFunc(sorted, func(a, b *api.Alert) int {
		return cmp.Or(a.StartedAt.Compare(b.StartedAt), strings.Compare(a.ID, b.ID))
	})
	roots := map[string]bool{}
	for _, a := range sorted {
		if a.GroupedUnder != "" {
			roots[a.GroupedUnder] = true
		}
	}
	var groups []*incidentGroup
	byKey := map[string]*incidentGroup{}
	open := map[string]*incidentGroup{} // rule + reason -> the latest cluster
	add := func(g *incidentGroup, a *api.Alert) {
		g.Alerts++
		g.all = append(g.all, a.ID)
		if a.AckedAt != nil {
			g.Acked++
			if a.AckedBy != "" && !slices.Contains(g.AckedBy, a.AckedBy) {
				g.AckedBy = append(g.AckedBy, a.AckedBy)
			}
		}
		if api.HealthRank(a.Severity) > api.HealthRank(g.Severity) {
			g.Severity = a.Severity
		}
		if g.StartedAt.IsZero() || a.StartedAt.Before(g.StartedAt) {
			g.StartedAt = a.StartedAt
		}
		if a.StartedAt.After(g.last) {
			g.last = a.StartedAt
		}
		if a.UpdatedAt.After(g.UpdatedAt) {
			g.UpdatedAt = a.UpdatedAt
		}
		if len(g.AlertIDs) < maxIncidentAlertIDs {
			g.AlertIDs = append(g.AlertIDs, a.ID)
		}
		if a.DeviceID != "" && !g.devices[a.DeviceID] {
			g.devices[a.DeviceID] = true
			if len(g.DeviceNames) < maxIncidentNames {
				g.DeviceNames = append(g.DeviceNames, cmp.Or(a.DeviceName, a.DeviceID))
				g.DeviceIDs = append(g.DeviceIDs, a.DeviceID)
			}
		}
		if g.RootAlertID == "" {
			g.same = g.same && (g.Summary == "" || withoutDevice(a) == g.Summary)
			g.Summary = withoutDevice(a) // the latest so far
			if g.Alerts == 1 {
				g.only = alertText(a)
			}
		}
	}
	get := func(key string, a *api.Alert) *incidentGroup {
		g := byKey[key]
		if g == nil {
			g = &incidentGroup{Incident: api.Incident{Key: key, Condition: a.Condition, RuleName: a.RuleName, Severity: api.HealthOK,
				DeviceNames: []string{}, DeviceIDs: []string{}}, devices: map[string]bool{}, same: true}
			byKey[key] = g
			groups = append(groups, g)
		}
		return g
	}
	for _, a := range sorted {
		switch {
		case a.GroupedUnder != "":
			add(get(a.GroupedUnder, a), a)
		case roots[a.Key]:
			g := get(a.Key, a)
			g.Condition, g.RuleName = a.Condition, a.RuleName
			add(g, a)
			g.RootAlertID, g.Summary = a.ID, a.Summary
		default:
			reason := alertReason(a)
			ck := a.RuleID + "\x00" + reason
			g := open[ck]
			if g == nil || a.StartedAt.Sub(g.last) > incidentWindow {
				g = get("rule/"+a.RuleID+"/"+a.ID, a)
				open[ck] = g
			}
			add(g, a)
		}
	}
	for _, g := range groups {
		g.Devices = len(g.devices)
		g.Title = g.RuleName
		if g.Title == "" {
			g.Title = g.Condition
		}
		if g.RootAlertID == "" {
			g.Summary = incidentSummary(g.Incident, g.only, g.same)
		}
	}
	slices.SortFunc(groups, func(a, b *incidentGroup) int {
		return cmp.Or(
			api.HealthRank(b.Severity)-api.HealthRank(a.Severity),
			boolRank(a.Acked == a.Alerts)-boolRank(b.Acked == b.Alerts), // unacknowledged first
			b.Alerts-a.Alerts,
			b.StartedAt.Compare(a.StartedAt),
			strings.Compare(a.Key, b.Key))
	})
	return groups
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// alertReason is what an alert says without the device it is about, with
// numbers and identifiers normalised, so the same problem on several
// devices has one reason. Every offline device has the same one.
func alertReason(a *api.Alert) string {
	if a.Condition == api.ConditionDeviceOffline {
		return "offline"
	}
	return failureReason(withoutDevice(a))
}

// withoutDevice is an alert's summary without the device's name in front.
func withoutDevice(a *api.Alert) string {
	if a.DeviceName != "" && strings.HasPrefix(a.Summary, a.DeviceName) {
		return strings.TrimLeft(strings.TrimPrefix(a.Summary, a.DeviceName), ": ")
	}
	return a.Summary
}

// incidentSummary says what an incident without a site outage is: the only
// alert's text, or what its alerts have in common. Where they differ in the
// numbers, the latest one stands as an example.
func incidentSummary(inc api.Incident, only string, same bool) string {
	if inc.Alerts == 1 {
		return only
	}
	what := inc.Summary
	if _, site, ok := strings.Cut(inc.Key, "/"); ok && strings.Contains(site, "=") {
		// Part of a site outage whose own alert the reader can't see.
		return countOf(inc.Devices, "device", "devices") + " at " + site + ": not checking in"
	}
	switch {
	case inc.Condition == api.ConditionDeviceOffline:
		what = "not checking in"
	case !same:
		what = "for example " + what
	}
	if inc.Devices == 0 {
		return fmt.Sprintf("%d alerts: %s", inc.Alerts, what)
	}
	return countOf(inc.Devices, "device", "devices") + ": " + what
}

// nameCustomers fills in whose devices each incident is about.
func (s *Server) nameCustomers(incs []api.Incident, alerts []*api.Alert, customerOf func(deviceID string) string) {
	if s.cfg.CustomerLabel == "" {
		return
	}
	device := make(map[string]string, len(alerts)) // alert -> device
	for _, a := range alerts {
		device[a.ID] = a.DeviceID
	}
	for i := range incs {
		t := customerTally{}
		seen := map[string]bool{}
		for _, id := range incs[i].AlertIDs {
			if d := device[id]; d != "" && !seen[d] {
				seen[d] = true
				if c := customerOf(d); c != "" {
					t.add(c)
				}
			}
		}
		incs[i].Customers = t.top()
	}
}

// linkRunbooks fills in each incident's runbook: its rule's own, or
// Armada's for that kind of alert.
func (s *Server) linkRunbooks(ctx context.Context, incs []api.Incident) error {
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	own := map[string]*api.AlertRule{}
	for _, r := range rules {
		own[r.Condition+"\x00"+r.Name] = r
	}
	for i := range incs {
		r := own[incs[i].Condition+"\x00"+incs[i].RuleName]
		if r == nil {
			r = &api.AlertRule{Condition: incs[i].Condition}
		}
		incs[i].RunbookURL = runbookURL(r, "")
	}
	return nil
}

// handleListIncidents lists firing alerts grouped into incidents.
func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	alerts, err := s.store.ListAlerts(r.Context(), true, 10000)
	if err != nil {
		s.internalError(w, err)
		return
	}
	alerts = s.visibleAlerts(r.Context(), principalFrom(r.Context()), alerts)
	devs, err := s.store.ListDevices(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	customer := make(map[string]string, len(devs))
	for _, d := range devs {
		customer[d.ID] = d.Labels[s.cfg.CustomerLabel]
	}
	incs := incidents(alerts)
	s.nameCustomers(incs, alerts, func(id string) string { return customer[id] })
	if err := s.linkRunbooks(r.Context(), incs); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, incs)
}

// handleBulkAck acknowledges several firing alerts at once (an incident's).
// Each is checked as if acknowledged on its own; those the caller may not
// acknowledge, or that are not firing, are skipped with a reason.
func (s *Server) handleBulkAck(w http.ResponseWriter, r *http.Request) {
	var req api.BulkAckRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	switch {
	case len(req.Note) > 500:
		writeError(w, http.StatusBadRequest, "note is limited to 500 characters")
		return
	case len(req.IDs) == 0:
		writeError(w, http.StatusBadRequest, "ids is required")
		return
	case len(req.IDs) > maxBulkAck:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d alerts at once", maxBulkAck))
		return
	}
	res := api.BulkAckResult{Acked: []string{}, Skipped: []api.BulkAckSkip{}}
	seen := map[string]bool{}
	for _, id := range req.IDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, code, msg := s.alertForAck(r.Context(), id)
		switch {
		case code == http.StatusInternalServerError:
			s.internalError(w, fmt.Errorf("acknowledge %s: %s", id, msg))
			return
		case code != 0:
			res.Skipped = append(res.Skipped, api.BulkAckSkip{ID: id, Reason: msg})
			continue
		case a.AckedAt != nil:
			res.Skipped = append(res.Skipped, api.BulkAckSkip{ID: id, Reason: "already acknowledged by " + a.AckedBy})
			continue
		}
		if err := s.ackAlert(r.Context(), a, req.Note); err != nil {
			s.internalError(w, err)
			return
		}
		res.Acked = append(res.Acked, id)
	}
	writeJSON(w, http.StatusOK, res)
}
