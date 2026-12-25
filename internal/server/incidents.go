package server

import (
	"cmp"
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

// incidents groups firing alerts into incidents: a site outage alert with
// the device alerts grouped under it, and otherwise alerts of one rule with
// the same reason that started within incidentWindow of each other (a
// chain: each within the window of the one before). Most severe first.
func incidents(alerts []*api.Alert) []api.Incident {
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
	type group struct {
		api.Incident
		devices map[string]bool
		last    time.Time // the latest start, for chaining
		reason  string
	}
	var groups []*group
	byKey := map[string]*group{}
	open := map[string]*group{} // rule + reason -> the latest cluster
	add := func(g *group, a *api.Alert) {
		g.Alerts++
		if a.AckedAt != nil {
			g.Acked++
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
			}
		}
		if g.RootAlertID == "" {
			g.Summary = a.Summary // the latest so far
		}
	}
	get := func(key string, a *api.Alert) *group {
		g := byKey[key]
		if g == nil {
			g = &group{Incident: api.Incident{Key: key, Condition: a.Condition, RuleName: a.RuleName, Severity: api.HealthOK,
				DeviceNames: []string{}}, devices: map[string]bool{}}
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
				g.reason = reason
				open[ck] = g
			}
			add(g, a)
		}
	}
	out := make([]api.Incident, 0, len(groups))
	for _, g := range groups {
		g.Devices = len(g.devices)
		g.Title = g.RuleName
		if g.Title == "" {
			g.Title = g.Condition
		}
		if g.RootAlertID == "" && g.Alerts > 1 {
			g.Summary = fmt.Sprintf("%d alerts on %d devices: %s", g.Alerts, g.Devices, describeReason(g.Condition, g.reason))
		}
		out = append(out, g.Incident)
	}
	slices.SortFunc(out, func(a, b api.Incident) int {
		return cmp.Or(
			api.HealthRank(b.Severity)-api.HealthRank(a.Severity),
			boolRank(a.Acked == a.Alerts)-boolRank(b.Acked == b.Alerts), // unacknowledged first
			b.Alerts-a.Alerts,
			b.StartedAt.Compare(a.StartedAt),
			strings.Compare(a.Key, b.Key))
	})
	return out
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
	msg := a.Summary
	if a.DeviceName != "" && strings.HasPrefix(msg, a.DeviceName) {
		msg = strings.TrimLeft(strings.TrimPrefix(msg, a.DeviceName), ": ")
	}
	return failureReason(msg)
}

func describeReason(condition, reason string) string {
	if condition == api.ConditionDeviceOffline {
		return "not checking in"
	}
	return reason
}

// handleListIncidents lists firing alerts grouped into incidents.
func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	alerts, err := s.store.ListAlerts(r.Context(), true, 10000)
	if err != nil {
		s.internalError(w, err)
		return
	}
	alerts = s.visibleAlerts(r.Context(), principalFrom(r.Context()), alerts)
	writeJSON(w, http.StatusOK, incidents(alerts))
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
