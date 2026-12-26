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
	"github.com/nasi-lemak/armada/internal/store"
)

const (
	incidentLookback    = 24 * time.Hour // how far before an incident to look for changes
	maxIncidentChanges  = 40
	maxIncidentNote     = 4000
	incidentQueryDevs   = 500
	maxCommonTraits     = 8
	commonMinShare      = 0.8 // of the affected devices have it
	commonMaxOtherShare = 0.5 // of the others may
)

// errAlertNotFound is an alert that isn't there, or not for the caller.
var errAlertNotFound = errors.New("alert not found")

// incidentAround works out the incident an alert belongs to from every
// alert that could be part of it, resolved ones included: so a link keeps
// working once devices recover, and it shows which did.
func (s *Server) incidentAround(ctx context.Context, p *principal, alertID string) (*api.Incident, []*api.Alert, error) {
	a, err := s.store.GetAlert(ctx, alertID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, errAlertNotFound
	} else if err != nil {
		return nil, nil, err
	}
	all, err := s.store.ListAlerts(ctx, false, 10000)
	if err != nil {
		return nil, nil, err
	}
	if !slices.ContainsFunc(all, func(x *api.Alert) bool { return x.ID == a.ID }) {
		all = append(all, a)
	}
	all = s.visibleAlerts(ctx, p, all)
	i := slices.IndexFunc(all, func(x *api.Alert) bool { return x.ID == alertID })
	if i < 0 {
		return nil, nil, errAlertNotFound
	}
	a = all[i] // as the caller may see it

	// The site outage it is, or is part of, happened at one time: a later
	// one at the same site has the same key but is another incident.
	rootKey := a.GroupedUnder
	if a.Condition == api.ConditionSiteOutage {
		rootKey = a.Key
	}
	var from, until time.Time // of the outage
	if rootKey != "" {
		from, until = a.StartedAt.Add(-incidentLookback), a.StartedAt.Add(incidentLookback)
		var root *api.Alert
		for _, x := range all {
			if x.Key == rootKey && !x.StartedAt.After(a.StartedAt.Add(incidentWindow)) && (root == nil || x.StartedAt.After(root.StartedAt)) {
				root = x
			}
		}
		if root != nil {
			from, until = root.StartedAt.Add(-incidentWindow), s.now().Add(time.Minute)
			if root.ResolvedAt != nil {
				until = *root.ResolvedAt
			}
		}
	}
	var near []*api.Alert
	for _, x := range all {
		if rootKey != "" {
			if (x.Key == rootKey || x.GroupedUnder == rootKey) && !x.StartedAt.Before(from) && !x.StartedAt.After(until) {
				near = append(near, x)
			}
			continue
		}
		if x.GroupedUnder == "" && x.RuleID == a.RuleID && alertReason(x) == alertReason(a) && x.StartedAt.Sub(a.StartedAt).Abs() <= incidentLookback {
			near = append(near, x)
		}
	}
	byID := make(map[string]*api.Alert, len(near))
	for _, x := range near {
		byID[x.ID] = x
	}
	for _, g := range incidentGroups(near) {
		if !slices.Contains(g.all, a.ID) {
			continue
		}
		members := make([]*api.Alert, 0, len(g.all))
		for _, id := range g.all {
			members = append(members, byID[id])
		}
		return &g.Incident, members, nil
	}
	return nil, nil, errAlertNotFound
}

func (s *Server) loadIncident(w http.ResponseWriter, r *http.Request) (*api.Incident, []*api.Alert, bool) {
	inc, alerts, err := s.incidentAround(r.Context(), principalFrom(r.Context()), r.PathValue("alert"))
	if errors.Is(err, errAlertNotFound) {
		writeError(w, http.StatusNotFound, "no such alert; resolved alerts are kept for a while only")
		return nil, nil, false
	} else if err != nil {
		s.internalError(w, err)
		return nil, nil, false
	}
	return inc, alerts, true
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	inc, alerts, ok := s.loadIncident(w, r)
	if !ok {
		return
	}
	det := api.IncidentDetail{Incident: *inc, CanShare: !p.scoped()}
	ids := make([]string, 0, len(alerts))
	affected := map[string]bool{} // device -> an alert about it still fires
	var ended time.Time
	for _, a := range alerts {
		ids = append(ids, a.ID)
		if a.DeviceID != "" {
			affected[a.DeviceID] = affected[a.DeviceID] || a.Status == api.AlertFiring
		}
		if a.Status == api.AlertFiring {
			det.Firing++
		} else if a.ResolvedAt != nil && a.ResolvedAt.After(ended) {
			ended = *a.ResolvedAt
		}
		// One alert stands for all of a rollout's failed updates.
		if a.Condition == api.ConditionUpdateFailed && a.DeploymentID != "" {
			ups, err := s.failedUpdates(ctx, a.DeploymentID)
			if err != nil {
				s.internalError(w, err)
				return
			}
			for _, u := range ups {
				affected[u.DeviceID] = affected[u.DeviceID] || a.Status == api.AlertFiring
			}
		}
		if !p.scoped() {
			det.DeploymentID = cmp.Or(det.DeploymentID, a.DeploymentID)
		}
	}
	if det.Firing == 0 {
		det.ResolvedAt = &ended
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	customer := map[string]string{}
	var hit, rest []*api.Device
	hitCustomers := customerTally{}
	det.Affected = []api.IncidentDevice{}
	for _, d := range devs {
		customer[d.ID] = d.Labels[s.cfg.CustomerLabel]
		firing, isHit := affected[d.ID]
		switch {
		case isHit && p.sees(d):
			hit = append(hit, d)
			hitCustomers.add(customer[d.ID])
			if len(det.Affected) < maxIncidentAlertIDs {
				det.Affected = append(det.Affected, api.IncidentDevice{ID: d.ID, Name: d.Name, Recovered: !firing})
			}
		case p.sees(d) && d.Alerting() && d.ParentID == "":
			rest = append(rest, d)
		}
	}
	one := []api.Incident{det.Incident}
	s.nameCustomers(one, alerts, func(id string) string { return customer[id] })
	if err := s.linkRunbooks(ctx, one); err != nil {
		s.internalError(w, err)
		return
	}
	det.Incident = one[0]
	if len(hit) > det.Devices {
		det.Devices = len(hit)
		if s.cfg.CustomerLabel != "" {
			det.Customers = hitCustomers.top()
		}
	}
	det.Common, det.Compared = commonTraits(hit, rest), len(rest)
	det.ChangesFrom = inc.StartedAt.Add(-incidentLookback)
	if det.Before, err = s.changesBefore(ctx, p, hit, det.ChangesFrom, inc.StartedAt); err != nil {
		s.internalError(w, err)
		return
	}
	notes, err := s.store.AlertNotes(ctx, ids)
	if err != nil {
		s.internalError(w, err)
		return
	}
	det.Notes = notes
	if p.scoped() {
		det.Notes = slices.DeleteFunc(notes, func(n api.IncidentNote) bool { return !n.Shared })
	}
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	byRule := map[string]*api.AlertRule{}
	for _, ru := range rules {
		byRule[ru.ID] = ru
	}
	slices.SortStableFunc(alerts, func(a, b *api.Alert) int {
		rank := func(x *api.Alert) int {
			return 2*boolRank(x.Status != api.AlertFiring) + boolRank(x.ID != inc.RootAlertID)
		}
		return rank(a) - rank(b)
	})
	det.AlertList = alerts[:min(len(alerts), maxIncidentAlertIDs)]
	for _, a := range det.AlertList {
		ru := byRule[a.RuleID]
		if ru == nil {
			ru = &api.AlertRule{Condition: a.Condition}
		}
		a.RunbookURL = runbookURL(ru, "")
	}
	writeJSON(w, http.StatusOK, det)
}

// commonTraits finds what most of the affected devices have and most of the
// others don't. With one device there is nothing to have in common.
func commonTraits(hit, rest []*api.Device) []api.CommonTrait {
	out := []api.CommonTrait{}
	if len(hit) < 2 {
		return out
	}
	traits := func(d *api.Device) []api.CommonTrait {
		t := []api.CommonTrait{{Kind: "platform", Name: "platform", Value: d.Info.OS + "/" + d.Info.Arch}}
		add := func(kind, name, v string) {
			if v != "" {
				t = append(t, api.CommonTrait{Kind: kind, Name: name, Value: v})
			}
		}
		add("model", "model", d.Info.Model)
		add("kernel", "kernel", d.Info.Kernel)
		add("channel", "channel", d.Channel)
		for k, v := range d.Labels {
			add("label", k, v)
		}
		for k, v := range d.Packages {
			add("package", k, v)
		}
		return t
	}
	n := map[api.CommonTrait]*[2]int{}
	for side, devs := range [][]*api.Device{hit, rest} {
		for _, d := range devs {
			for _, t := range traits(d) {
				if n[t] == nil {
					if side == 1 {
						continue // no affected device has it
					}
					n[t] = &[2]int{}
				}
				n[t][side]++
			}
		}
	}
	share := func(k, of int) float64 {
		if of == 0 {
			return 0
		}
		return float64(k) / float64(of)
	}
	for t, c := range n {
		if len(rest) > 0 && share(c[0], len(hit)) >= commonMinShare && share(c[1], len(rest)) <= commonMaxOtherShare {
			t.Affected, t.Others = c[0], c[1]
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b api.CommonTrait) int {
		gap := func(t api.CommonTrait) float64 { return share(t.Affected, len(hit)) - share(t.Others, len(rest)) }
		return cmp.Or(cmp.Compare(gap(b), gap(a)), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	return out[:min(len(out), maxCommonTraits)]
}

// Symptoms, sign-ins and reads aren't changes.
var (
	deviceChangeTypes = []string{"update.*", "config.*", "action.*", "self_healing.*", "device.lifecycle", "device.replaced", "device.restored",
		"device.transferred", "device.key_rotated", "device.imported", "device.enrolled", "cert.installed", "cert.renewal_failed", "tunnel.opened"}
	fleetChangeTypes = []string{"config.*", "maintenance.*", "schedule.ran", "rollouts.*", "deployment.created", "deployment.started", "deployment.advanced",
		"deployment.advance", "deployment.override", "deployment.paused", "server.back", "device_group.*", "self_healing_rule.*"}
)

// changesBefore lists what was changed on the affected devices in a period,
// the same change on several devices as one line, and for staff what was
// changed for the fleet.
func (s *Server) changesBefore(ctx context.Context, p *principal, hit []*api.Device, from, to time.Time) ([]api.IncidentChange, error) {
	out := []api.IncidentChange{}
	name := map[string]string{}
	ids := []string{}
	starts := map[string]time.Time{}
	for _, d := range hit[:min(len(hit), incidentQueryDevs)] {
		name[d.ID] = d.Name
		ids = append(ids, d.ID)
		starts[d.ID] = p.historyFrom(d)
	}
	evs, err := s.store.QueryEvents(ctx, store.EventFilter{DeviceIDs: ids, Types: deviceChangeTypes, Since: from, Until: to, ByTime: true}, 2000)
	if err != nil {
		return nil, err
	}
	type group struct {
		i       int
		devices map[string]bool
	}
	seen := map[string]*group{}
	touched := map[string]bool{} // rollouts that did something on these devices
	for _, e := range evs {
		if !e.Time.After(starts[e.DeviceID]) && !starts[e.DeviceID].IsZero() {
			continue
		}
		touched[e.DeploymentID] = true
		title := strings.TrimLeft(strings.TrimPrefix(e.Message, name[e.DeviceID]), ": ")
		key := e.Type + "\x00" + e.DeploymentID + "\x00" + failureReason(title)
		g := seen[key]
		if g == nil {
			c := api.IncidentChange{Time: e.Time, Type: e.Type, Title: title, Actor: e.Actor}
			if !p.scoped() {
				c.DeploymentID = e.DeploymentID
			}
			g = &group{i: len(out), devices: map[string]bool{}}
			seen[key] = g
			out = append(out, c)
		}
		g.devices[e.DeviceID] = true
		out[g.i].Devices = len(g.devices)
	}
	if !p.scoped() {
		evs, err := s.store.QueryEvents(ctx, store.EventFilter{Types: fleetChangeTypes, Since: from, Until: to, ByTime: true}, 500)
		if err != nil {
			return nil, err
		}
		for _, e := range evs {
			// A rollout that didn't reach these devices can't have changed them.
			if e.DeviceID == "" && (e.DeploymentID == "" || touched[e.DeploymentID]) {
				out = append(out, api.IncidentChange{Time: e.Time, Type: e.Type, Title: e.Message, Actor: e.Actor, DeploymentID: e.DeploymentID})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b api.IncidentChange) int { return b.Time.Compare(a.Time) })
	return out[:min(len(out), maxIncidentChanges)], nil
}

func (s *Server) handleAddIncidentNote(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.IncidentNoteRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if req.Text == "" || len(req.Text) > maxIncidentNote {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a note has 1 to %d characters", maxIncidentNote))
		return
	}
	inc, alerts, ok := s.loadIncident(w, r)
	if !ok {
		return
	}
	// The role counts on the devices the incident is about: support for one
	// customer may not write on another's.
	p := principalFrom(ctx)
	devs, err := s.store.ListAllDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	role := map[string]string{}
	for _, d := range devs {
		role[d.ID] = p.roleFor(d)
	}
	var ids []string
	for _, a := range alerts {
		have := p.fleetRole()
		if a.DeviceID != "" && role[a.DeviceID] != "" {
			have = role[a.DeviceID]
		}
		if api.RoleRank(have) >= api.RoleRank(api.RoleSupport) {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		writeError(w, http.StatusForbidden, "writing notes here needs the support role or above")
		return
	}
	n := &api.IncidentNote{ID: newID("not"), At: s.now(), Author: actorName(p), Text: req.Text, Shared: req.Shared || p.scoped()}
	if err := s.store.AddAlertNote(ctx, n, ids); err != nil {
		s.internalError(w, err)
		return
	}
	dev := ""
	if len(inc.DeviceIDs) == 1 {
		dev = inc.DeviceIDs[0]
	}
	// Without the text: the log is open to more people than the note.
	s.logEvent(ctx, "alert.note", dev, "", "investigation note on "+strconv.Quote(inc.Title))
	writeJSON(w, http.StatusCreated, n)
}
