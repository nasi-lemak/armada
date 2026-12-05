package server

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
)

// Configuration drift: devices whose configuration isn't what their
// profiles say, fleet-wide.

// driftEventEvery limits drift events per device and key, so a process
// that keeps rewriting a managed file doesn't flood the activity log.
const driftEventEvery = time.Hour

// noteDrift reports whether a drift event for this device, key and
// change (the files named) is due.
func (s *Server) noteDrift(deviceID, key, what string, now time.Time) bool {
	k := deviceID + "\x00" + key + "\x00" + what
	if v, ok := s.driftNoted.Load(k); ok && now.Sub(v.(time.Time)) < driftEventEvery {
		return false
	}
	s.driftNoted.Store(k, now)
	return true
}

// handleConfigDrift lists configuration that doesn't match its profile.
// Filters: group, label (K=V, repeatable), profile, state.
func (s *Server) handleConfigDrift(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	all, err := s.store.AllDeviceConfig(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	sel := api.Selector{Group: q.Get("group"), Labels: map[string]string{}}
	for _, l := range q["label"] {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			v = "*"
		}
		sel.Labels[k] = v
	}
	byID := map[string]*api.ConfigProfile{}
	for _, p := range profiles {
		byID[p.ID] = p
	}
	wantProfile, wantStates := q.Get("profile"), q["state"]
	rep := api.ConfigDriftReport{Counts: map[string]int{api.ConfigDrifted: 0, api.ConfigFailed: 0, api.ConfigPending: 0, "removing": 0}, Items: []api.ConfigDriftItem{}}
	p := principalFrom(ctx)
	for _, d := range devs {
		if d.Lifecycle == api.LifecycleRetired || !p.inView(d) || !rollout.Matches(sel, d) {
			continue
		}
		s.decorate(d)
		items, configured := configMismatches(profiles, d, all[d.ID])
		if configured {
			rep.Devices++
			if len(items) == 0 {
				rep.Compliant++
			}
		}
		for _, it := range items {
			if wantProfile != "" && it.ProfileID != wantProfile || len(wantStates) > 0 && !slices.Contains(wantStates, it.State) {
				continue
			}
			rep.Counts[it.State]++
			rep.Items = append(rep.Items, it)
		}
	}
	// Drift first (someone changed a device), then failures, then the rest.
	rank := map[string]int{api.ConfigDrifted: 0, api.ConfigFailed: 1, "removing": 2, api.ConfigPending: 3}
	sort.Slice(rep.Items, func(i, j int) bool {
		a, b := rep.Items[i], rep.Items[j]
		if rank[a.State] != rank[b.State] {
			return rank[a.State] < rank[b.State]
		}
		if a.DeviceName != b.DeviceName {
			return a.DeviceName < b.DeviceName
		}
		return a.Key < b.Key
	})
	writeJSON(w, http.StatusOK, rep)
}

// configMismatches lists a device's configuration that doesn't match its
// profiles, and whether any profile applies to it at all.
func configMismatches(profiles []*api.ConfigProfile, d *api.Device, states []api.ConfigState) ([]api.ConfigDriftItem, bool) {
	reported := map[string]api.ConfigState{}
	for _, st := range states {
		reported[st.Key] = st
	}
	var items []api.ConfigDriftItem
	win := winningProfiles(profiles, d)
	for k, prof := range win {
		it := api.ConfigDriftItem{DeviceID: d.ID, DeviceName: d.Name, DeviceStatus: d.Status, Key: k, ProfileID: prof.ID, ProfileName: prof.Name}
		rendered, err := renderConfig(prof, d)
		st, ok := reported[k]
		switch {
		case err != nil:
			it.State, it.Message = api.ConfigFailed, "the profile doesn't render for this device: "+err.Error()
		case !ok || st.Hash != rendered.Hash:
			it.State = api.ConfigPending
		case st.Status == api.ConfigApplied:
			continue
		default:
			it.State, it.Message = st.Status, st.Message
			it.Restoring = st.Status == api.ConfigDrifted && prof.OnDrift != api.DriftReport
		}
		if ok && !st.UpdatedAt.IsZero() {
			t := st.UpdatedAt
			it.Since = &t
		}
		items = append(items, it)
	}
	for k, st := range reported {
		if _, ok := win[k]; !ok {
			t := st.UpdatedAt
			items = append(items, api.ConfigDriftItem{DeviceID: d.ID, DeviceName: d.Name, DeviceStatus: d.Status, Key: k, State: "removing", Since: &t})
		}
	}
	return items, len(win) > 0
}

// configAlertDefault is how long configuration must stay failed or
// drifted before a "config" alert fires, unless the rule says otherwise:
// long enough that drift the server puts straight back doesn't page.
const configAlertDefault = 10 * time.Minute

// configCandidates fires "config" rules for configuration that has been
// failed or drifted for the rule's for_minutes. How long is tracked here
// (failed items are retried, which refreshes their timestamps).
func (s *Server) configCandidates(r *api.AlertRule, profiles []*api.ConfigProfile, devices []*api.Device, states map[string][]api.ConfigState,
	held map[string]bool, now time.Time, seen map[string]bool, want map[string]candidate) {
	limit := configAlertDefault
	if r.ForMinutes > 0 {
		limit = time.Duration(r.ForMinutes) * time.Minute
	}
	for _, d := range devices {
		if !ruleCovers(r, d) || held[d.ID] || !d.Alerting() {
			continue
		}
		items, _ := configMismatches(profiles, d, states[d.ID])
		for _, it := range items {
			if it.State != api.ConfigFailed && it.State != api.ConfigDrifted {
				continue
			}
			track := d.ID + "\x00" + it.Key + "\x00" + it.State
			seen[track] = true
			first, _ := s.configSince.LoadOrStore(track, now)
			if now.Sub(first.(time.Time)) < limit {
				continue
			}
			summary := fmt.Sprintf("%s: configuration %s failed to apply: %s", d.Name, it.Key, it.Message)
			if it.State == api.ConfigDrifted {
				what := "the server is putting the files back, but the device hasn't confirmed it"
				if !it.Restoring {
					what = "left as is (the profile only reports drift)"
				}
				summary = fmt.Sprintf("%s: configuration %s was %s; %s", d.Name, it.Key, it.Message, what)
			}
			k := r.ID + "/" + d.ID + "/" + it.Key
			want[k] = candidate{rule: r, key: k, severity: api.HealthWarning, device: d, summary: summary}
		}
	}
}
