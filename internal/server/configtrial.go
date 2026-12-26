package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// A configuration change can be tried on a few devices first. While the trial
// runs, every other device keeps the version before it (which the trial
// carries). When all its devices have applied the change and stayed well for
// the time asked, everyone gets it. When one fails, goes silent or gets a
// critical health problem, the trial is held until someone decides.

const (
	trialDefaultMinutes = 15
	trialMaxMinutes     = 7 * 24 * 60
	trialMaxDevices     = 50
	// trialPatience is how long trial devices may take to apply a change.
	trialPatience = 30 * time.Minute
)

// profileFor is the version of a profile a device should have: the one before
// for devices that aren't in its trial, or nil if there was none.
func profileFor(p *api.ConfigProfile, dev *api.Device) *api.ConfigProfile {
	if p.Trial == nil || slices.Contains(p.Trial.DeviceIDs, dev.ID) {
		return p
	}
	return p.Trial.Previous
}

// planTrial picks the devices a change is tried on: of those it changes, ones
// that are online, well and not in maintenance, from as many customers as
// possible. It returns nil when nothing changes anywhere.
func (s *Server) planTrial(ctx context.Context, asked *api.ConfigTrial, p *api.ConfigProfile, pv *api.ConfigPreview, devs []*api.Device, now time.Time) (*api.ConfigTrial, error) {
	if asked.Minutes == 0 {
		asked.Minutes = trialDefaultMinutes
	}
	if asked.Minutes < 1 || asked.Minutes > trialMaxMinutes {
		return nil, validationError{fmt.Errorf("watch the trial devices for 1 to %d minutes", trialMaxMinutes)}
	}
	if asked.Devices < 0 || max(asked.Devices, len(asked.DeviceIDs)) > trialMaxDevices {
		return nil, validationError{fmt.Errorf("try it on at most %d devices", trialMaxDevices)}
	}
	changes := map[string]bool{}
	for _, d := range pv.Devices {
		if d.Outcome != api.ConfigPreviewError {
			changes[d.ID] = true
		}
	}
	if len(changes) == 0 {
		return nil, nil
	}
	mn, err := s.activeMaintenance(ctx, now)
	if err != nil {
		return nil, err
	}
	fit := func(d *api.Device) string {
		switch {
		case !changes[d.ID]:
			return "it doesn't change there"
		case s.presence(d, now) != api.DeviceOnline:
			return "it isn't online"
		case d.Health == api.HealthCritical:
			return "it has a critical health problem already"
		case mn.info(d) != nil:
			return "it is in maintenance"
		}
		return ""
	}
	t := &api.ConfigTrial{Minutes: asked.Minutes, StartedAt: &now, StartedBy: principalFrom(ctx).name, State: api.ConfigTrialRunning}
	if len(asked.DeviceIDs) > 0 {
		for _, id := range asked.DeviceIDs {
			i := slices.IndexFunc(devs, func(d *api.Device) bool { return d.ID == id })
			if i < 0 {
				return nil, validationError{fmt.Errorf("no device %s to try it on", id)}
			}
			if why := fit(devs[i]); why != "" {
				return nil, validationError{fmt.Errorf("it can't be tried on %s: %s", devs[i].Name, why)}
			}
			if !slices.Contains(t.DeviceIDs, id) {
				t.DeviceIDs = append(t.DeviceIDs, id)
			}
		}
		return t, nil
	}
	want := cmp.Or(asked.Devices, max(1, min(10, len(changes)/20)))
	byCustomer := map[string][]*api.Device{}
	for _, d := range devs {
		if fit(d) == "" {
			c := d.Labels[s.cfg.CustomerLabel]
			byCustomer[c] = append(byCustomer[c], d)
		}
	}
	// The same devices for the same profile each time, not always the first.
	order := func(d *api.Device) uint64 {
		h := fnv.New64a()
		h.Write([]byte(p.Name + "\x00" + d.ID))
		return h.Sum64()
	}
	customers := sortedKeys(byCustomer)
	for _, c := range customers {
		slices.SortFunc(byCustomer[c], func(a, b *api.Device) int { return cmp.Compare(order(a), order(b)) })
	}
	slices.SortStableFunc(customers, func(a, b string) int { return len(byCustomer[b]) - len(byCustomer[a]) })
	for i := 0; len(t.DeviceIDs) < want; i++ {
		found := false
		for _, c := range customers {
			if i < len(byCustomer[c]) && len(t.DeviceIDs) < want {
				t.DeviceIDs = append(t.DeviceIDs, byCustomer[c][i].ID)
				found = true
			}
		}
		if !found {
			break
		}
	}
	if len(t.DeviceIDs) == 0 {
		return nil, validationError{errors.New("there is no device to try it on: none it changes is online, well and outside maintenance")}
	}
	return t, nil
}

// startTrial sets p.Trial from what a save asks for, keeping the version the
// other devices have (old: the profile as saved now, or nil). A trial echoed
// back by a client is dropped: the save is then for everyone.
func (s *Server) startTrial(w http.ResponseWriter, r *http.Request, old, p *api.ConfigProfile) bool {
	ctx := r.Context()
	asked := p.Trial
	p.Trial = nil
	if asked == nil || asked.StartedAt != nil {
		return true
	}
	var previous *api.ConfigProfile
	switch {
	case old != nil && old.Trial != nil:
		previous = old.Trial.Previous // that one was never everywhere
	case old != nil:
		cp := *old
		previous = &cp
	}
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		s.internalError(w, err)
		return false
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return false
	}
	after := slices.DeleteFunc(slices.Clone(profiles), func(q *api.ConfigProfile) bool { return q.ID == p.ID })
	t, err := s.planTrial(ctx, asked, p, s.previewConfig(devs, old, p, profiles, append(after, p)), devs, s.now())
	var ve validationError
	if errors.As(err, &ve) {
		writeError(w, http.StatusBadRequest, ve.Error())
		return false
	} else if err != nil {
		s.internalError(w, err)
		return false
	}
	if t != nil {
		t.Previous = previous
		p.Trial = t
	}
	return true
}

// evaluateTrials moves configuration trials on: to everyone, or on hold.
func (s *Server) evaluateTrials(ctx context.Context, now time.Time) error {
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(profiles, func(p *api.ConfigProfile) bool {
		return p.Trial != nil && p.Trial.State == api.ConfigTrialRunning
	}) {
		return nil
	}
	mn, err := s.activeMaintenance(ctx, now)
	if err != nil {
		return err
	}
	for _, p := range profiles {
		if p.Trial == nil || p.Trial.State != api.ConfigTrialRunning {
			continue
		}
		if err := s.evaluateTrial(ctx, p, profiles, mn, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) evaluateTrial(ctx context.Context, p *api.ConfigProfile, profiles []*api.ConfigProfile, mn *maintenanceNow, now time.Time) error {
	t := *p.Trial
	var failed, silent, sick, waiting []string
	var failure string
	done := 0
	keys := trialKeys(p)
	for _, id := range t.DeviceIDs {
		d, err := s.store.GetDevice(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if d.Lifecycle == api.LifecycleRetired {
			continue
		}
		states, err := s.store.DeviceConfig(ctx, id)
		if err != nil {
			return err
		}
		ok := true
		win := winningProfiles(profiles, d)
		for _, k := range keys {
			i := slices.IndexFunc(states, func(st api.ConfigState) bool { return st.Key == k })
			w := win[k]
			if w == nil {
				ok = ok && i < 0 // removed there
				continue
			}
			it, err := renderConfig(w, d)
			switch {
			case err != nil:
				failed, ok = append(failed, d.Name), false
				failure = cmp.Or(failure, err.Error())
			case i < 0 || states[i].Hash != it.Hash:
				ok = false
			case states[i].Status == api.ConfigFailed:
				failed, ok = append(failed, d.Name), false
				failure = cmp.Or(failure, states[i].Message)
			}
		}
		switch {
		case s.presence(d, now) == api.DeviceOffline && mn.info(d) == nil:
			silent = append(silent, d.Name)
		case d.Health == api.HealthCritical:
			sick = append(sick, d.Name)
		case ok && s.presence(d, now) == api.DeviceOnline:
			done++
		default:
			waiting = append(waiting, d.Name)
		}
	}
	started := p.UpdatedAt
	if t.StartedAt != nil {
		started = *t.StartedAt
	}
	var why []string
	if len(failed) > 0 {
		w := listSome(failed, 3) + " couldn't apply it"
		if failure != "" {
			w += " (" + truncate(firstLineOf(failure), 200) + ")"
		}
		why = append(why, w)
	}
	if len(silent) > 0 {
		why = append(why, listSome(silent, 3)+" went silent")
	}
	if len(sick) > 0 {
		why = append(why, listSome(sick, 3)+" got a critical health problem")
	}
	if len(why) == 0 && done+len(waiting) == 0 {
		why = append(why, "none of the devices it was tried on is left")
	}
	if len(why) == 0 && len(waiting) > 0 && now.Sub(started) > s.patience(now, max(trialPatience, time.Duration(t.Minutes)*time.Minute)) {
		why = append(why, listSome(waiting, 3)+" didn't apply it in time")
	}
	switch {
	case len(why) > 0:
		t.State, t.Reason, t.AppliedAt = api.ConfigTrialHeld, strings.Join(why, "; "), nil
		if saved, err := s.store.SetConfigTrial(ctx, p, &t); err != nil || !saved {
			return err // saved in the meantime: the next pass looks at that
		}
		s.event(ctx, "config.trial_held", "", "", fmt.Sprintf("configuration profile %q stays on its %s: %s", p.Name, plural(len(t.DeviceIDs), "trial device"), t.Reason))
	case len(waiting) > 0:
		if t.AppliedAt != nil {
			t.AppliedAt = nil
			_, err := s.store.SetConfigTrial(ctx, p, &t)
			return err
		}
	case t.AppliedAt == nil:
		t.AppliedAt = &now
		_, err := s.store.SetConfigTrial(ctx, p, &t)
		return err
	case now.Sub(*t.AppliedAt) >= time.Duration(t.Minutes)*time.Minute:
		return s.finishTrial(ctx, p, fmt.Sprintf("configuration profile %q did well on its %s; every device it is for gets it now", p.Name, plural(done, "trial device")))
	}
	return nil
}

// trialKeys are the configuration items a profile's trial concerns.
func trialKeys(p *api.ConfigProfile) []string {
	keys := []string{configKey(p.Kind, p.Target)}
	if prev := p.Trial.Previous; prev != nil {
		if k := configKey(prev.Kind, prev.Target); k != keys[0] {
			keys = append(keys, k)
		}
	}
	return keys
}

// finishTrial gives the profile to every device it is for.
func (s *Server) finishTrial(ctx context.Context, p *api.ConfigProfile, msg string) error {
	prev := p.Trial.Previous
	if saved, err := s.store.SetConfigTrial(ctx, p, nil); err != nil || !saved {
		return err
	}
	s.event(ctx, "config.trial_passed", "", "", msg)
	if prev != nil && !sameJSON(prev.Selector, p.Selector) {
		s.wakeMatching(ctx, prev.Selector)
	}
	s.wakeMatching(ctx, p.Selector)
	return nil
}

// trialProfile loads a profile that has a trial, for deciding about it.
func (s *Server) trialProfile(w http.ResponseWriter, r *http.Request) (*api.ConfigProfile, bool) {
	p, err := s.store.GetConfigProfile(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "profile not found")
	case err != nil:
		s.internalError(w, err)
	case p.Trial == nil:
		writeError(w, http.StatusConflict, "this profile isn't being tried out (any more)")
	default:
		return p, true
	}
	return nil, false
}

// handleFinishConfigTrial gives a tried change to everyone now.
func (s *Server) handleFinishConfigTrial(w http.ResponseWriter, r *http.Request) {
	p, ok := s.trialProfile(w, r)
	if !ok {
		return
	}
	if err := s.finishTrial(r.Context(), p, fmt.Sprintf("configuration profile %q: trial ended by hand; every device it is for gets it now", p.Name)); err != nil {
		s.internalError(w, err)
		return
	}
	s.handleGetConfigProfile(w, r)
}

// handleUndoConfigTrial puts the trial's devices back on the version before.
// A profile that was new is disabled instead.
func (s *Server) handleUndoConfigTrial(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	old, ok := s.trialProfile(w, r)
	if !ok {
		return
	}
	p, note := *old, "trial undone: disabled, as there was no version before"
	if prev := old.Trial.Previous; prev != nil {
		p, note = *prev, "trial undone: back to the version before"
	} else {
		p.Enabled = false
	}
	p.Trial, p.UpdatedAt = nil, s.now()
	if p.Selector.Group != "" && !s.groupExists(w, r, p.Selector) {
		return
	}
	if err := s.store.UpsertConfigProfile(ctx, &p); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "another profile has its earlier name now")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.recordProfileVersion(ctx, old, &p, note)
	s.event(ctx, "config.trial_undone", "", "", fmt.Sprintf("configuration profile %q: %s", p.Name, note))
	s.wakeIDs(old.Trial.DeviceIDs)
	writeJSON(w, http.StatusOK, p)
}
