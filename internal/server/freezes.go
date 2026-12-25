package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// Rollout freezes and concurrency limits.
//
// A freeze stops rollouts from offering new updates to the devices it
// covers; installs already under way finish. A fleet-wide freeze (empty
// selector) is the emergency stop: it also stops stages advancing, by the
// engine or by hand, and scheduled rollouts starting. Deployments keep
// their status, so lifting the freeze carries on where they were.
//
// Concurrency limits cap how many devices are updating at once: across the
// fleet (Config.MaxConcurrentUpdates), per value of a label
// (Config.MaxConcurrentPerLabel, e.g. 2 per site) and per rollout
// (Strategy.MaxConcurrent). A device over a limit is simply not offered the
// update yet; it is offered on a later check-in once others finish.

const (
	// freezeKeep is how long lifted and expired freezes stay listed.
	freezeKeep = 100 * 24 * time.Hour
	// offerHold is how long an offer the device hasn't started counts as
	// in flight (it might start any moment). After that it no longer holds
	// a slot; if the device starts it later, it counts again.
	offerHold = 15 * time.Minute
)

func freezeActive(f *api.RolloutFreeze, now time.Time) bool {
	return f.LiftedAt == nil && (f.EndsAt == nil || now.Before(*f.EndsAt))
}

// freezesNow is the set of freezes active at one moment.
type freezesNow []*api.RolloutFreeze

func (s *Server) activeFreezes(ctx context.Context, now time.Time) (freezesNow, error) {
	all, err := s.store.ListFreezes(ctx)
	if err != nil {
		return nil, err
	}
	var out freezesNow
	for _, f := range all {
		if freezeActive(f, now) {
			out = append(out, f)
		}
	}
	return out, nil
}

// pruneFreezes removes freezes that ended more than freezeKeep ago.
func (s *Server) pruneFreezes(ctx context.Context, now time.Time) error {
	all, err := s.store.ListFreezes(ctx)
	if err != nil {
		return err
	}
	for _, f := range all {
		end := f.LiftedAt
		if end == nil {
			end = f.EndsAt
		}
		if end != nil && !freezeActive(f, now) && now.Sub(*end) > freezeKeep {
			if err := s.store.DeleteFreeze(ctx, f.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	return nil
}

// fleet returns an active fleet-wide freeze, or nil.
func (fz freezesNow) fleet() *api.RolloutFreeze {
	for _, f := range fz {
		if f.FleetWide() {
			return f
		}
	}
	return nil
}

// covering returns an active freeze that covers the device, or nil.
func (fz freezesNow) covering(d *api.Device) *api.RolloutFreeze {
	for _, f := range fz {
		if f.FleetWide() || rollout.Matches(f.Selector, d) {
			return f
		}
	}
	return nil
}

// fleetFreeze returns the active fleet-wide freeze, or nil.
func (s *Server) fleetFreeze(ctx context.Context, now time.Time) (*api.RolloutFreeze, error) {
	fz, err := s.activeFreezes(ctx, now)
	if err != nil {
		return nil, err
	}
	return fz.fleet(), nil
}

func freezeText(f *api.RolloutFreeze) string {
	scope := "all rollouts"
	if !f.FleetWide() {
		scope = "rollouts to " + selText(f.Selector)
	}
	return scope + " frozen by " + f.CreatedBy + ": " + f.Reason
}

// limitsOn reports whether any concurrency limit could apply.
func (s *Server) limitsOn(d *api.Deployment) bool {
	return s.cfg.MaxConcurrentUpdates > 0 || len(s.cfg.MaxConcurrentPerLabel) > 0 || d.Strategy.MaxConcurrent > 0
}

// overLimit says which limit, if any, stops dev being offered an update of
// d now. The caller holds s.offerMu, so two check-ins can't both take the
// last slot.
func (s *Server) overLimit(ctx context.Context, dev *api.Device, d *api.Deployment, now time.Time) (string, error) {
	inflight, err := s.store.InFlightUpdates(ctx, now.Add(-offerHold))
	if err != nil {
		return "", err
	}
	total, ofDep := 0, 0
	perLabel := map[string]int{}
	for _, u := range inflight {
		if u.DeviceID == dev.ID {
			continue // its own update, of another rollout, doesn't block it twice
		}
		total++
		if u.DeploymentID == d.ID {
			ofDep++
		}
		if len(s.cfg.MaxConcurrentPerLabel) == 0 {
			continue
		}
		other, err := s.store.GetDevice(ctx, u.DeviceID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return "", err
		}
		for k := range s.cfg.MaxConcurrentPerLabel {
			if v, ok := other.Labels[k]; ok && v == dev.Labels[k] {
				perLabel[k]++
			}
		}
	}
	if m := s.cfg.MaxConcurrentUpdates; m > 0 && total >= m {
		return fmt.Sprintf("fleet limit: %d devices updating", total), nil
	}
	if m := d.Strategy.MaxConcurrent; m > 0 && ofDep >= m {
		return fmt.Sprintf("rollout limit: %d devices updating", ofDep), nil
	}
	keys := make([]string, 0, len(s.cfg.MaxConcurrentPerLabel))
	for k := range s.cfg.MaxConcurrentPerLabel {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, ok := dev.Labels[k]
		if !ok {
			continue // a device without the label isn't in any group of it
		}
		if m := s.cfg.MaxConcurrentPerLabel[k]; perLabel[k] >= m {
			return fmt.Sprintf("%s=%s limit: %d devices updating", k, v, perLabel[k]), nil
		}
	}
	return "", nil
}

// ---- API ----

func (s *Server) handleListFreezes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all, err := s.store.ListFreezes(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	now := s.now()
	for _, f := range all {
		f.Active = freezeActive(f, now)
	}
	// Active first, then newest first.
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Active != all[j].Active {
			return all[i].Active
		}
		return all[i].CreatedAt.After(all[j].CreatedAt)
	})
	inflight, err := s.store.InFlightUpdates(ctx, now.Add(-offerHold))
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs := map[string]bool{}
	for _, u := range inflight {
		devs[u.DeviceID] = true
	}
	writeJSON(w, http.StatusOK, api.FreezeList{Freezes: all, Limits: api.RolloutLimits{
		MaxConcurrent: s.cfg.MaxConcurrentUpdates, PerLabel: s.cfg.MaxConcurrentPerLabel, InFlight: len(devs)}})
}

func (s *Server) handleCreateFreeze(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.CreateFreezeRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) < 3 || len(req.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "say why (3 to 500 characters): it is shown on every rollout")
		return
	}
	if len(req.Selector.DeviceIDs) > 1000 {
		writeError(w, http.StatusBadRequest, "at most 1000 device IDs; use labels for larger groups")
		return
	}
	if !s.groupExists(w, r, req.Selector) {
		return
	}
	now := s.now()
	if req.EndsAt != nil && !req.EndsAt.After(now) {
		writeError(w, http.StatusBadRequest, "ends_at must be in the future")
		return
	}
	f := &api.RolloutFreeze{ID: newID("frz"), Selector: req.Selector, Reason: req.Reason,
		CreatedBy: principalFrom(ctx).name, CreatedAt: now, EndsAt: req.EndsAt}
	if err := s.store.PutFreeze(ctx, f); err != nil {
		s.internalError(w, err)
		return
	}
	msg := freezeText(f)
	if f.EndsAt != nil {
		msg += " (until " + f.EndsAt.UTC().Format(time.RFC3339) + ")"
	}
	s.event(ctx, "rollouts.frozen", "", "", msg)
	f.Active = true
	writeJSON(w, http.StatusCreated, f)
}

func (s *Server) handleLiftFreeze(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f, err := s.store.GetFreeze(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "freeze not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	now := s.now()
	if !freezeActive(f, now) {
		writeJSON(w, http.StatusOK, f) // already lifted or over: nothing to do
		return
	}
	f.LiftedBy, f.LiftedAt = principalFrom(ctx).name, &now
	if err := s.store.PutFreeze(ctx, f); err != nil {
		s.internalError(w, err)
		return
	}
	scope := "all rollouts"
	if !f.FleetWide() {
		scope = "rollouts to " + selText(f.Selector)
	}
	s.event(ctx, "rollouts.unfrozen", "", "", fmt.Sprintf("%s unfrozen by %s (frozen by %s: %s)", scope, f.LiftedBy, f.CreatedBy, f.Reason))
	writeJSON(w, http.StatusOK, f)
}
