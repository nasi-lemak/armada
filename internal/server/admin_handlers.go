package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/nasi-lemak/armada/internal/api"
)

// ---- summary ----

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.fleetSummary(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// fleetSummary is the overview's headline numbers for what p sees.
func (s *Server) fleetSummary(ctx context.Context, p *principal) (*api.FleetSummary, error) {
	devs, err := s.store.ListAllDevices(ctx)
	if err != nil {
		return nil, err
	}
	sum := &api.FleetSummary{PackageVersions: map[string]map[string]int{}, Channels: map[string]int{}}
	if !p.scoped() {
		sum.ServerCert = s.serverCertStatus(ctx)
	}
	if p.fleetRole() == api.RoleAdmin {
		sum.Backup = s.backupStatus(ctx)
	}
	for _, d := range devs {
		if !p.inView(d) {
			continue
		}
		s.decorate(d)
		switch d.Lifecycle {
		case api.LifecycleRetired:
			sum.Retired++
			continue
		case api.LifecycleSpare:
			sum.Spare++
		case api.LifecycleRepair:
			sum.InRepair++
		default:
			switch d.Status {
			case api.DeviceOnline:
				sum.Online++
			case api.DeviceUnknown:
				sum.Unknown++
			default:
				sum.Offline++
			}
		}
		sum.Devices++
		sum.Channels[d.Channel]++
		if d.ParentID != "" {
			sum.Peripherals++
		}
		switch d.Health {
		case api.HealthWarning:
			sum.HealthWarning++
		case api.HealthCritical:
			sum.HealthCritical++
		}
		for p, v := range d.Packages {
			if sum.PackageVersions[p] == nil {
				sum.PackageVersions[p] = map[string]int{}
			}
			sum.PackageVersions[p][v]++
		}
	}
	deps, err := s.store.ListDeployments(ctx, api.DeploymentRunning, api.DeploymentPaused)
	if err != nil {
		return nil, err
	}
	sum.ActiveDeployments = len(deps)
	rels, err := s.store.ListReleases(ctx, "")
	if err != nil {
		return nil, err
	}
	sum.Releases = len(rels)
	firing, err := s.store.ListAlerts(ctx, true, 10000)
	if err != nil {
		return nil, err
	}
	sum.FiringAlerts = len(s.visibleAlerts(ctx, p, firing))
	if p.scoped() {
		sum.ActiveDeployments, sum.Releases = 0, 0 // fleet-wide; not shown to client accounts
	}
	return sum, nil
}

func (s *Server) handleSigningKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"public_key": s.PublicKey(), "algorithm": "ed25519"})
}

// ---- events ----

// event records an activity-log entry and triggers event-based alerts.
func (s *Server) event(ctx context.Context, typ, deviceID, deploymentID, msg string) {
	s.logEvent(ctx, typ, deviceID, deploymentID, msg)
	s.alertOnEvent(context.WithoutCancel(ctx), typ, deviceID, deploymentID, msg)
}

// logEvent only records an activity-log entry.
func (s *Server) logEvent(ctx context.Context, typ, deviceID, deploymentID, msg string) {
	actor := ""
	if p := principalFrom(ctx); p != nil {
		actor = p.name
	}
	e := &api.Event{Time: s.now(), Type: typ, DeviceID: deviceID, DeploymentID: deploymentID, Message: msg, Actor: actor}
	if err := s.store.RecordEvent(context.WithoutCancel(ctx), e); err != nil {
		s.log.Error("record event", "err", err)
		return
	}
	s.wakeHooks() // the webhook fan-out picks it up from the log
	s.wakeForward()
}

// visibleDeviceIDs is the set of devices a principal may see (in its view).
func (s *Server) visibleDeviceIDs(ctx context.Context, p *principal) (map[string]bool, error) {
	devs, err := s.store.ListAllDevices(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, d := range devs {
		if p.inView(d) {
			out[d.ID] = true
		}
	}
	return out, nil
}

// visibleAlerts drops alerts about devices outside the principal's scope
// (and fleet-wide alerts, for client accounts). An alert about a rollout's
// failed updates is for everyone one of whose devices failed; an account
// limited to some devices is told only about those.
func (s *Server) visibleAlerts(ctx context.Context, p *principal, alerts []*api.Alert) []*api.Alert {
	if !p.scoped() && !p.viewing() {
		return alerts
	}
	visible, err := s.visibleDeviceIDs(ctx, p)
	if err != nil {
		return nil
	}
	starts := s.historyStarts(ctx, p)
	var out []*api.Alert
	failed := map[string][]*api.DeviceUpdate{} // rollout -> its failures the principal may see
	for _, a := range alerts {
		if a.Condition == api.ConditionUpdateFailed && a.DeploymentID != "" {
			ups, known := failed[a.DeploymentID]
			if !known {
				if ups, err = s.failedUpdates(ctx, a.DeploymentID); err != nil {
					s.log.Error("visible alerts", "err", err)
					return nil
				}
				ups = slices.DeleteFunc(ups, func(u *api.DeviceUpdate) bool {
					return !visible[u.DeviceID] || before(starts, u.DeviceID, u.UpdatedAt)
				})
				failed[a.DeploymentID] = ups
			}
			switch {
			case len(ups) == 0:
			case p.scoped():
				out = append(out, s.ownFailures(ctx, a, ups))
			default:
				out = append(out, a)
			}
			continue
		}
		if visible[a.DeviceID] && !before(starts, a.DeviceID, a.StartedAt) {
			out = append(out, a)
		}
	}
	if p.scoped() {
		return out
	}
	// Staff who picked a customer still see the site outage that explains
	// its devices' alerts.
	explains := map[string]bool{}
	for _, a := range out {
		if a.GroupedUnder != "" {
			explains[a.GroupedUnder] = true
		}
	}
	for _, a := range alerts {
		if a.DeviceID == "" && explains[a.Key] {
			out = append(out, a)
		}
	}
	return out
}

// failedUpdates lists the updates of a rollout that failed, oldest first.
func (s *Server) failedUpdates(ctx context.Context, deploymentID string) ([]*api.DeviceUpdate, error) {
	ups, err := s.store.ListDeviceUpdates(ctx, deploymentID, "")
	if err != nil {
		return nil, err
	}
	ups = slices.DeleteFunc(ups, func(u *api.DeviceUpdate) bool {
		return u.Status != api.UpdateFailed && u.Status != api.UpdateRolledBack
	})
	slices.SortStableFunc(ups, func(a, b *api.DeviceUpdate) int { return a.UpdatedAt.Compare(b.UpdatedAt) })
	return ups, nil
}

// ownFailures is a rollout's alert as one customer may see it: about its
// own failed devices, not where else the rollout failed.
func (s *Server) ownFailures(ctx context.Context, a *api.Alert, ups []*api.DeviceUpdate) *api.Alert {
	own := *a
	own.DeviceID, own.DeviceName, own.Count = ups[0].DeviceID, ups[0].DeviceID, len(ups)
	if d, err := s.store.GetDevice(ctx, own.DeviceID); err == nil {
		own.DeviceName = d.Name
	}
	own.Summary = fmt.Sprintf("%s: %s %s → %s", own.DeviceName, ups[0].Package, ups[0].Version, ups[0].Status)
	if ups[0].Message != "" {
		own.Summary += " (" + truncate(ups[0].Message, 300) + ")"
	}
	return &own
}

// needsApproval reports whether a rollout still needs a second person's
// approval before it may go past its first stage.
func (s *Server) needsApproval(d *api.Deployment) bool {
	return s.cfg.RolloutApproval != "" && d.ApprovedBy == "" &&
		d.Status != api.DeploymentAborted && d.Status != api.DeploymentCompleted
}

func (s *Server) markApproval(d *api.Deployment) { d.NeedsApproval = s.needsApproval(d) }
