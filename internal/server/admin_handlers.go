package server

import (
	"context"
	"net/http"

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
// (and fleet-wide alerts, for client accounts).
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
	for _, a := range alerts {
		if visible[a.DeviceID] && !before(starts, a.DeviceID, a.StartedAt) {
			out = append(out, a)
		}
	}
	return out
}

// needsApproval reports whether a rollout still needs a second person's
// approval before it may go past its first stage.
func (s *Server) needsApproval(d *api.Deployment) bool {
	return s.cfg.RolloutApproval != "" && d.ApprovedBy == "" &&
		d.Status != api.DeploymentAborted && d.Status != api.DeploymentCompleted
}

func (s *Server) markApproval(d *api.Deployment) { d.NeedsApproval = s.needsApproval(d) }
