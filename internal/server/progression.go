package server

import (
	"context"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
)

// stageCutoff is a deployment stage's widened bucket bound (see
// rollout.StageCutoff), kept per stage so a stale one never applies to the
// next stage. It only grows while the stage lasts, so a device that was
// let into the stage is never taken out of it again; after a restart it is
// recomputed (devices already offered the update stay in the cohort through
// their progress record).
type stageCutoff struct{ stage, cutoff int }

// isOnline is decorate's online test without mutating the (cached) device.
func (s *Server) isOnline(d *api.Device, now time.Time) bool {
	limit := s.cfg.OfflineAfter
	if d.ParentID != "" {
		limit = max(limit, s.cfg.PeripheralOfflineAfter)
	}
	return now.Sub(d.LastSeenAt) <= limit
}

// applyCutoff sets d.StageCutoff from the last computed cohort for its
// current stage, and reports whether there was one.
func (s *Server) applyCutoff(d *api.Deployment) bool {
	if v, ok := s.stageCutoffs.Load(d.ID); ok {
		if c := v.(stageCutoff); c.stage == d.StageIndex {
			d.StageCutoff = c.cutoff
			return true
		}
	}
	return false
}

// deploymentCohort sorts the devices in a deployment's current stage by
// what they show about the release, widening the stage first so it holds at
// least Strategy.MinStageDevices devices that can take it (and sets
// d.StageCutoff).
func (s *Server) deploymentCohort(ctx context.Context, d *api.Deployment, rel *api.Release, now time.Time) (api.CohortStats, error) {
	devs, err := s.store.ListAllDevices(ctx)
	if err != nil {
		return api.CohortStats{}, err
	}
	ups, err := s.store.ListDeviceUpdates(ctx, d.ID, "")
	if err != nil {
		return api.CohortStats{}, err
	}
	progress := make(map[string]*api.DeviceUpdate, len(ups))
	for _, u := range ups {
		progress[u.DeviceID] = u
	}
	var androidApps map[string]bool
	type cand struct {
		dev      *api.Device
		targeted bool
		unfit    bool
		online   bool
	}
	cands := make([]cand, 0, len(devs))
	var buckets []int
	for _, dev := range devs {
		c := cand{dev: dev, online: s.isOnline(dev, now)}
		c.targeted = rollout.Matches(d.Selector, dev) && rollout.PlatformMatches(rel, dev) && dev.GetsUpdates()
		if !c.targeted && progress[dev.ID] == nil {
			continue
		}
		if androidApps == nil && strings.EqualFold(dev.Info.OS, "android") {
			apps, err := s.store.ListApps(ctx)
			if err != nil {
				return api.CohortStats{}, err
			}
			androidApps = map[string]bool{}
			for _, a := range apps {
				androidApps[a.Package] = true
			}
		}
		c.unfit = releaseUnfit(rel, dev, androidApps) != ""
		// The canary is drawn from devices that could take the release now:
		// online, able to install it and not already on it (or already
		// offered it).
		if c.targeted && !c.unfit && (progress[dev.ID] != nil || c.online && dev.Packages[rel.Package] != d.Version) {
			buckets = append(buckets, rollout.Bucket(d.ID, dev.ID))
		}
		cands = append(cands, c)
	}
	cutoff := rollout.StageCutoff(d, buckets)
	if v, ok := s.stageCutoffs.Load(d.ID); ok {
		if prev := v.(stageCutoff); prev.stage == d.StageIndex {
			cutoff = max(cutoff, prev.cutoff)
		}
	}
	s.stageCutoffs.Store(d.ID, stageCutoff{d.StageIndex, cutoff})
	d.StageCutoff = cutoff

	cohort := make([]rollout.CohortDevice, 0, len(cands))
	for _, c := range cands {
		cohort = append(cohort, rollout.CohortDevice{
			InStage:   c.targeted && rollout.InStage(d, c.dev.ID),
			Unfit:     c.unfit,
			Installed: c.dev.Packages[rel.Package],
			Online:    c.online,
			LastSeen:  c.dev.LastSeenAt,
			Progress:  progress[c.dev.ID],
		})
	}
	return rollout.Tally(d, cohort, now), nil
}

// progression explains whether the deployment's current stage may advance.
func (s *Server) progression(ctx context.Context, d *api.Deployment, rel *api.Release, now time.Time) (*api.Progression, error) {
	c, err := s.deploymentCohort(ctx, d, rel, now)
	if err != nil {
		return nil, err
	}
	p := &api.Progression{Stage: d.StageIndex, Percent: d.CurrentPercent(), Final: d.StageIndex >= len(d.Strategy.Stages)-1, Cohort: c}
	elapsed := int64(0)
	if !d.StageStartedAt.IsZero() {
		elapsed = int64(now.Sub(d.StageStartedAt).Seconds())
	}
	p.Gates = rollout.Gates(d, c, elapsed, false)
	p.CanAdvance = !p.Final && len(rollout.FailedGates(rollout.Gates(d, c, elapsed, true))) == 0
	if d.Status == api.DeploymentRunning {
		p.Blocked = rollout.Evaluate(d, elapsed, c).Blocked
	}
	return p, nil
}
