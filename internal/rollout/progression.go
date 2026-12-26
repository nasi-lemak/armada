package rollout

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Rollout progression is evidence based: a stage advances only when the
// devices in it show that the release installs and keeps running. Soak time
// is a minimum, never a reason on its own. An empty stage (nobody could or
// did install) never authorises the next one.

// CohortDevice is what the engine knows about one device for a deployment.
type CohortDevice struct {
	// InStage: the device is targeted and in the current (cumulative) stage.
	InStage bool
	// Unfit: it can't take this release (platform, unregistered app,
	// lifecycle). Unfit devices in the stage count as excluded.
	Unfit bool
	// Installed is the package version the device last reported.
	Installed string
	Online    bool
	LastSeen  time.Time
	// Progress is the device's record for this deployment, if it was offered it.
	Progress *api.DeviceUpdate
}

// MinSuccesses is the verified successes a stage needs (default 1).
func MinSuccesses(s api.Strategy) int { return max(s.MinSuccesses, 1) }

// MinStageDevices is the installable devices each non-final stage covers (default 1).
func MinStageDevices(s api.Strategy) int { return max(s.MinStageDevices, 1) }

// rebootMessage marks the "installing" report an agent sends just before
// rebooting into an A/B update.
const rebootMessage = "rebooting to activate"

// Tally sorts the cohort's devices into CohortStats buckets. A device is in
// the cohort when it is in the current stage or already has progress.
func Tally(d *api.Deployment, devs []CohortDevice, now time.Time) api.CohortStats {
	var c api.CohortStats
	observe := time.Duration(d.Strategy.ObserveSeconds) * time.Second
	for _, dv := range devs {
		p := dv.Progress
		if p == nil && !dv.InStage {
			continue
		}
		c.Size++
		if p == nil {
			switch {
			case dv.Unfit:
				c.Excluded++
			case dv.Installed == d.Version:
				c.AlreadyCurrent++
			case dv.Online:
				c.Waiting++
			default:
				c.Offline++
			}
			continue
		}
		switch p.Status {
		case api.UpdatePending:
			if dv.Online {
				c.Pending++
			} else {
				c.Offline++
			}
		case api.UpdateDownloading:
			if dv.Online {
				c.Downloading++
			} else {
				c.Unknown++
			}
		case api.UpdateInstalling:
			switch {
			case strings.HasPrefix(p.Message, rebootMessage):
				c.AwaitingReboot++ // offline while rebooting is expected
			case dv.Online:
				c.Installing++
			default:
				c.Unknown++
			}
			if !dv.Online {
				c.OfflineAfterUpdate++
			}
		case api.UpdateSucceeded:
			switch {
			case observe <= 0 || !dv.LastSeen.Before(p.UpdatedAt.Add(observe)):
				c.Verified++
			case dv.Online:
				c.Observing++
			default:
				c.Unknown++ // went quiet before the observation period ended
			}
			if !dv.Online {
				c.OfflineAfterUpdate++
			}
		case api.UpdateFailed:
			c.Failed++
		case api.UpdateRolledBack:
			c.RolledBack++
		case api.UpdateCancelled:
			c.Cancelled++
		default:
			c.Unknown++
		}
	}
	return c
}

// StageCutoff returns the bucket bound for the deployment's current stage:
// its percentage, widened if needed so the stage holds at least
// MinStageDevices of the installable devices. buckets are the Bucket
// values of the targeted devices that would install the release (fit and
// not already on the version), in any order. The final stage is never
// changed (it is 100% already).
func StageCutoff(d *api.Deployment, buckets []int) int {
	pct := d.CurrentPercent()
	if d.StageIndex >= len(d.Strategy.Stages)-1 || len(buckets) == 0 {
		return pct
	}
	b := slices.Clone(buckets)
	slices.Sort(b)
	need := min(MinStageDevices(d.Strategy), len(b))
	return min(max(pct, b[need-1]+1), 100)
}

// Gates checks the evidence for advancing past the current stage. Manual
// advances (by an operator) skip the soak gate: deciding the soak was long
// enough is what advancing by hand means. They never skip the others.
func Gates(d *api.Deployment, c api.CohortStats, elapsedSeconds int64, manual bool) []api.GateResult {
	s := d.Strategy
	var g []api.GateResult
	if !manual {
		g = append(g, api.GateResult{Gate: "soak", OK: elapsedSeconds >= s.StageDurationSeconds,
			Detail: fmt.Sprintf("%s of %s in this stage", dur(elapsedSeconds), dur(s.StageDurationSeconds))})
	}
	installable := c.Installable()
	cohort := api.GateResult{Gate: "cohort", OK: installable > 0,
		Detail: fmt.Sprintf("%d of %d devices in this stage can install it", installable, c.Size)}
	if c.Cancelled > 0 {
		cohort.Detail += fmt.Sprintf(" (%d no longer need it)", c.Cancelled)
	}
	if installable == 0 {
		cohort.Detail = "no device in this stage can install it"
		if c.Size > 0 {
			cohort.Detail += fmt.Sprintf(" (%d excluded, %d already on %s", c.Excluded, c.AlreadyCurrent, d.Version)
			if c.Cancelled > 0 {
				cohort.Detail += fmt.Sprintf(", %d no longer need it", c.Cancelled)
			}
			cohort.Detail += ")"
		}
	}
	g = append(g, cohort)

	need := MinSuccesses(s)
	succ := api.GateResult{Gate: "successes", OK: c.Verified >= need,
		Detail: fmt.Sprintf("%d of %d verified successes", c.Verified, need)}
	if !succ.OK {
		var why []string
		for _, x := range []struct {
			n    int
			what string
		}{{c.Observing, "observing"}, {c.Downloading + c.Installing + c.AwaitingReboot, "installing"},
			{c.Pending, "offered"}, {c.Waiting, "waiting"}, {c.Offline, "offline"}, {c.Unknown, "unknown"}} {
			if x.n > 0 {
				why = append(why, fmt.Sprintf("%d %s", x.n, x.what))
			}
		}
		if len(why) > 0 {
			succ.Detail += " (" + strings.Join(why, ", ") + ")"
		}
	}
	g = append(g, succ)

	if s.MinCompletionPercent > 0 {
		done := c.Finished()
		g = append(g, api.GateResult{Gate: "completion", OK: installable > 0 && done*100 >= s.MinCompletionPercent*installable,
			Detail: fmt.Sprintf("%d of %d installable devices finished (%s, need %d%%)", done, installable, ratio(done, installable), s.MinCompletionPercent)})
	}

	reached, open := c.Reached(), c.Unresolved()
	// Devices report success and may never be heard from again: a release
	// that breaks the network would look perfect without this.
	contact := api.GateResult{Gate: "contact", OK: 2*c.OfflineAfterUpdate < reached || c.OfflineAfterUpdate == 0,
		Detail: fmt.Sprintf("%d of %d devices that took it are offline now (needs fewer than half)", c.OfflineAfterUpdate, reached)}
	if s.MaxOfflineRate != nil {
		contact.OK = float64(c.OfflineAfterUpdate) <= *s.MaxOfflineRate*float64(reached)
		contact.Detail = fmt.Sprintf("%d of %d devices that took it are offline now (limit %s)", c.OfflineAfterUpdate, reached, pct(*s.MaxOfflineRate))
	}
	g = append(g, api.GateResult{Gate: "unresolved", OK: open*100 <= s.MaxUnresolvedPercent*max(reached, 1),
		Detail: fmt.Sprintf("%d of %d offered devices still unresolved (limit %d%%)", open, reached, s.MaxUnresolvedPercent)})
	g = append(g, contact)
	return g
}

// Evaluation is the outcome of checking a running deployment.
type Evaluation struct {
	Pause   bool
	Advance bool
	// Blocked explains why the stage did not advance although its soak time
	// is up. Empty while still soaking, at the final stage, or advancing.
	Blocked string
	Reason  string // why it paused
	Gates   []api.GateResult
}

// Evaluate decides whether a running deployment pauses (failures, rollbacks
// or devices dropping offline beyond their limits), advances (soak time up
// and every evidence gate passes) or is blocked (soak time up, evidence
// missing). elapsedSeconds is the time spent in the current stage; c is the
// current stage's cohort.
func Evaluate(d *api.Deployment, elapsedSeconds int64, c api.CohortStats) Evaluation {
	s := d.Strategy
	minSamples := max(s.MinSamples, 1)

	st := d.Stats
	failures := max(st.Failed+st.RolledBack-d.AcknowledgedFailures, 0)
	if finished := st.Succeeded + failures; finished >= minSamples && s.MaxFailureRate < 1 {
		if rate := float64(failures) / float64(finished); rate > s.MaxFailureRate {
			return Evaluation{Pause: true, Reason: "failure rate " + pct(rate) + " exceeded limit of " + pct(s.MaxFailureRate)}
		}
	}
	if s.MaxRollbackRate != nil {
		if finished := c.Finished(); finished >= minSamples {
			if rate := float64(c.RolledBack) / float64(finished); rate > *s.MaxRollbackRate {
				return Evaluation{Pause: true, Reason: "rollback rate " + pct(rate) + " exceeded limit of " + pct(*s.MaxRollbackRate)}
			}
		}
	}
	if s.MaxOfflineRate != nil {
		if reached := c.Reached(); reached >= minSamples {
			if rate := float64(c.OfflineAfterUpdate) / float64(reached); rate > *s.MaxOfflineRate {
				return Evaluation{Pause: true, Reason: fmt.Sprintf("%d device(s) went offline after taking the update (%s, limit %s)",
					c.OfflineAfterUpdate, pct(rate), pct(*s.MaxOfflineRate))}
			}
		}
	}

	ev := Evaluation{Gates: Gates(d, c, elapsedSeconds, false)}
	if d.StageIndex >= len(s.Stages)-1 || !s.AutoAdvance {
		return ev
	}
	soak, failed := ev.Gates[0], firstFailed(ev.Gates[1:])
	switch {
	case !soak.OK:
	case failed != nil:
		ev.Blocked = failed.Gate + ": " + failed.Detail
	default:
		ev.Advance = true
	}
	return ev
}

// FailedGates returns the gates that did not pass.
func FailedGates(g []api.GateResult) []api.GateResult {
	var out []api.GateResult
	for _, x := range g {
		if !x.OK {
			out = append(out, x)
		}
	}
	return out
}

func firstFailed(g []api.GateResult) *api.GateResult {
	for i := range g {
		if !g[i].OK {
			return &g[i]
		}
	}
	return nil
}

func ratio(n, of int) string {
	if of == 0 {
		return "0%"
	}
	return fmt.Sprintf("%d%%", n*100/of)
}

func dur(sec int64) string {
	return (time.Duration(sec) * time.Second).String()
}
