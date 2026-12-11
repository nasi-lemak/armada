package server

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Escalation: while nobody acknowledges a firing alert, each of its rule's
// escalation steps notifies more channels once its delay has passed (for
// example L1's channel at once, L2 after 15 minutes, L3 after an hour).
// Acknowledging stops it. Channels an alert reached also hear when it
// repeats or resolves.

const maxEscalationSteps = 5

func stepLabel(r *api.AlertRule, i int) string {
	if l := r.Escalation[i].Label; l != "" {
		return l
	}
	return fmt.Sprintf("step %d", i+1)
}

// reachedChannels is every channel an alert notifies now: the rule's own
// and those of the escalation steps it has reached.
func reachedChannels(r *api.AlertRule, a *api.Alert) []string {
	out := slices.Clone(r.Channels)
	for i := 0; i < a.EscalationLevel && i < len(r.Escalation); i++ {
		for _, c := range r.Escalation[i].Channels {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// escalateAlerts runs each engine tick.
func (s *Server) escalateAlerts(ctx context.Context, now time.Time) error {
	alerts, err := s.store.ListAlerts(ctx, true, 10000)
	if err != nil {
		return err
	}
	var rules map[string]*api.AlertRule
	var mn *maintenanceNow
	for _, a := range alerts {
		if a.AckedAt != nil || a.GroupedUnder != "" {
			continue // grouped: its site outage alert escalates instead
		}
		if rules == nil {
			list, err := s.store.ListAlertRules(ctx)
			if err != nil {
				return err
			}
			rules = map[string]*api.AlertRule{}
			for _, r := range list {
				rules[r.ID] = r
			}
		}
		r := rules[a.RuleID]
		if r == nil || !r.Enabled || a.EscalationLevel >= len(r.Escalation) {
			continue
		}
		step := r.Escalation[a.EscalationLevel]
		if now.Sub(a.StartedAt) < time.Duration(step.AfterMinutes)*time.Minute {
			continue
		}
		var dev *api.Device
		if a.DeviceID != "" {
			dev, _ = s.store.GetDevice(ctx, a.DeviceID)
			if dev != nil && a.DeploymentID == "" {
				if mn == nil {
					if mn, err = s.activeMaintenance(ctx, now); err != nil {
						return err
					}
				}
				if mn.holdsAlerts(dev) {
					continue // held in maintenance, like repeats
				}
			}
		}
		label := stepLabel(r, a.EscalationLevel)
		a.EscalationLevel++
		a.EscalatedAt = &now
		if err := s.store.PutAlert(ctx, a); err != nil {
			return err
		}
		s.logEvent(ctx, "alert.escalated", a.DeviceID, a.DeploymentID, fmt.Sprintf("escalated to %s after %d minutes unacknowledged: %s — %s",
			label, step.AfterMinutes, a.RuleName, a.Summary))
		s.dispatchTo(ctx, r, a, dev, step.Channels, label)
	}
	return nil
}
