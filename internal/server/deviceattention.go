package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// actionStuckAfter is how long a remote action may wait for its device
// before the device page mentions it.
const actionStuckAfter = time.Hour

// deviceAttention is the device page's "what needs doing here": the
// problems the rest of its page shows, gathered at the top, most urgent
// first, each with the next step. det holds what the page already loaded.
func (s *Server) deviceAttention(ctx context.Context, det *deviceDetail, now time.Time) ([]api.AttentionItem, error) {
	d := det.Device
	var out []api.AttentionItem
	add := func(it api.AttentionItem) {
		if it.Count == 0 {
			it.Count = 1
		}
		out = append(out, it)
	}

	if det.Identity != nil {
		add(api.AttentionItem{Kind: "identity", Severity: api.AttentionCritical, Title: "Identity in question",
			Detail: det.Identity.Reason,
			Action: "Find the other machine using this device's key and turn it off or wipe its agent state, then clear the alert (admin)."})
	}

	alerts, err := s.store.ListAlerts(ctx, true, 10000)
	if err != nil {
		return nil, err
	}
	alerts = slices.DeleteFunc(alerts, func(a *api.Alert) bool { return a.DeviceID != d.ID || a.DeploymentID != "" })
	alerts = s.visibleAlerts(ctx, principalFrom(ctx), alerts) // e.g. not from before a transfer
	var mine []string
	sev, unacked := api.AttentionWarning, 0
	for _, a := range alerts {
		mine = append(mine, a.RuleName)
		if a.Severity == api.HealthCritical {
			sev = api.AttentionCritical
		}
		if a.AckedAt == nil {
			unacked++
		}
	}
	if len(mine) > 0 {
		title := countOf(len(mine), "alert firing", "alerts firing")
		action := "Open it to see what else is affected and what changed beforehand; acknowledge it if you're on it."
		if unacked == 0 {
			action = "Acknowledged: someone is on it."
			sev = api.AttentionInfo
		}
		add(api.AttentionItem{Kind: "alerts", Severity: sev, Count: len(mine), Title: title,
			Detail: strings.Join(mine, ", "), Action: action, Link: "#/incidents/" + alerts[0].ID})
	}

	if d.Lifecycle != "" && d.Lifecycle != api.LifecycleActive {
		add(api.AttentionItem{Kind: "lifecycle", Severity: api.AttentionInfo, Title: "Out of service (" + d.Lifecycle + ")",
			Action: "No alerts or updates while out of service. Return it to service from Lifecycle when it is back."})
	} else if d.Status == api.DeviceUnknown {
		b := s.lastBlindSpot()
		add(api.AttentionItem{Kind: "unknown", Severity: api.AttentionInfo, Title: "Not heard from since the server was away",
			Detail: "The server took no check-ins from " + b.Start.UTC().Format("15:04") + " to " + b.End.UTC().Format("15:04 MST") + ", so it can't tell whether the device is fine. It was, before that.",
			Action: "Wait: it counts as offline if it hasn't checked in by " + b.End.Add(b.grace(s.offlineLimit(d))).UTC().Format("15:04 MST") + "."})
	} else if d.Status == api.DeviceOffline && !d.LastSeenAt.IsZero() {
		gone := now.Sub(d.LastSeenAt)
		it := api.AttentionItem{Kind: "offline", Severity: api.AttentionWarning, Title: "Offline for " + roundDuration(gone),
			Action: "Check its power and network. The timeline shows earlier disconnections and their causes."}
		if gone >= 24*time.Hour {
			it.Severity = api.AttentionCritical
		}
		if m := d.Maintenance; m != nil && m.Alerts {
			it.Severity = api.AttentionInfo
			it.Detail = "Expected: it is in maintenance."
		}
		add(it)
	}

	var crit, warn []string
	for _, c := range d.Checks {
		line := c.Name
		if c.Message != "" {
			line += ": " + c.Message
		}
		switch c.Status {
		case api.HealthCritical:
			crit = append(crit, line)
		case api.HealthWarning:
			warn = append(warn, line)
		}
	}
	if len(crit) > 0 {
		add(api.AttentionItem{Kind: "health", Severity: api.AttentionCritical, Count: len(crit),
			Title:  countOf(len(crit), "health check critical", "health checks critical"),
			Detail: strings.Join(crit, "; "), Action: "See Health below; the runbook for each kind of check says what to try."})
	}
	if len(warn) > 0 {
		add(api.AttentionItem{Kind: "health", Severity: api.AttentionWarning, Count: len(warn),
			Title:  countOf(len(warn), "health check warning", "health checks warning"),
			Detail: strings.Join(warn, "; "), Action: "Worth a look before it gets worse: see Health below."})
	}

	// The latest update of each package: failed or rolled back means the
	// device is not on what its rollout wanted.
	latest := map[string]*api.DeviceUpdate{}
	for _, u := range det.Updates {
		if u.Status == api.UpdateCancelled {
			continue // says nothing about the device
		}
		if l := latest[u.Package]; l == nil || u.UpdatedAt.After(l.UpdatedAt) {
			latest[u.Package] = u
		}
	}
	for _, pkg := range sortedKeys(latest) {
		u := latest[pkg]
		if u.Status != api.UpdateFailed && u.Status != api.UpdateRolledBack {
			continue
		}
		verb := "failed"
		if u.Status == api.UpdateRolledBack {
			verb = "rolled back"
		}
		add(api.AttentionItem{Kind: "update", Severity: api.AttentionWarning, Title: fmt.Sprintf("Update to %s %s %s", u.Package, u.Version, verb),
			Detail: truncate(u.Message, 300), Action: "The rollout page groups this failure with others like it.", Link: "#/deployments/" + u.DeploymentID})
	}

	var failed, drifted []string
	for _, c := range det.Config {
		switch c.Status {
		case api.ConfigFailed:
			failed = append(failed, c.Key)
		case api.ConfigDrifted:
			drifted = append(drifted, c.Key)
		}
	}
	if len(failed) > 0 {
		add(api.AttentionItem{Kind: "config", Severity: api.AttentionWarning, Count: len(failed), Title: "Configuration failed to apply",
			Detail: strings.Join(failed, ", "), Action: "See Configuration below for the device's error.", Link: "#/config"})
	}
	if len(drifted) > 0 {
		add(api.AttentionItem{Kind: "config", Severity: api.AttentionWarning, Count: len(drifted), Title: "Configuration changed on the device",
			Detail: strings.Join(drifted, ", "), Action: "Someone edited it on the device: put it back from the Config page, or adopt the change.", Link: "#/config"})
	}

	var expired, soon []string
	for _, c := range det.Certificates {
		if c.DaysLeft == nil {
			continue
		}
		switch left := *c.DaysLeft; {
		case left < 0:
			expired = append(expired, c.Target)
		case left <= certCriticalDays:
			expired = append(expired, fmt.Sprintf("%s (%d days)", c.Target, left))
		case left <= 30:
			soon = append(soon, fmt.Sprintf("%s (%d days)", c.Target, left))
		}
	}
	if len(expired) > 0 {
		add(api.AttentionItem{Kind: "certificates", Severity: api.AttentionCritical, Count: len(expired), Title: "Certificates expired or about to",
			Detail: strings.Join(expired, ", "), Action: "Renew them on the Certificates page.", Link: "#/certificates"})
	}
	if len(soon) > 0 {
		add(api.AttentionItem{Kind: "certificates", Severity: api.AttentionWarning, Count: len(soon), Title: "Certificates expire within 30 days",
			Detail: strings.Join(soon, ", "), Action: "Renew them on the Certificates page.", Link: "#/certificates"})
	}

	dues, err := s.serviceDues(ctx, []*api.Device{d}, now)
	if err != nil {
		return nil, err
	}
	var late, next []string
	for _, x := range dues {
		line := fmt.Sprintf("%s (%s)", x.plan.Name, x.due.Format("2 Jan 2006"))
		switch x.state {
		case api.ServiceOverdue:
			late = append(late, line)
		case api.ServiceSoon:
			next = append(next, line)
		}
	}
	if len(late) > 0 {
		add(api.AttentionItem{Kind: "servicing", Severity: api.AttentionWarning, Count: len(late), Title: "Overdue for servicing",
			Detail: strings.Join(late, ", "), Action: "Do the work and record it under Servicing below, or postpone it with the reason."})
	}
	if len(next) > 0 {
		add(api.AttentionItem{Kind: "servicing", Severity: api.AttentionInfo, Count: len(next), Title: "Due for servicing soon",
			Detail: strings.Join(next, ", "), Action: "Plan the visit; see Servicing below for what it involves."})
	}
	if days, ok := warrantyLeft(d, dateIn(now, time.UTC)); ok && days >= 0 && days <= warrantyAheadDays {
		add(api.AttentionItem{Kind: "warranty", Severity: api.AttentionInfo, Title: "Warranty ends on " + d.Inventory.WarrantyUntil,
			Action: "Claim anything that is wrong with it before then, or renew the warranty."})
	}

	waiting := 0
	for _, a := range det.Actions {
		if (a.Status == api.ActionQueued || a.Status == api.ActionSent) && now.Sub(a.CreatedAt) >= actionStuckAfter {
			waiting++
		}
	}
	if waiting > 0 {
		add(api.AttentionItem{Kind: "actions", Severity: api.AttentionInfo, Count: waiting,
			Title:  countOf(waiting, "action waiting over an hour", "actions waiting over an hour"),
			Action: "They run when the device next checks in, unless they expire first. See Actions below."})
	}

	if m := d.Maintenance; m != nil {
		it := api.AttentionItem{Kind: "maintenance", Severity: api.AttentionInfo, Title: "In maintenance: " + m.Name, Detail: m.Note,
			Action: "Alerts are held and updates paused until it ends."}
		if m.Until != nil {
			it.Title += " until " + m.Until.UTC().Format("2 Jan 15:04 MST")
		}
		add(it)
	}
	if kr := det.KeyRotation; kr != nil && kr.Pending {
		add(api.AttentionItem{Kind: "key", Severity: api.AttentionInfo, Title: "Key rotation pending",
			Action: "The device gets its new key at its next check-in."})
	}

	rank := map[string]int{api.AttentionCritical: 0, api.AttentionWarning: 1, api.AttentionInfo: 2}
	slices.SortStableFunc(out, func(a, b api.AttentionItem) int { return cmp.Compare(rank[a.Severity], rank[b.Severity]) })
	return out, nil
}
