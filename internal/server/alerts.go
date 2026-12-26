package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// eventAlertWindow is how long an event-based alert (update failures) stays
// open, folding further occurrences into one notification.
const eventAlertWindow = time.Hour

type candidate struct {
	rule     *api.AlertRule
	key      string
	severity string
	summary  string
	device   *api.Device
	depID    string
	// members are the offline devices of a site outage.
	members []string
}

// evaluateAlerts fires and resolves state-based alerts. Called every engine tick.
func (s *Server) evaluateAlerts(ctx context.Context, now time.Time) error {
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	ruleByID := map[string]*api.AlertRule{}
	needDevices, needDeployments, needCerts, needOutages, needConfig, needIdentity, needForecasts, needServicing := false, false, false, false, false, false, false, false
	var outageWindow time.Duration
	for _, r := range rules {
		ruleByID[r.ID] = r
		if !r.Enabled {
			continue
		}
		switch r.Condition {
		case api.ConditionDeviceOffline, api.ConditionHealth, api.ConditionSiteOutage:
			needDevices = true
		case api.ConditionFlakyConnectivity:
			needDevices, needOutages = true, true
			if w := ruleWindow(r); w > outageWindow {
				outageWindow = w
			}
		case api.ConditionCertExpiry:
			needDevices, needCerts = true, true
		case api.ConditionConfig:
			needDevices, needConfig = true, true
		case api.ConditionDeviceIdentity:
			needDevices, needIdentity = true, true
		case api.ConditionForecast:
			needDevices, needForecasts = true, true
		case api.ConditionServiceDue:
			needDevices, needServicing = true, true
		case api.ConditionVulnerability:
			needDevices = true
		case api.ConditionDeploymentPaused:
			needDeployments = true
		}
	}
	var devices []*api.Device
	if needDevices {
		if devices, err = s.store.ListDevices(ctx); err != nil {
			return err
		}
	}
	certsByDevice := map[string][]*api.DeviceCert{}
	if needCerts {
		all, err := s.store.ListDeviceCerts(ctx, "")
		if err != nil {
			return err
		}
		for _, c := range all {
			certsByDevice[c.DeviceID] = append(certsByDevice[c.DeviceID], c)
		}
	}
	var outages []*api.Outage
	if needOutages {
		if outages, err = s.store.ListOutages(ctx, now.Add(-outageWindow), now, ""); err != nil {
			return err
		}
	}
	var profiles []*api.ConfigProfile
	var configStates map[string][]api.ConfigState
	if needConfig {
		if profiles, err = s.store.ListConfigProfiles(ctx); err != nil {
			return err
		}
		if configStates, err = s.store.AllDeviceConfig(ctx); err != nil {
			return err
		}
	}
	var identity map[string]*api.IdentityAlert
	if needIdentity {
		if identity, err = s.identityAlerts(ctx, devices); err != nil {
			return err
		}
	}
	var forecasts map[string][]api.Forecast
	if needForecasts {
		if forecasts, _, err = s.fleetForecasts(ctx); err != nil {
			return err
		}
	}
	var services []serviceDue
	if needServicing {
		if services, err = s.serviceDues(ctx, devices, now); err != nil {
			return err
		}
	}
	configSeen := map[string]bool{}
	var deps []*api.Deployment
	if needDeployments {
		if deps, err = s.store.ListDeployments(ctx, api.DeploymentPaused); err != nil {
			return err
		}
	}

	mn, err := s.activeMaintenance(ctx, now)
	if err != nil {
		return err
	}
	if !mn.empty() && devices == nil {
		if devices, err = s.store.ListDevices(ctx); err != nil {
			return err
		}
	}
	// held: devices in maintenance that holds alerts.
	held := map[string]bool{}
	if !mn.empty() {
		for _, d := range devices {
			if mn.holdsAlerts(d) {
				held[d.ID] = true
			}
		}
	}

	vscan := s.lastVulnScan()
	want := map[string]candidate{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.Condition {
		case api.ConditionFlakyConnectivity:
			s.flakyCandidates(r, devices, outages, held, now, want)
		case api.ConditionSiteOutage:
			s.siteOutageCandidates(r, devices, held, now, want)
		case api.ConditionConfig:
			s.configCandidates(r, profiles, devices, configStates, held, now, configSeen, want)
		case api.ConditionSiteSilent:
			if err := s.siteSilentCandidates(ctx, r, now, want); err != nil {
				return err
			}
		case api.ConditionDeviceIdentity:
			// Not held by maintenance or a spare's quiet: a copied identity
			// matters whatever the device is doing.
			for _, d := range devices {
				if a := identity[d.ID]; a != nil && ruleCovers(r, d) && d.Lifecycle != api.LifecycleRetired {
					want[r.ID+"/"+d.ID] = candidate{rule: r, key: r.ID + "/" + d.ID, severity: api.HealthCritical, device: d,
						summary: fmt.Sprintf("%s: identity in question: %s", d.Name, a.Reason)}
				}
			}
		case api.ConditionServiceDue:
			s.serviceCandidates(r, services, want)
		case api.ConditionVulnerability:
			if vscan != nil {
				s.vulnCandidates(r, devices, vscan, want)
			}
		case api.ConditionForecast:
			within := float64(r.WithinDays)
			if within == 0 {
				within = 7
			}
			for _, d := range devices {
				if !ruleCovers(r, d) || held[d.ID] || !d.Alerting() {
					continue
				}
				for _, f := range forecasts[d.ID] {
					if f.Days > within || (len(r.CheckKinds) > 0 && !containsStr(r.CheckKinds, f.Kind)) {
						continue
					}
					k := r.ID + "/" + d.ID + "/" + f.Check
					want[k] = candidate{rule: r, key: k, severity: f.Severity, device: d, summary: d.Name + ": " + f.Summary}
				}
			}
		case api.ConditionDeviceOffline:
			limit := time.Duration(max(r.OfflineMinutes, 1)) * time.Minute
			if r.OfflineMinutes == 0 {
				limit = 10 * time.Minute
			}
			for _, d := range devices {
				if !ruleCovers(r, d) || d.LastSeenAt.IsZero() || held[d.ID] || !d.Alerting() {
					continue
				}
				if silent, _ := s.silentFor(d, now, limit); silent {
					gone := now.Sub(d.LastSeenAt)
					want[r.ID+"/"+d.ID] = candidate{rule: r, key: r.ID + "/" + d.ID, severity: api.HealthCritical, device: d,
						summary: fmt.Sprintf("%s has not checked in for %s", d.Name, roundDuration(gone))}
				}
			}
		case api.ConditionHealth:
			minRank := api.HealthRank(api.HealthCritical)
			if r.MinSeverity == api.HealthWarning {
				minRank = api.HealthRank(api.HealthWarning)
			}
			for _, d := range devices {
				if !ruleCovers(r, d) || held[d.ID] || !d.Alerting() {
					continue
				}
				var failing []string
				worst := api.HealthOK
				for _, c := range d.Checks {
					if api.HealthRank(c.Status) < minRank || (len(r.CheckKinds) > 0 && !containsStr(r.CheckKinds, c.Kind)) {
						continue
					}
					failing = append(failing, fmt.Sprintf("%s (%s): %s", c.Name, c.Status, c.Message))
					if api.HealthRank(c.Status) > api.HealthRank(worst) {
						worst = c.Status
					}
				}
				if len(failing) > 0 {
					sort.Strings(failing)
					want[r.ID+"/"+d.ID] = candidate{rule: r, key: r.ID + "/" + d.ID, severity: worst, device: d,
						summary: fmt.Sprintf("%s: %s", d.Name, strings.Join(failing, "; "))}
				}
			}
		case api.ConditionCertExpiry:
			within := r.ExpiryDays
			if within == 0 {
				within = 30
			}
			for _, d := range devices {
				if !ruleCovers(r, d) || held[d.ID] || !d.Alerting() {
					continue
				}
				for _, c := range certsByDevice[d.ID] {
					left := daysLeft(c.Installed, now)
					if left == nil || *left > within {
						continue
					}
					sev, when := api.HealthWarning, fmt.Sprintf("expires in %d days (%s)", *left, c.Installed.NotAfter.Format("2 Jan 2006"))
					if *left <= certCriticalDays {
						sev = api.HealthCritical
					}
					if *left < 0 {
						when = "expired on " + c.Installed.NotAfter.Format("2 Jan 2006")
					}
					summary := fmt.Sprintf("%s: the %s certificate (%s) %s", d.Name, c.Target, c.Installed.CommonName, when)
					if c.Renewal != nil && renewalActive(c.Renewal) {
						summary += "; renewal " + strings.ReplaceAll(c.Renewal.Status, "_", " ")
					}
					k := r.ID + "/" + d.ID + "/" + c.Target
					want[k] = candidate{rule: r, key: k, severity: sev, device: d, summary: summary}
				}
			}
		case api.ConditionServerCertExpiry:
			if !scopeEmpty(r.ClientScope) {
				continue
			}
			st := s.serverCertStatus(ctx)
			if st == nil {
				continue
			}
			within := r.ExpiryDays
			if within == 0 {
				within = serverCertWarnDays
			}
			k := r.ID + "/server-cert"
			switch {
			case st.Certificate != nil && st.DaysLeft != nil && *st.DaysLeft <= within:
				sev, when := api.HealthWarning, fmt.Sprintf("expires in %d days (%s)", *st.DaysLeft, st.Certificate.NotAfter.Format("2 Jan 2006"))
				if *st.DaysLeft <= certCriticalDays {
					sev = api.HealthCritical
				}
				if *st.DaysLeft < 0 {
					when = "has expired"
				}
				want[k] = candidate{rule: r, key: k, severity: sev,
					summary: fmt.Sprintf("The server's TLS certificate (%s) %s: renew it, or devices stop checking in", st.Certificate.CommonName, when)}
			case strings.HasPrefix(st.Error, "devices may not trust it"):
				want[k] = candidate{rule: r, key: k, severity: api.HealthCritical, summary: "The server's TLS certificate: " + st.Error}
			}
		case api.ConditionDeploymentPaused:
			if !scopeEmpty(r.ClientScope) {
				continue // fleet-level: never for client rules
			}
			for _, dep := range deps {
				want[r.ID+"/"+dep.ID] = candidate{rule: r, key: r.ID + "/" + dep.ID, severity: api.HealthCritical, depID: dep.ID,
					summary: fmt.Sprintf("Rollout %q (%s %s) is paused: %s", dep.Name, dep.Package, dep.Version, dep.StatusReason)}
			}
		}
	}

	// Forget config problems that have cleared, so a new one starts afresh.
	s.configSince.Range(func(k, _ any) bool {
		if !configSeen[k.(string)] {
			s.configSince.Delete(k)
		}
		return true
	})

	active, err := s.store.ListAlerts(ctx, true, 10000)
	if err != nil {
		return err
	}
	activeByKey := map[string]*api.Alert{}
	for _, a := range active {
		activeByKey[a.Key] = a
	}

	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parentOf := siteOutageParents(want, keys)
	for _, k := range keys {
		c := want[k]
		a := activeByKey[k]
		parent := parentOf[k]
		if a == nil {
			a = &api.Alert{ID: newID("alr"), RuleID: c.rule.ID, RuleName: c.rule.Name, Condition: c.rule.Condition, Key: k,
				Status: api.AlertFiring, Severity: c.severity, Summary: c.summary, DeploymentID: c.depID,
				StartedAt: now, UpdatedAt: now, Count: 1, GroupedUnder: parent}
			if c.device != nil {
				a.DeviceID, a.DeviceName = c.device.ID, c.device.Name
			}
			if parent != "" {
				// The site outage alert notifies for it.
				if err := s.store.PutAlert(ctx, a); err != nil {
					return err
				}
				continue
			}
			if err := s.fire(ctx, c.rule, a, c.device, now); err != nil {
				return err
			}
			continue
		}
		if coversSeveral(a.Condition) && c.device != nil {
			a.DeviceID, a.DeviceName = c.device.ID, c.device.Name // the one now first
		}
		wasGrouped := a.GroupedUnder != ""
		a.GroupedUnder = parent
		if parent != "" {
			a.Severity, a.Summary, a.UpdatedAt = c.severity, c.summary, now
			if err := s.store.PutAlert(ctx, a); err != nil {
				return err
			}
			continue
		}
		if wasGrouped {
			// Its site recovered but this device did not: now it is its
			// own problem.
			a.Severity, a.Summary, a.UpdatedAt = c.severity, c.summary, now
			if err := s.fire(ctx, c.rule, a, c.device, now); err != nil {
				return err
			}
			continue
		}
		escalated := api.HealthRank(c.severity) > api.HealthRank(a.Severity)
		a.Severity, a.Summary, a.UpdatedAt = c.severity, c.summary, now
		// Acknowledged alerts don't repeat; getting worse notifies and
		// clears the acknowledgement.
		repeat := a.AckedAt == nil && c.rule.RepeatMinutes > 0 && now.Sub(a.LastNotifiedAt) >= time.Duration(c.rule.RepeatMinutes)*time.Minute
		if escalated && a.AckedAt != nil {
			s.logEvent(ctx, "alert.unacknowledged", a.DeviceID, a.DeploymentID, "acknowledgement cleared: "+a.RuleName+" got worse")
			a.AckedBy, a.AckedAt, a.AckNote = "", nil, ""
		}
		if escalated || repeat {
			if err := s.fire(ctx, c.rule, a, c.device, now); err != nil {
				return err
			}
		} else if err := s.store.PutAlert(ctx, a); err != nil {
			return err
		}
	}

	// Devices out of service (spare, in repair, retired or removed): their
	// alerts close without a "resolved" notification, which would be untrue.
	var outOfService map[string]bool
	if devices != nil {
		outOfService = map[string]bool{}
		inFleet := map[string]bool{}
		for _, d := range devices {
			inFleet[d.ID] = true
			if !d.Alerting() {
				outOfService[d.ID] = true
			}
		}
		for _, a := range active {
			if a.DeviceID != "" && !inFleet[a.DeviceID] {
				outOfService[a.DeviceID] = true
			}
		}
	}

	// Resolve alerts whose condition has cleared.
	for _, a := range active {
		if _, still := want[a.Key]; still {
			continue
		}
		if held[a.DeviceID] && a.DeploymentID == "" && !coversSeveral(a.Condition) {
			continue // in maintenance: neither repeats nor resolves until it ends
		}
		if r := ruleByID[a.RuleID]; a.Condition == api.ConditionVulnerability && vscan == nil && r != nil && r.Enabled {
			continue // the server just started: not known yet
		}
		if a.Condition == api.ConditionUpdateFailed && now.Sub(a.UpdatedAt) < eventAlertWindow {
			continue // event-based: stays open for the folding window
		}
		r := ruleByID[a.RuleID]
		a.Status, a.UpdatedAt = api.AlertResolved, now
		a.ResolvedAt = &now
		a.ClosedOutOfService = outOfService[a.DeviceID] && a.DeploymentID == ""
		if err := s.store.PutAlert(ctx, a); err != nil {
			return err
		}
		if a.ClosedOutOfService {
			s.logEvent(ctx, "alert.closed", a.DeviceID, "", "closed (device out of service): "+a.RuleName+" — "+a.Summary)
			continue
		}
		if r != nil && r.Enabled && r.NotifyResolved && a.Condition != api.ConditionUpdateFailed && !a.LastNotifiedAt.IsZero() {
			s.logEvent(ctx, "alert.resolved", a.DeviceID, a.DeploymentID, "resolved: "+a.RuleName+" — "+a.Summary)
			s.dispatch(ctx, r, a, nil)
		}
	}
	if err := s.pruneMaintenance(ctx, now); err != nil {
		return err
	}
	return s.store.PruneAlerts(ctx, now.Add(-alertRetention))
}

// alertOnEvent handles event-based conditions. Failures within one rollout
// fold into a single alert so a bad release doesn't page once per device.
func (s *Server) alertOnEvent(ctx context.Context, typ, deviceID, deploymentID, msg string) {
	if typ != "update.failed" && typ != "update.rolled_back" {
		return
	}
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		s.log.Error("alert rules", "err", err)
		return
	}
	var dev *api.Device
	if deviceID != "" {
		dev, _ = s.store.GetDevice(ctx, deviceID)
	}
	now := s.now()
	if dev != nil && !dev.Alerting() {
		return
	}
	if dev != nil {
		mn, err := s.activeMaintenance(ctx, now)
		if err != nil {
			s.log.Error("maintenance", "err", err)
		} else if mn.holdsAlerts(dev) {
			return
		}
	}
	for _, r := range rules {
		if !r.Enabled || r.Condition != api.ConditionUpdateFailed || !scopeEmpty(r.ClientScope) || (dev != nil && !rollout.Matches(r.Selector, dev)) {
			continue
		}
		key := r.ID + "/" + deploymentID
		var existing *api.Alert
		active, _ := s.store.ListAlerts(ctx, true, 10000)
		for _, a := range active {
			if a.Key == key {
				existing = a
			}
		}
		if existing == nil {
			a := &api.Alert{ID: newID("alr"), RuleID: r.ID, RuleName: r.Name, Condition: r.Condition, Key: key,
				Status: api.AlertFiring, Severity: api.HealthWarning, Summary: msg, DeploymentID: deploymentID,
				StartedAt: now, UpdatedAt: now, Count: 1}
			if dev != nil {
				a.DeviceID, a.DeviceName = dev.ID, dev.Name
			}
			if err := s.fire(ctx, r, a, dev, now); err != nil {
				s.log.Error("fire alert", "err", err)
			}
			continue
		}
		existing.Count++
		// The summary stays about the first device, the alert's own: that
		// device's customer may read it, and the others belong to someone else.
		existing.UpdatedAt = now
		if existing.AckedAt == nil && r.RepeatMinutes > 0 && now.Sub(existing.LastNotifiedAt) >= time.Duration(r.RepeatMinutes)*time.Minute {
			if err := s.fire(ctx, r, existing, dev, now); err != nil {
				s.log.Error("fire alert", "err", err)
			}
			continue
		}
		if err := s.store.PutAlert(ctx, existing); err != nil {
			s.log.Error("store alert", "err", err)
		}
	}
}

func (s *Server) fire(ctx context.Context, r *api.AlertRule, a *api.Alert, dev *api.Device, now time.Time) error {
	a.LastNotifiedAt = now
	if err := s.store.PutAlert(ctx, a); err != nil {
		return err
	}
	s.logEvent(ctx, "alert."+a.Severity, a.DeviceID, a.DeploymentID, a.RuleName+": "+a.Summary)
	s.dispatch(ctx, r, a, dev)
	return nil
}

// dispatch queues a notification on each channel the alert has reached:
// the rule's own and those of escalation steps already taken.
// alertText is an alert's summary for those who see the whole fleet: how
// many devices of a rollout failed, not only the first.
func alertText(a *api.Alert) string {
	if a.Condition == api.ConditionUpdateFailed && a.Count > 1 {
		return fmt.Sprintf("%d updates failed in this rollout; the first: %s", a.Count, a.Summary)
	}
	return a.Summary
}

func (s *Server) dispatch(ctx context.Context, r *api.AlertRule, a *api.Alert, dev *api.Device) {
	s.dispatchTo(ctx, r, a, dev, reachedChannels(r, a), "")
}

// dispatchTo queues a notification on the given channels; escalation names
// the escalation step it is for, if any.
func (s *Server) dispatchTo(ctx context.Context, r *api.AlertRule, a *api.Alert, dev *api.Device, channels []string, escalation string) {
	n := api.AlertNotification{Escalation: escalation, Version: "1", AlertID: a.ID, Status: a.Status, Severity: a.Severity, Rule: r.Name,
		Condition: r.Condition, Summary: alertText(a), DeviceID: a.DeviceID, DeviceName: a.DeviceName,
		DeploymentID: a.DeploymentID, StartedAt: a.StartedAt, ResolvedAt: a.ResolvedAt, Count: a.Count}
	if dev == nil && a.DeviceID != "" {
		dev, _ = s.store.GetDevice(ctx, a.DeviceID)
	}
	if dev != nil {
		n.DeviceLabels = dev.Labels
	}
	if base := s.cfg.Android.PublicURL; base != "" {
		base = strings.TrimRight(base, "/")
		switch {
		case a.DeviceID != "":
			n.URL = base + "/#/devices/" + a.DeviceID
			if coversSeveral(a.Condition) || a.Condition == api.ConditionUpdateFailed {
				n.URL = base + "/#/incidents/" + a.ID
			}
		case a.DeploymentID != "":
			n.URL = base + "/#/deployments/" + a.DeploymentID
		case a.Condition == api.ConditionVulnerability:
			n.URL = base + "/#/vulnerabilities"
		case a.Condition == api.ConditionSiteOutage:
			n.URL = base + "/#/incidents/" + a.ID
		}
	}
	n.RunbookURL = runbookURL(r, s.cfg.Android.PublicURL)
	if strings.HasPrefix(n.RunbookURL, "/") {
		n.RunbookURL = "" // a relative link means nothing outside the dashboard
	}
	for _, id := range channels {
		ch, err := s.store.GetChannel(ctx, id)
		if err != nil {
			s.log.Warn("alert rule refers to a missing channel", "rule", r.Name, "channel", id)
			continue
		}
		s.deliver(ctx, ch, n, s.now())
	}
}

// ruleCovers reports whether a rule applies to a device: its selector, and
// for a client rule also the client's scope.
func ruleCovers(r *api.AlertRule, d *api.Device) bool {
	return rollout.Matches(r.Selector, d) && (scopeEmpty(r.ClientScope) || rollout.Matches(r.ClientScope, d))
}

// sameScope compares two selectors (labels and channel).
func sameScope(a, b api.Selector) bool {
	if a.Channel != b.Channel || len(a.Labels) != len(b.Labels) {
		return false
	}
	for k, v := range a.Labels {
		if b.Labels[k] != v {
			return false
		}
	}
	return true
}

// alertAccess decides who sees and manages rules and channels. Admins
// manage everything. A client object (non-empty scope) is visible to anyone
// with a grant on exactly that scope and editable by its operators. Vendor
// rules are visible to fleet-wide staff; vendor channels only to admins.
func alertAccess(p *principal, sc api.Selector, channel bool) (see, edit bool) {
	if p.fleetRole() == api.RoleAdmin {
		return true, true
	}
	if scopeEmpty(sc) {
		return !channel && p.fleetRole() != "", false
	}
	for _, g := range p.grants {
		if sameScope(g.Scope, sc) {
			see = true
			edit = edit || api.RoleRank(g.Role) >= api.RoleRank(api.RoleOperator)
		}
	}
	return see, edit
}

// pickClientScope resolves which client a new rule or channel belongs to.
// Admins may leave it empty (a vendor object). Others must name one where
// they are operators, or have exactly one such scope.
func pickClientScope(p *principal, sc api.Selector, channel bool, what string) (api.Selector, error) {
	if sc.Group != "" || len(sc.DeviceIDs) > 0 {
		return sc, errors.New("a client is named by labels (e.g. customer=acme), not a device group or device IDs")
	}
	if !scopeEmpty(sc) || p.fleetRole() == api.RoleAdmin {
		if _, edit := alertAccess(p, sc, channel); !edit {
			return sc, fmt.Errorf("you can only manage %s for clients where you are an operator", what)
		}
		return sc, nil
	}
	var cands []api.Selector
	for _, g := range p.grants {
		if !scopeEmpty(g.Scope) && api.RoleRank(g.Role) >= api.RoleRank(api.RoleOperator) {
			cands = append(cands, g.Scope)
		}
	}
	switch len(cands) {
	case 0:
		return sc, fmt.Errorf("only admins manage fleet-wide %s; a client's need the operator role for that client", what)
	case 1:
		return cands[0], nil
	}
	return sc, errors.New("say which client this is for (client_scope)")
}

func roundDuration(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- admin API: channels ----

const redacted = "********"

// redactChannel hides secrets in API responses.
func redactChannel(c api.NotificationChannel) api.NotificationChannel {
	if c.Webhook != nil {
		w := *c.Webhook
		if w.Secret != "" {
			w.Secret = redacted
		}
		if len(w.Headers) > 0 {
			h := map[string]string{}
			for k, v := range w.Headers {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "auth") || strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "secret") {
					v = redacted
				}
				h[k] = v
			}
			w.Headers = h
		}
		c.Webhook = &w
	}
	if c.Slack != nil {
		sl := *c.Slack
		if u, err := url.Parse(sl.WebhookURL); err == nil && u.Host != "" {
			sl.WebhookURL = u.Scheme + "://" + u.Host + "/" + redacted
		}
		c.Slack = &sl
	}
	if c.Email != nil {
		e := *c.Email
		if e.Password != "" {
			e.Password = redacted
		}
		c.Email = &e
	}
	return c
}

// keepSecrets restores secrets the client sent back redacted.
func keepSecrets(c, old *api.NotificationChannel) {
	if c.Webhook != nil && old.Webhook != nil {
		if c.Webhook.Secret == redacted {
			c.Webhook.Secret = old.Webhook.Secret
		}
		for k, v := range c.Webhook.Headers {
			if v == redacted {
				c.Webhook.Headers[k] = old.Webhook.Headers[k]
			}
		}
	}
	if c.Slack != nil && old.Slack != nil && strings.HasSuffix(c.Slack.WebhookURL, "/"+redacted) {
		c.Slack.WebhookURL = old.Slack.WebhookURL
	}
	if c.Email != nil && old.Email != nil && c.Email.Password == redacted {
		c.Email.Password = old.Email.Password
	}
}

func validateChannel(c *api.NotificationChannel) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return errors.New("name is required")
	}
	httpURL := func(s string) error {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("a valid http(s) URL is required")
		}
		return nil
	}
	switch c.Type {
	case "webhook":
		if c.Webhook == nil {
			return errors.New("webhook settings are required")
		}
		if err := httpURL(c.Webhook.URL); err != nil {
			return err
		}
		if c.Webhook.BodyTemplate != "" {
			if _, err := renderTemplate(c.Webhook.BodyTemplate, sampleNotification()); err != nil {
				return err
			}
		}
		c.Slack, c.Email = nil, nil
	case "slack":
		if c.Slack == nil {
			return errors.New("slack settings are required")
		}
		if err := httpURL(c.Slack.WebhookURL); err != nil {
			return err
		}
		c.Webhook, c.Email = nil, nil
	case "email":
		e := c.Email
		if e == nil || len(e.To) == 0 {
			return errors.New("email needs at least one recipient")
		}
		if e.Host != "" { // its own server; otherwise the server's relay sends it
			if _, err := mail.ParseAddress(e.From); err != nil {
				return errors.New("invalid from address")
			}
		}
		for _, to := range e.To {
			if _, err := mail.ParseAddress(to); err != nil {
				return fmt.Errorf("invalid recipient %q", to)
			}
		}
		c.Webhook, c.Slack = nil, nil
	case "rotation":
		if err := validateRotation(c.Rotation); err != nil {
			return err
		}
		c.Webhook, c.Slack, c.Email = nil, nil, nil
	default:
		return errors.New("type must be webhook, slack, email or rotation")
	}
	if c.Type != "rotation" {
		c.Rotation = nil
	}
	c.OnCallNow, c.QuietNow = "", false
	return validateSchedule(c.Schedule)
}

func sampleNotification() api.AlertNotification {
	return api.AlertNotification{Version: "1", AlertID: "alr_test", Status: "test", Severity: api.HealthWarning,
		Rule: "Test notification", Condition: api.ConditionHealth, Summary: "This is a test notification from Armada.",
		DeviceID: "dev_example", DeviceName: "example-device", DeviceLabels: map[string]string{"site": "example"},
		StartedAt: time.Now().UTC(), Count: 1}
}

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	chs, err := s.store.ListChannels(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	p := principalFrom(r.Context())
	names := map[string]string{}
	for _, c := range chs {
		names[c.ID] = c.Name
	}
	out := make([]api.NotificationChannel, 0, len(chs))
	now := s.now()
	for _, c := range chs {
		if see, _ := alertAccess(p, c.ClientScope, true); see {
			rc := redactChannel(*c)
			decorateChannel(&rc, names, now)
			out = append(out, rc)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSaveChannel(w http.ResponseWriter, r *http.Request) {
	var c api.NotificationChannel
	if !readJSON(w, r, &c) {
		return
	}
	now := s.now()
	p := principalFrom(r.Context())
	status := http.StatusCreated
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetChannel(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		if see, edit := alertAccess(p, old.ClientScope, true); !see {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		} else if !edit {
			writeError(w, http.StatusForbidden, "you can't change this channel")
			return
		}
		c.ID, c.CreatedAt, c.ClientScope, status = old.ID, old.CreatedAt, old.ClientScope, http.StatusOK
		keepSecrets(&c, old)
	} else {
		sc, err := pickClientScope(p, c.ClientScope, true, "alerts")
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		c.ID, c.CreatedAt, c.ClientScope = newID("chn"), now, sc
	}
	if err := validateChannel(&c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if c.Type == "email" && c.Email.Host == "" && s.cfg.SMTPRelay.Host == "" {
		writeError(w, http.StatusBadRequest, "set the email server, or configure the server's SMTP relay (-smtp-host)")
		return
	}
	if err := s.validateClientChannel(&c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkRotationMembers(r.Context(), &c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c.UpdatedAt = now
	if err := s.store.PutChannel(r.Context(), &c); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, redactChannel(c))
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	if !s.canEditChannel(w, r) {
		return
	}
	if err := s.store.DeleteChannel(r.Context(), r.PathValue("id")); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "channel not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestChannel sends a sample notification right away and reports the outcome.
func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request) {
	if !s.canEditChannel(w, r) {
		return
	}
	c, err := s.store.GetChannel(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internalError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if c.Type == "rotation" { // test the member on call now, ignoring quiet hours
		member, _ := onCall(c.Rotation, s.now())
		if c, err = s.store.GetChannel(ctx, member); err != nil {
			writeError(w, http.StatusBadRequest, "the member on call is missing")
			return
		}
	}
	if err := s.sendNotification(ctx, c, sampleNotification()); err != nil {
		writeError(w, http.StatusBadGateway, "delivery failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// ---- admin API: rules and alerts ----

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListAlertRules(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	p := principalFrom(r.Context())
	out := []*api.AlertRule{}
	for _, rl := range rules {
		if see, _ := alertAccess(p, rl.ClientScope, false); see {
			out = append(out, rl)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSaveAlertRule(w http.ResponseWriter, r *http.Request) {
	var rule api.AlertRule
	if !readJSON(w, r, &rule) {
		return
	}
	if !s.groupExists(w, r, rule.Selector) {
		return
	}
	ctx := r.Context()
	now := s.now()
	p := principalFrom(ctx)
	status := http.StatusCreated
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetAlertRule(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		if see, edit := alertAccess(p, old.ClientScope, false); !see {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		} else if !edit {
			writeError(w, http.StatusForbidden, "you can't change this rule")
			return
		}
		rule.ID, rule.CreatedAt, rule.ClientScope, rule.CreatedBy, status = old.ID, old.CreatedAt, old.ClientScope, old.CreatedBy, http.StatusOK
	} else {
		sc, err := pickClientScope(p, rule.ClientScope, false, "alerts")
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		rule.ID, rule.CreatedAt, rule.ClientScope, rule.CreatedBy = newID("rul"), now, sc, p.name
	}
	if !scopeEmpty(rule.ClientScope) && !slices.Contains(clientConditions, rule.Condition) {
		writeError(w, http.StatusBadRequest, "client alert rules can watch "+strings.Join(clientConditions, ", ")+"; update failures, paused rollouts, configuration and the server's certificate are vendor-wide")
		return
	}
	rule.Name = strings.TrimSpace(rule.Name)
	rule.RunbookURL = strings.TrimSpace(rule.RunbookURL)
	switch {
	case rule.Name == "":
		writeError(w, http.StatusBadRequest, "name is required")
		return
	case !slices.Contains(allConditions, rule.Condition):
		writeError(w, http.StatusBadRequest, "condition must be one of "+strings.Join(allConditions, ", "))
		return
	case !validRunbookURL(strings.TrimSpace(rule.RunbookURL)):
		writeError(w, http.StatusBadRequest, "runbook_url must be an http(s) URL of up to 500 characters")
		return
	case rule.Disconnections < 0 || rule.WindowHours < 0 || rule.WindowHours > 24*30 || rule.MinDevices < 0 || rule.MinPercent < 0 || rule.MinPercent > 100:
		writeError(w, http.StatusBadRequest, "disconnections, window_hours (up to 720), min_devices and min_percent (0-100) must be in range")
		return
	case rule.GroupBy != "" && !labelKeyRe.MatchString(rule.GroupBy):
		writeError(w, http.StatusBadRequest, "group_by must be a label key, e.g. site")
		return
	case rule.ExpiryDays < 0 || rule.ExpiryDays > 365:
		writeError(w, http.StatusBadRequest, "expiry_days must be between 1 and 365")
		return
	case rule.WithinDays < 0 || rule.WithinDays > 365:
		writeError(w, http.StatusBadRequest, "within_days must be between 1 and 365")
		return
	case rule.MinSeverity != "" && rule.MinSeverity != api.HealthWarning && rule.MinSeverity != api.HealthCritical:
		writeError(w, http.StatusBadRequest, "min_severity must be warning or critical")
		return
	case rule.ForMinutes < 0 || rule.ForMinutes > 10080:
		writeError(w, http.StatusBadRequest, "for_minutes must be between 0 and 10080 (a week)")
		return
	case rule.OfflineMinutes < 0 || rule.RepeatMinutes < 0:
		writeError(w, http.StatusBadRequest, "minutes must not be negative")
		return
	}
	if err := validLabels(rule.Selector.Labels); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, id := range rule.Channels {
		ch, err := s.store.GetChannel(ctx, id)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown channel "+id)
			return
		}
		// A client's alerts only go to that client's channels, and vendor
		// alerts only to vendor channels: no client sees another's devices.
		if !sameScope(ch.ClientScope, rule.ClientScope) {
			writeError(w, http.StatusBadRequest, "channel "+ch.Name+" belongs to a different client")
			return
		}
	}
	if len(rule.Escalation) > maxEscalationSteps {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("escalation has at most %d steps", maxEscalationSteps))
		return
	}
	prev := 0
	for i := range rule.Escalation {
		st := &rule.Escalation[i]
		st.Label = strings.TrimSpace(st.Label)
		if st.AfterMinutes <= prev || st.AfterMinutes > 7*24*60 || len(st.Channels) == 0 || len(st.Label) > 40 {
			writeError(w, http.StatusBadRequest, "each escalation step needs channels and a delay in minutes (up to a week), later than the step before")
			return
		}
		prev = st.AfterMinutes
		for _, id := range st.Channels {
			ch, err := s.store.GetChannel(ctx, id)
			if err != nil {
				writeError(w, http.StatusBadRequest, "unknown channel "+id)
				return
			}
			if !sameScope(ch.ClientScope, rule.ClientScope) {
				writeError(w, http.StatusBadRequest, "channel "+ch.Name+" belongs to a different client")
				return
			}
		}
	}
	if rule.Channels == nil {
		rule.Channels = []string{}
	}
	rule.UpdatedAt = now
	if err := s.store.PutAlertRule(ctx, &rule); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, rule)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	old, err := s.store.GetAlertRule(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if see, edit := alertAccess(principalFrom(r.Context()), old.ClientScope, false); !see {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	} else if !edit {
		writeError(w, http.StatusForbidden, "you can't delete this rule")
		return
	}
	if err := s.store.DeleteAlertRule(r.Context(), old.ID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	// Every firing alert, or the latest 500. What the caller may not see is
	// taken out first, so another client's alerts can't crowd theirs out.
	firing := r.URL.Query().Get("status") == api.AlertFiring
	alerts, err := s.store.ListAlerts(r.Context(), firing, 10000)
	if err != nil {
		s.internalError(w, err)
		return
	}
	alerts = s.visibleAlerts(r.Context(), principalFrom(r.Context()), alerts)
	if !firing && len(alerts) > 500 {
		alerts = alerts[:500]
	}
	if rules, err := s.store.ListAlertRules(r.Context()); err == nil {
		byID := map[string]*api.AlertRule{}
		for _, ru := range rules {
			byID[ru.ID] = ru
		}
		for _, a := range alerts {
			ru := byID[a.RuleID]
			if ru == nil {
				ru = &api.AlertRule{Condition: a.Condition}
			}
			a.RunbookURL = runbookURL(ru, "")
		}
	}
	if mn, err := s.activeMaintenance(r.Context(), s.now()); err == nil && !mn.empty() {
		devs := map[string]*api.Device{}
		for _, a := range alerts {
			if a.Status != api.AlertFiring || a.DeviceID == "" {
				continue
			}
			d, ok := devs[a.DeviceID]
			if !ok {
				d, _ = s.store.GetDevice(r.Context(), a.DeviceID)
				devs[a.DeviceID] = d
			}
			a.InMaintenance = d != nil && mn.holdsAlerts(d)
		}
	}
	writeJSON(w, http.StatusOK, nonNil(alerts))
}

// canEditChannel checks the caller may change the channel in the path.
func (s *Server) canEditChannel(w http.ResponseWriter, r *http.Request) bool {
	c, err := s.store.GetChannel(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "channel not found")
		return false
	} else if err != nil {
		s.internalError(w, err)
		return false
	}
	see, edit := alertAccess(principalFrom(r.Context()), c.ClientScope, true)
	if !see {
		writeError(w, http.StatusNotFound, "channel not found")
		return false
	}
	if !edit {
		writeError(w, http.StatusForbidden, "you can't change this channel")
		return false
	}
	return true
}

// validateClientChannel adds the limits on channels clients configure: the
// server makes these requests on their behalf.
func (s *Server) validateClientChannel(c *api.NotificationChannel) error {
	if scopeEmpty(c.ClientScope) {
		return nil
	}
	httpsOnly := func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return errors.New("client webhooks must use an https:// URL")
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil && !publicIP(ip) && !s.allowPrivateClientTargets {
			return errNonPublic
		}
		return nil
	}
	switch c.Type {
	case "webhook":
		if err := httpsOnly(c.Webhook.URL); err != nil {
			return err
		}
		if c.Webhook.BodyTemplate != "" {
			return errors.New("client webhooks send the standard JSON notification; custom body templates are vendor-only")
		}
		if m := strings.ToUpper(c.Webhook.Method); m != "" && m != http.MethodPost && m != http.MethodPut {
			return errors.New("client webhooks use POST or PUT")
		}
	case "slack":
		if err := httpsOnly(c.Slack.WebhookURL); err != nil {
			return err
		}
	case "email":
		if s.cfg.SMTPRelay.Host == "" {
			return errors.New("email alerts for clients need the server's SMTP relay (-smtp-host); ask your vendor")
		}
		if len(c.Email.To) > 20 {
			return errors.New("at most 20 recipients")
		}
		// Clients choose recipients only; the relay sends.
		c.Email = &api.EmailConfig{To: c.Email.To}
	}
	return nil
}

var (
	allConditions = []string{api.ConditionDeviceOffline, api.ConditionHealth, api.ConditionCertExpiry, api.ConditionFlakyConnectivity,
		api.ConditionSiteOutage, api.ConditionServerCertExpiry, api.ConditionUpdateFailed, api.ConditionDeploymentPaused, api.ConditionSiteSilent, api.ConditionConfig,
		api.ConditionDeviceIdentity, api.ConditionForecast, api.ConditionServiceDue, api.ConditionVulnerability}
	// clientConditions are about a client's own devices.
	clientConditions = []string{api.ConditionDeviceOffline, api.ConditionHealth, api.ConditionCertExpiry, api.ConditionFlakyConnectivity, api.ConditionSiteOutage,
		api.ConditionForecast, api.ConditionServiceDue, api.ConditionVulnerability}
)

// coversSeveral: one alert stands for several devices. It names one of
// them only so that a client's users can see it, whichever is first now.
func coversSeveral(condition string) bool {
	return condition == api.ConditionServiceDue || condition == api.ConditionVulnerability
}

func ruleWindow(r *api.AlertRule) time.Duration {
	if r.WindowHours > 0 {
		return time.Duration(r.WindowHours) * time.Hour
	}
	return 24 * time.Hour
}

// flakyCandidates: devices that lost their connection at least N times
// in the rule's window.
func (s *Server) flakyCandidates(r *api.AlertRule, devices []*api.Device, outages []*api.Outage, held map[string]bool, now time.Time, want map[string]candidate) {
	n := r.Disconnections
	if n <= 0 {
		n = 5
	}
	window := ruleWindow(r)
	byDev := map[string][]*api.Outage{}
	for _, o := range outages { // newest first
		if now.Sub(o.EndedAt) <= window {
			byDev[o.DeviceID] = append(byDev[o.DeviceID], o)
		}
	}
	for _, d := range devices {
		os := byDev[d.ID]
		if len(os) < n || !ruleCovers(r, d) || held[d.ID] || !d.Alerting() {
			continue
		}
		network, restart := 0, 0
		var offline time.Duration
		for _, o := range os {
			offline += o.EndedAt.Sub(o.StartedAt)
			switch o.Cause {
			case api.OutageNetwork:
				network++
			case api.OutageRestart:
				restart++
			}
		}
		summary := fmt.Sprintf("%s lost its connection %d times in %s (%d network, %d restart; %s offline in all)",
			d.Name, len(os), roundDuration(window), network, restart, roundDuration(offline))
		if os[0].Detail != "" {
			summary += "; last error: " + os[0].Detail
		}
		key := r.ID + "/" + d.ID
		want[key] = candidate{rule: r, key: key, severity: api.HealthWarning, device: d, summary: summary}
	}
}

// siteOutageCandidates: label groups (sites) with many devices offline at
// once. One alert per group, not per device.
func (s *Server) siteOutageCandidates(r *api.AlertRule, devices []*api.Device, held map[string]bool, now time.Time, want map[string]candidate) {
	key := r.GroupBy
	if key == "" {
		key = "site"
	}
	minDev, minPct := r.MinDevices, r.MinPercent
	if minDev <= 0 {
		minDev = 3
	}
	if minPct <= 0 {
		minPct = 50
	}
	limit := time.Duration(r.OfflineMinutes) * time.Minute
	if limit <= 0 {
		limit = 5 * time.Minute
	}
	type group struct {
		total, offline int
		since          time.Time
		first          *api.Device // the first to go offline; the alert hangs off it so clients see it
		members        []string
	}
	groups := map[string]*group{}
	for _, d := range devices {
		v := d.Labels[key]
		if v == "" || !ruleCovers(r, d) || held[d.ID] || !d.Alerting() || d.ParentID != "" || d.LastSeenAt.IsZero() {
			continue
		}
		g := groups[v]
		if g == nil {
			g = &group{}
			groups[v] = g
		}
		g.total++
		if silent, _ := s.silentFor(d, now, limit); silent {
			g.offline++
			g.members = append(g.members, d.ID)
			if g.since.IsZero() || d.LastSeenAt.Before(g.since) {
				g.since, g.first = d.LastSeenAt, d
			}
		}
	}
	for v, g := range groups {
		if g.offline < minDev || g.offline*100 < minPct*g.total {
			continue
		}
		k := r.ID + "/" + key + "=" + v
		dev := g.first
		if scopeEmpty(r.ClientScope) {
			// A vendor rule's groups can span clients: don't hang the alert
			// (and its counts) off one client's device.
			dev = nil
		}
		want[k] = candidate{rule: r, key: k, severity: api.HealthCritical, device: dev, members: g.members,
			summary: fmt.Sprintf("%d of %d devices at %s=%s are offline (the first since %s): the site's internet, power or proxy may be down",
				g.offline, g.total, key, v, g.since.UTC().Format("15:04 MST"))}
	}
}

// siteOutageParents finds, for each device_offline candidate, a site
// outage candidate that explains it: the device is one of the site's
// offline devices, both rules belong to the same client (or both are
// vendor rules), and the site rule reaches every channel the device rule
// would (escalation steps included), so grouping costs nobody a
// notification. It returns the parent's key by child key.
func siteOutageParents(want map[string]candidate, keys []string) map[string]string {
	sites := map[string][]string{} // device ID -> site outage candidate keys
	for _, k := range keys {
		c := want[k]
		if c.rule.Condition != api.ConditionSiteOutage {
			continue
		}
		for _, id := range c.members {
			sites[id] = append(sites[id], k)
		}
	}
	if len(sites) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, k := range keys {
		c := want[k]
		if c.rule.Condition != api.ConditionDeviceOffline || c.device == nil {
			continue
		}
		for _, sk := range sites[c.device.ID] {
			if covers(want[sk].rule, c.rule) {
				out[k] = sk
				break
			}
		}
	}
	return out
}

// covers reports whether alerts of rule site reach everyone alerts of rule
// dev would.
func covers(site, dev *api.AlertRule) bool {
	if !sameScope(site.ClientScope, dev.ClientScope) {
		return false
	}
	all := func(r *api.AlertRule) []string {
		return reachedChannels(r, &api.Alert{EscalationLevel: len(r.Escalation)})
	}
	have := all(site)
	for _, ch := range all(dev) {
		if !slices.Contains(have, ch) {
			return false
		}
	}
	return true
}

// serviceCandidates: servicing that is overdue, or due within the rule's
// within_days. One alert per plan and customer: a plan's devices often fall
// due on the same day, and one visit does them. Maintenance doesn't hold it:
// the work is often done in one, and that doesn't make the service done.
func (s *Server) serviceCandidates(r *api.AlertRule, services []serviceDue, want map[string]candidate) {
	type group struct {
		plan    *api.ServicePlan
		due     []serviceDue
		overdue int
	}
	groups := map[string]*group{}
	for _, x := range services {
		late := x.state == api.ServiceOverdue
		if !late && (r.WithinDays == 0 || x.days > r.WithinDays) || !ruleCovers(r, x.device) {
			continue
		}
		k := r.ID + "/" + x.plan.ID + "/" + s.customerOfDevice(x.device)
		g := groups[k]
		if g == nil {
			g = &group{plan: x.plan}
			groups[k] = g
		}
		g.due = append(g.due, x)
		if late {
			g.overdue++
		}
	}
	for k, g := range groups {
		slices.SortFunc(g.due, serviceDue.before)
		first := g.due[0]
		names := make([]string, len(g.due))
		for i, x := range g.due {
			names[i] = x.device.Name
		}
		when := "due"
		switch {
		case g.overdue == len(g.due):
			when = "overdue"
		case g.overdue > 0:
			when = fmt.Sprintf("due (%d overdue)", g.overdue)
		}
		summary := fmt.Sprintf("%q is %s on %s: %s", g.plan.Name, when, plural(len(g.due), "device"), listSome(names, 5))
		if c := s.customerOfDevice(first.device); c != "" && scopeEmpty(r.ClientScope) {
			summary += " (" + c + ")"
		}
		verb := "is"
		if first.state == api.ServiceOverdue {
			verb = "was"
		}
		summary += fmt.Sprintf("; the earliest %s due on %s", verb, first.due.Format("2 Jan 2006"))
		// Like a site outage, a vendor rule's alert isn't hung off one
		// device: its counts may take in sites an account can't see.
		dev := first.device
		if scopeEmpty(r.ClientScope) {
			dev = nil
		}
		want[k] = candidate{rule: r, key: k, severity: api.HealthWarning, device: dev, summary: summary}
	}
}
