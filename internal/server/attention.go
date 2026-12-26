package server

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// handleAttention answers the overview's first question: what needs
// someone now, who it touches and what to do next.
func (s *Server) handleAttention(w http.ResponseWriter, r *http.Request) {
	a, err := s.attention(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// customerTally counts problems per customer for one kind of item.
type customerTally map[string]int

func (t customerTally) add(c string) { t[c]++ }

// top names the customers most affected first ("" is shown as "no customer").
func (t customerTally) top() []string {
	out := make([]string, 0, len(t))
	for c := range t {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if t[out[i]] != t[out[j]] {
			return t[out[i]] > t[out[j]]
		}
		return out[i] < out[j]
	})
	for i, c := range out {
		if c == "" {
			out[i] = "(no customer)"
		}
	}
	return out
}

// attention gathers what p may see. It reads the device list from memory
// and a few small tables, so the overview can refresh it often.
func (s *Server) attention(ctx context.Context, p *principal) (*api.Attention, error) {
	now := s.now()
	a := &api.Attention{CheckedAt: now.UTC(), Items: []api.AttentionItem{}, Customers: []api.CustomerImpact{}, CustomerLabel: s.cfg.CustomerLabel}
	label := s.cfg.CustomerLabel
	customerOf := func(d *api.Device) string {
		if label == "" || d == nil {
			return ""
		}
		return d.Labels[label]
	}

	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	identity, err := s.identityAlerts(ctx, devs)
	if err != nil {
		return nil, err
	}
	inView := map[string]*api.Device{} // every non-retired device p sees
	impact := map[string]*api.CustomerImpact{}
	imp := func(c string) *api.CustomerImpact {
		if impact[c] == nil {
			impact[c] = &api.CustomerImpact{Customer: c}
		}
		return impact[c]
	}
	ident := customerTally{}
	var offlineDevs, criticalDevs []*api.Device
	var identDevs []*api.Device
	unknown, activeDevs := 0, 0
	for _, d := range devs {
		if !p.inView(d) || d.Lifecycle == api.LifecycleRetired {
			continue
		}
		s.decorate(d)
		inView[d.ID] = d
		if identity[d.ID] != nil {
			ident.add(customerOf(d))
			imp(customerOf(d)).Identity++
			identDevs = append(identDevs, d)
		}
		if d.ParentID != "" || d.Lifecycle != api.LifecycleActive {
			continue // peripherals and stock aren't expected to be online
		}
		c := imp(customerOf(d))
		c.Devices++
		activeDevs++
		switch d.Status {
		case api.DeviceOffline:
			offlineDevs = append(offlineDevs, d)
			c.Offline++
		case api.DeviceUnknown:
			unknown++
			c.Unknown++
		}
		if d.Health == api.HealthCritical {
			criticalDevs = append(criticalDevs, d)
			c.HealthCritical++
		}
	}
	add := func(it api.AttentionItem, t customerTally) {
		if label != "" && t != nil {
			it.Customers = t.top()
		}
		a.Items = append(a.Items, it)
	}
	deviceLink := func(list []*api.Device, all string) string {
		if len(list) == 1 {
			return "#/devices/" + list[0].ID
		}
		return all
	}

	// Nearly everything gone at once is seldom that many faults.
	if n, at := wentTogether(offlineDevs); !p.scoped() && !p.viewing() && activeDevs >= 10 && n*10 >= activeDevs*8 {
		add(api.AttentionItem{Kind: "server_network", Severity: api.AttentionCritical, Count: n, Since: &at,
			Title:  fmt.Sprintf("%d of %d devices went silent at about the same time", n, activeDevs),
			Detail: "Devices at different sites seldom fail together, so the cause may be here rather than there.",
			Action: "Check this server first, from outside its own network: its internet connection, DNS name, TLS certificate and any proxy in front of it.",
			Link:   "#/setup"}, nil)
	}

	// A device whose identity is in question may be a stolen copy.
	if n := len(identDevs); n > 0 {
		sort.Slice(identDevs, func(i, j int) bool { return identDevs[i].Name < identDevs[j].Name })
		add(api.AttentionItem{Kind: "identity", Severity: api.AttentionCritical, Count: n,
			Title:  countOf(n, "device's identity is in question", "devices' identities are in question"),
			Detail: "Two copies seem to be checking in, the key was used without its hardware, or the hardware changed: " + listSome(deviceNames(identDevs), 5) + ".",
			Action: "Check the device; if its key was copied, rotate it or retire the device, then clear the alert.",
			Link:   deviceLink(identDevs, "#/devices")}, ident)
	}

	// Firing alerts, the critical ones first.
	firing, err := s.store.ListAlerts(ctx, true, 10000)
	if err != nil {
		return nil, err
	}
	firing = s.visibleAlerts(ctx, p, firing)
	canAck := slices.ContainsFunc(p.grants, func(g api.Grant) bool { return api.RoleRank(g.Role) >= api.RoleRank(api.RoleSupport) })
	seenAlerts := firing[:0:0]
	// Devices whose trouble an alert already tells about.
	offlineTold, healthTold := map[string]bool{}, map[string]bool{}
	for _, al := range firing {
		if al.DeviceID != "" {
			d := inView[al.DeviceID]
			if d == nil && p.viewing() {
				continue // outside the picked customer or project
			}
			imp(customerOf(d)).Alerts++
			switch al.Condition {
			case api.ConditionDeviceOffline:
				offlineTold[al.DeviceID] = true
			case api.ConditionHealth:
				healthTold[al.DeviceID] = healthTold[al.DeviceID] || al.Severity == api.HealthCritical
			}
		}
		seenAlerts = append(seenAlerts, al)
	}
	incs := incidents(seenAlerts)
	s.nameCustomers(incs, seenAlerts, func(id string) string { return customerOf(inView[id]) })
	if err := s.linkRunbooks(ctx, incs); err != nil {
		return nil, err
	}
	alertsAt := len(a.Items) // where the incidents go, once it is known what else is listed

	rest, critical := criticalDevs[:0:0], customerTally{}
	for _, d := range criticalDevs {
		if !healthTold[d.ID] {
			rest = append(rest, d)
			critical.add(customerOf(d))
		}
	}
	if n := len(rest); n > 0 {
		add(api.AttentionItem{Kind: "health", Severity: api.AttentionCritical, Count: n,
			Title:  countOf(n, "device", "devices") + " in critical health" + map[bool]string{true: ", with no alert for it", false: ""}[len(firing) > 0],
			Detail: listSome(deviceNames(rest), 5) + ".",
			Action: "Open the device's page to see which check fails. An alert rule for failing health checks would tell someone.",
			Link:   deviceLink(rest, "#/devices?health=critical")}, critical)
	}

	if unknown > 0 {
		b := s.lastBlindSpot()
		add(api.AttentionItem{Kind: "unknown", Severity: api.AttentionInfo, Count: unknown,
			Title:  countOf(unknown, "device not heard from since the server was away", "devices not heard from since the server was away"),
			Detail: "The server took no check-ins for " + roundDuration(b.End.Sub(b.Start)) + ", until " + b.End.UTC().Format("15:04 MST") + ". Whether these devices are fine isn't known yet.",
			Action: "Wait: devices reconnect by themselves within minutes, and those that don't then count as offline.",
			Link:   "#/devices?status=unknown"}, nil)
	}

	// Offline devices. A customer with every device offline points to a
	// site or network outage rather than many separate faults.
	quiet, offline, down := offlineDevs[:0:0], customerTally{}, []string{}
	for _, d := range offlineDevs {
		if !offlineTold[d.ID] {
			quiet = append(quiet, d)
			offline.add(customerOf(d))
		}
	}
	for c := range offline {
		if ci := impact[c]; label != "" && c != "" && ci.Devices >= 2 && ci.Offline == ci.Devices {
			down = append(down, c)
		}
	}
	if n := len(quiet); n > 0 {
		sort.Strings(down)
		it := api.AttentionItem{Kind: "offline", Severity: api.AttentionWarning, Count: n,
			Title:  countOf(n, "device offline", "devices offline") + map[bool]string{true: ", with no alert for it", false: ""}[len(firing) > 0],
			Detail: listSome(deviceNames(quiet), 5) + ".",
			Action: "Check whether they're powered and connected; the device page shows when each was last seen and why it dropped.",
			Link:   deviceLink(quiet, "#/devices?status=offline")}
		if len(down) > 0 {
			it.Severity = api.AttentionCritical
			it.Detail = fmt.Sprintf("Every device of %s is offline: likely a site or network outage, not %d separate faults.", listSome(down, 3), n)
			it.Action = "Contact the site about power and internet first; the devices will catch up when they're back."
		}
		add(it, offline)
	}

	// Certificates expired or failing to renew, then expiring soon.
	certs, err := s.certInsights(ctx, inView)
	if err != nil {
		return nil, err
	}
	if n := certs.Expired + certs.Failed; n > 0 {
		t := customerTally{}
		for _, c := range certs.Items {
			if (c.DaysLeft != nil && *c.DaysLeft < 0) || (c.Renewal != nil && c.Renewal.Status == "failed") {
				t.add(customerOf(inView[c.DeviceID]))
			}
		}
		add(api.AttentionItem{Kind: "certificates", Severity: api.AttentionCritical, Count: n,
			Title:  strings.Join(nonEmpty(countIf(certs.Expired, "certificate expired", "certificates expired"), countIf(certs.Failed, "renewal failed", "renewals failed")), ", "),
			Action: "Renew them now: services using them may already refuse connections.",
			Link:   "#/certificates"}, t)
	}
	if n := certs.Expiring + certs.Waiting; n > 0 {
		add(api.AttentionItem{Kind: "certificates", Severity: api.AttentionWarning, Count: n,
			Title: strings.Join(nonEmpty(countIf(certs.Expiring, "certificate expiring within 30 days", "certificates expiring within 30 days"),
				countIf(certs.Waiting, "waiting for the client's signed certificate", "waiting for the client's signed certificates")), ", "),
			Action: "Start the renewals, or chase the client for the signed certificates.",
			Link:   "#/certificates"}, nil)
	}

	// Forecasts: what will fail soon at the current rate (disk full, out of
	// memory, storage worn out, too hot).
	if byDevice, _, err := s.fleetForecasts(ctx); err != nil {
		s.log.Warn("forecasts not worked out", "err", err)
	} else {
		t := customerTally{}
		var soon []*api.Device
		whats := map[string]bool{}
		for id, fs := range byDevice {
			d := inView[id]
			if d == nil {
				continue
			}
			hit := false
			for _, f := range fs {
				if f.Severity == api.HealthCritical {
					hit, whats[f.What] = true, true
				}
			}
			if hit {
				soon = append(soon, d)
				t.add(customerOf(d))
			}
		}
		if n := len(soon); n > 0 {
			sort.Slice(soon, func(i, j int) bool { return soon[i].Name < soon[j].Name })
			kinds := make([]string, 0, len(whats))
			for w := range whats {
				kinds = append(kinds, w)
			}
			sort.Strings(kinds)
			add(api.AttentionItem{Kind: "forecast", Severity: api.AttentionWarning, Count: n,
				Title:  countOf(n, "device predicted to fail soon", "devices predicted to fail soon") + ": " + strings.Join(kinds, ", "),
				Detail: "At the current rate, within days: " + listSome(deviceNames(soon), 5) + ".",
				Action: "Free space, restart the leaking program, plan a replacement or check the cooling before it happens.",
				Link:   deviceLink(soon, "#/")}, t)
		}
	}

	// Planned servicing that is overdue.
	seen := make([]*api.Device, 0, len(inView))
	for _, d := range inView {
		seen = append(seen, d)
	}
	if dues, err := s.serviceDues(ctx, seen, now); err != nil {
		s.log.Warn("servicing not worked out", "err", err)
	} else {
		t := customerTally{}
		late := map[string]*api.Device{}
		plans := map[string]bool{}
		for _, x := range dues {
			if x.state != api.ServiceOverdue {
				continue
			}
			plans[x.plan.Name] = true
			if late[x.device.ID] == nil {
				late[x.device.ID] = x.device
				t.add(customerOf(x.device))
			}
		}
		if n := len(late); n > 0 {
			list := make([]*api.Device, 0, n)
			for _, d := range late {
				list = append(list, d)
			}
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			add(api.AttentionItem{Kind: "servicing", Severity: api.AttentionWarning, Count: n,
				Title:  countOf(n, "device overdue for servicing", "devices overdue for servicing"),
				Detail: listSome(sortedKeys(plans), 3) + ": " + listSome(deviceNames(list), 5) + ".",
				Action: "Do the work and record it, or postpone it with the reason.",
				Link:   "#/servicing"}, t)
		}
	}

	// Fleet-wide matters: rollouts, freezes, notifications, backups.
	if !p.scoped() {
		if err := s.attentionFleet(ctx, p, now, a); err != nil {
			return nil, err
		}
	}

	listed := map[string]bool{}
	for _, it := range a.Items {
		listed[it.Kind] = true
	}
	a.Items = append(a.Items[:alertsAt:alertsAt], append(incidentItems(incs, listed, canAck), a.Items[alertsAt:]...)...)

	if label != "" {
		for _, c := range impact {
			if c.Offline+c.HealthCritical+c.Alerts+c.Identity > 0 {
				a.Customers = append(a.Customers, *c)
			}
		}
		score := func(c api.CustomerImpact) int { return c.Offline + c.HealthCritical + c.Alerts + 3*c.Identity }
		sort.Slice(a.Customers, func(i, j int) bool {
			if score(a.Customers[i]) != score(a.Customers[j]) {
				return score(a.Customers[i]) > score(a.Customers[j])
			}
			return a.Customers[i].Customer < a.Customers[j].Customer
		})
	}
	rank := map[string]int{api.AttentionCritical: 0, api.AttentionWarning: 1, api.AttentionInfo: 2}
	sort.SliceStable(a.Items, func(i, j int) bool { return rank[a.Items[i].Severity] < rank[a.Items[j].Severity] })
	return a, nil
}

// wentTogether is how many of the devices were last heard from within the
// same ten minutes, and when that began.
func wentTogether(offline []*api.Device) (most int, at time.Time) {
	var seen []time.Time
	for _, d := range offline {
		if !d.LastSeenAt.IsZero() {
			seen = append(seen, d.LastSeenAt)
		}
	}
	slices.SortFunc(seen, time.Time.Compare)
	first := 0
	for i, t := range seen {
		for t.Sub(seen[first]) > 10*time.Minute {
			first++
		}
		if n := i - first + 1; n > most {
			most, at = n, seen[first]
		}
	}
	return most, at
}

// maxIncidentItems is how many incidents of one severity are listed one by
// one; the rest are counted.
const maxIncidentItems = 5

// incidentItems lists firing alerts as the problems they are: one item for
// an outage of forty devices, not forty. Alerts about something that has
// an item of its own (listed holds their kinds) aren't repeated.
func incidentItems(incs []api.Incident, listed map[string]bool, canAck bool) []api.AttentionItem {
	toldBy := map[string]string{api.ConditionCertExpiry: "certificates", api.ConditionForecast: "forecast", api.ConditionServiceDue: "servicing",
		api.ConditionDeploymentPaused: "deployment_paused", api.ConditionUpdateFailed: "deployment_paused"}
	var out []api.AttentionItem
	for _, sev := range []string{api.AttentionCritical, api.AttentionWarning} {
		shown, more, moreAlerts := 0, 0, 0
		for _, inc := range incs {
			if (inc.Severity == api.HealthCritical) != (sev == api.AttentionCritical) || listed[toldBy[inc.Condition]] {
				continue
			}
			if shown == maxIncidentItems {
				more++
				moreAlerts += inc.Alerts
				continue
			}
			shown++
			since := inc.StartedAt
			it := api.AttentionItem{Kind: "alerts", Severity: sev, Count: inc.Alerts, Title: inc.Summary, Since: &since, Customers: inc.Customers, RunbookURL: inc.RunbookURL,
				Link: "#/incidents/" + cmp.Or(inc.RootAlertID, inc.AlertIDs[0]), Detail: inc.Title}
			if inc.Devices > 1 {
				names := listSome(inc.DeviceNames, 5)
				if n := inc.Devices - 5; n > 0 && len(inc.DeviceNames) > 5 {
					names = listSome(inc.DeviceNames[:5], 5) + fmt.Sprintf(" and %d more", n)
				}
				it.Detail += ": " + names + "."
			}
			switch {
			case inc.Acked == inc.Alerts && len(inc.AckedBy) > 0:
				it.Action = "Being handled by " + listSome(inc.AckedBy, 3) + "; check on progress."
			case inc.Condition == api.ConditionSiteOutage && !canAck:
				it.Action = "Contact the site about power and internet first."
			case !canAck:
				it.Action = "Follow its runbook."
			case inc.Condition == api.ConditionSiteOutage:
				it.Action = "Contact the site about power and internet first, and acknowledge it so others know you're on it."
			default:
				it.Action = "Acknowledge it so others know you're on it, then follow its runbook."
			}
			out = append(out, it)
		}
		if more > 0 {
			out = append(out, api.AttentionItem{Kind: "alerts", Severity: sev, Count: moreAlerts, Link: "#/monitoring",
				Title: countOf(more, "more "+sev+" incident", "more "+sev+" incidents"), Action: "See them all on the Monitoring page."})
		}
	}
	return out
}

// attentionFleet adds what only fleet-wide accounts see.
func (s *Server) attentionFleet(ctx context.Context, p *principal, now time.Time, a *api.Attention) error {
	deps, err := s.store.ListDeployments(ctx, api.DeploymentAwaitingApproval, api.DeploymentRunning, api.DeploymentPaused)
	if err != nil {
		return err
	}
	depLink := func(list []*api.Deployment) string {
		if len(list) == 1 {
			return "#/deployments/" + list[0].ID
		}
		return "#/deployments"
	}
	var waiting, paused, blocked []*api.Deployment
	var pausedWhy, blockedWhy []string
	for _, d := range deps {
		switch d.Status {
		case api.DeploymentAwaitingApproval:
			waiting = append(waiting, d)
		case api.DeploymentPaused:
			paused = append(paused, d)
			why := d.Name
			if d.StatusReason != "" {
				why += ": " + d.StatusReason
			}
			pausedWhy = append(pausedWhy, why)
		case api.DeploymentRunning:
			rel, err := s.store.GetRelease(ctx, d.ReleaseID)
			if err != nil {
				continue // its release was removed; the deployment page says so
			}
			pr, err := s.progression(ctx, d, rel, now)
			if err != nil {
				return err
			}
			if pr.Blocked != "" {
				blocked = append(blocked, d)
				blockedWhy = append(blockedWhy, d.Name+": "+pr.Blocked)
			}
		}
	}
	if n := len(paused); n > 0 {
		a.Items = append(a.Items, api.AttentionItem{Kind: "deployment_paused", Severity: api.AttentionWarning, Count: n,
			Title:  countOf(n, "rollout paused", "rollouts paused"),
			Detail: listSome(pausedWhy, 3) + ".",
			Action: "See which devices failed and why, then resume, roll back or abort.",
			Link:   depLink(paused)})
	}
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		return err
	}
	var held []string
	for _, cp := range profiles {
		if cp.Trial != nil && cp.Trial.State == api.ConfigTrialHeld {
			held = append(held, cp.Name+": "+cp.Trial.Reason)
		}
	}
	if n := len(held); n > 0 {
		a.Items = append(a.Items, api.AttentionItem{Kind: "config_trial", Severity: api.AttentionWarning, Count: n,
			Title:  countOf(n, "configuration change stopped at its trial", "configuration changes stopped at their trials"),
			Detail: listSome(held, 3) + ". The other devices keep the version before it.",
			Action: "Look at those devices, then go back to the version before, or correct the profile and try again.",
			Link:   "#/config"})
	}
	if n := len(blocked); n > 0 {
		a.Items = append(a.Items, api.AttentionItem{Kind: "deployment_blocked", Severity: api.AttentionWarning, Count: n,
			Title:  countOf(n, "rollout can't advance", "rollouts can't advance"),
			Detail: listSome(blockedWhy, 3) + ".",
			Action: "The rollout page shows which safety check isn't met; wait for evidence, or fix the devices holding it up.",
			Link:   depLink(blocked)})
	}
	if n := len(waiting); n > 0 {
		var names, mine []string
		for _, d := range waiting {
			names = append(names, d.Name)
			if p.user != nil && d.CreatedBy == p.user.Email {
				mine = append(mine, d.Name)
			}
		}
		action := "Someone other than its creator reviews and approves it on the Deployments page."
		if len(mine) == n {
			action = "You created " + map[bool]string{true: "it", false: "them"}[n == 1] + "; ask another operator to review and approve."
		}
		a.Items = append(a.Items, api.AttentionItem{Kind: "approval", Severity: api.AttentionWarning, Count: n,
			Title:  countOf(n, "rollout waiting for approval", "rollouts waiting for approval"),
			Detail: listSome(names, 3) + ".", Action: action, Link: depLink(waiting)})
	}

	freezes, err := s.activeFreezes(ctx, now)
	if err != nil {
		return err
	}
	if n := len(freezes); n > 0 {
		var why []string
		for _, f := range freezes {
			scope := describeSelector(f.Selector)
			if scope == "" {
				scope = "every device"
			}
			why = append(why, scope+" ("+f.Reason+")")
		}
		a.Items = append(a.Items, api.AttentionItem{Kind: "freeze", Severity: api.AttentionInfo, Count: n,
			Title:  countOf(n, "deployment freeze in force", "deployment freezes in force"),
			Detail: "No new installs start for " + listSome(why, 3) + ".",
			Action: "Lift it on the Deployments page once the reason is over.",
			Link:   "#/deployments"})
	}

	ob, err := s.store.NotificationOutboxStats(ctx)
	if err != nil {
		return err
	}
	switch {
	case !ob.LastDead.IsZero() && now.Sub(ob.LastDead) < 24*time.Hour:
		a.Items = append(a.Items, api.AttentionItem{Kind: "notifications", Severity: api.AttentionWarning, Count: ob.Dead,
			Title:  countOf(ob.Dead, "alert notification given up on", "alert notifications given up on"),
			Detail: "The latest " + ago(now, ob.LastDead) + ": people may not have been told about alerts.",
			Action: "See which channel fails and why, fix it, then retry them.",
			Link:   "#/monitoring/channels"})
	case !ob.OldestPending.IsZero() && now.Sub(ob.OldestPending) > notifyBacklogWarn:
		a.Items = append(a.Items, api.AttentionItem{Kind: "notifications", Severity: api.AttentionWarning, Count: ob.Pending,
			Title:  countOf(ob.Pending, "alert notification waiting", "alert notifications waiting"),
			Detail: fmt.Sprintf("The oldest for %s: a channel keeps failing.", now.Sub(ob.OldestPending).Round(time.Minute)),
			Action: "See which channel fails and why.",
			Link:   "#/monitoring/channels"})
	}

	if problem := s.storageProblem(); problem != "" {
		a.Items = append(a.Items, api.AttentionItem{Kind: "storage", Severity: api.AttentionCritical, Count: 1,
			Title:  "The server can't save anything: " + problem,
			Detail: "Check-ins, results and changes are refused, so what you see here is out of date. Devices keep their results and send them later.",
			Action: "Free space on, or repair, the disk of the data directory. The server goes on by itself."})
	} else if c := s.checkDisk(); c.Status == api.SetupFail || c.Status == api.SetupWarn {
		sev := api.AttentionWarning
		if c.Status == api.SetupFail {
			sev = api.AttentionCritical
		}
		a.Items = append(a.Items, api.AttentionItem{Kind: "storage", Severity: sev, Count: 1,
			Title: "The server's disk is filling up", Detail: c.Detail, Action: c.Fix, Link: "#/setup"})
	}
	if p.fleetRole() == api.RoleAdmin {
		if b := s.backupStatus(ctx); b != nil && b.Enabled && b.Warning != "" {
			sev := api.AttentionWarning
			if b.LastError != "" {
				sev = api.AttentionCritical
			}
			a.Items = append(a.Items, api.AttentionItem{Kind: "backup", Severity: sev, Count: 1,
				Title: "Backups need attention", Detail: b.Warning,
				Action: "Fix the destination and run one now (armadactl backup run).", Link: "#/setup"})
		}
	}
	return nil
}

func deviceNames(list []*api.Device) []string {
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d.Name
	}
	return out
}

func countIf(n int, one, many string) string {
	if n == 0 {
		return ""
	}
	return countOf(n, one, many)
}

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}
