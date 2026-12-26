package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// The setup check looks for what a pilot is most often missing: the
// bootstrap admin token still on, no backups, plain HTTP, no alert rules or
// channels, users without a second factor, old agents. Every check says
// how to fix what it finds. Nothing here changes anything.

// recommendedRules are the conditions every fleet should alert on, with
// why. The server certificate rule is added when the server can see its
// certificate.
var recommendedRules = []struct{ cond, why string }{
	{api.ConditionDeviceOffline, "a device stops checking in"},
	{api.ConditionHealth, "a health check fails"},
	{api.ConditionUpdateFailed, "an update fails on a device"},
	{api.ConditionDeploymentPaused, "a rollout pauses itself"},
	{api.ConditionCertExpiry, "a device certificate is about to expire"},
	{api.ConditionConfig, "managed configuration fails or drifts"},
	{api.ConditionDeviceIdentity, "two devices share one identity (a copied key)"},
}

const (
	silentAfter      = 7 * 24 * time.Hour
	deliveryLookback = 24 * time.Hour
)

func (s *Server) handleSetupCheck(w http.ResponseWriter, r *http.Request) {
	rep, err := s.setupCheck(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) setupCheck(ctx context.Context) (*api.SetupReport, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		return nil, err
	}
	channels, err := s.store.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := s.store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	failures, err := s.store.QueryEvents(ctx, store.EventFilter{Types: []string{"alert.delivery_failed"},
		Since: s.now().Add(-deliveryLookback)}, 100)
	if err != nil {
		return nil, err
	}
	outbox, err := s.store.NotificationOutboxStats(ctx)
	if err != nil {
		return nil, err
	}
	hooks, err := s.store.ListEventHooks(ctx)
	if err != nil {
		return nil, err
	}
	hookOutbox, err := s.store.HookOutboxStats(ctx)
	if err != nil {
		return nil, err
	}
	certSt := s.serverCertStatus(ctx)
	checks := []api.SetupCheck{
		s.checkAdminToken(users),
		s.checkTwoFactor(users),
		s.checkTLS(certSt),
		s.checkBackups(ctx),
		checkAlertRules(rules, channels, certSt != nil),
		checkChannels(channels, failures, outbox, time.Now()),
		checkEventHooks(hooks, hookOutbox, time.Now()),
		s.checkActivityLog(),
		s.checkAuditCopy(ctx, hooks),
		s.checkReleaseTrust(ctx),
		s.checkAgents(devices),
		s.checkSilentDevices(devices),
		s.checkDisk(),
		s.checkVulnData(ctx),
		s.checkProfile(),
	}
	if s.cfg.Profile == ProfileProduction {
		for i := range checks {
			checks[i] = productionStrict(checks[i])
		}
	}
	rep := &api.SetupReport{CheckedAt: s.now().UTC(), Profile: s.cfg.Profile, Checks: checks}
	for _, c := range checks {
		switch c.Status {
		case api.SetupOK:
			rep.OK++
		case api.SetupWarn:
			rep.Warn++
		case api.SetupFail:
			rep.Fail++
		}
	}
	return rep, nil
}

func setupCheck(id, title, status, detail, fix, link string) api.SetupCheck {
	return api.SetupCheck{ID: id, Title: title, Status: status, Detail: detail, Fix: fix, Link: link}
}

func activeAdmins(users []*api.User) int {
	n := 0
	for _, u := range users {
		if !u.Disabled && u.Role == api.RoleAdmin && scopeEmpty(u.Scope) {
			n++
		}
	}
	return n
}

func (s *Server) checkAdminToken(users []*api.User) api.SetupCheck {
	const id, title = "admin-token", "Admin token"
	if len(s.cfg.AdminTokens) == 0 {
		return setupCheck(id, title, api.SetupOK, "The admin token is off: every change is made by a named user.", "", "")
	}
	if activeAdmins(users) == 0 {
		return setupCheck(id, title, api.SetupWarn,
			"Only the shared admin token can administer the server, and the activity log can't say who did what.",
			"Create an admin user (Users), sign in as them, then restart the server with -disable-admin-token.", "#/users")
	}
	return setupCheck(id, title, api.SetupWarn,
		"The shared admin token still works although admin users exist. Anyone holding it has full control, and their changes aren't tied to a person.",
		"Restart the server with -disable-admin-token (and remove ARMADA_ADMIN_TOKEN from its environment). Use API tokens for automation.", "")
}

func (s *Server) checkTwoFactor(users []*api.User) api.SetupCheck {
	const id, title = "two-factor", "Two-factor sign-in"
	var without []string
	for _, u := range users {
		if u.Disabled || u.SSO || u.TwoFactor || u.Passkeys > 0 {
			continue
		}
		without = append(without, u.Email)
	}
	switch {
	case len(users) == 0:
		return setupCheck(id, title, api.SetupInfo, "No users yet.", "", "#/users")
	case len(without) == 0:
		return setupCheck(id, title, api.SetupOK, "Every password user has an authenticator or a passkey (single sign-on users are covered by your identity provider).", "", "")
	case s.cfg.Require2FA:
		return setupCheck(id, title, api.SetupOK,
			fmt.Sprintf("%s will be asked to set up an authenticator at their next sign-in (-require-2fa is on).", plural(len(without), "user")), "", "")
	}
	return setupCheck(id, title, api.SetupWarn,
		fmt.Sprintf("%s %s in with a password alone: %s.", plural(len(without), "user"), verb(len(without), "signs", "sign"), listSome(without, 5)),
		"Ask them to add an authenticator or passkey under My account, or start the server with -require-2fa to make it mandatory.", "#/users")
}

func (s *Server) checkTLS(st *api.ServerCertStatus) api.SetupCheck {
	const id, title = "tls", "HTTPS"
	pub := s.cfg.Android.PublicURL
	if pub == "" {
		if st == nil {
			return setupCheck(id, title, api.SetupWarn,
				"No public URL is set and the server doesn't serve TLS itself, so there's nothing to check.",
				"Start the server with -public-url https://… (the address devices use), behind a TLS proxy or with -tls-cert and -tls-key.", "")
		}
	} else if u, err := url.Parse(pub); err != nil || u.Scheme != "https" {
		if err == nil && isLoopback(u.Hostname()) {
			return setupCheck(id, title, api.SetupInfo, "The public URL "+pub+" is local; fine for a trial, not for devices elsewhere.", "", "")
		}
		return setupCheck(id, title, api.SetupFail,
			"Devices reach the server over plain HTTP ("+pub+"): tokens and software travel unencrypted.",
			"Put the server behind HTTPS (a reverse proxy, or -tls-cert and -tls-key) and change -public-url to https://….", "")
	}
	switch {
	case st == nil:
		return setupCheck(id, title, api.SetupInfo, "The public URL uses HTTPS; its certificate isn't checked (-check-public-cert is off).", "", "")
	case st.Error != "":
		return setupCheck(id, title, api.SetupFail, "The server certificate: "+st.Error+".",
			"Install a certificate from a CA your devices trust, covering the public URL's host name.", "#/certificates")
	case st.DaysLeft != nil && *st.DaysLeft < 0:
		return setupCheck(id, title, api.SetupFail, "The server certificate has expired: devices can't check in.", "Renew it now.", "#/certificates")
	case st.Warning:
		return setupCheck(id, title, api.SetupWarn, fmt.Sprintf("The server certificate expires in %s.", plural(*st.DaysLeft, "day")),
			"Renew it; the server picks up a renewed -tls-cert file without a restart.", "#/certificates")
	}
	detail := "Devices connect over HTTPS."
	if st.DaysLeft != nil {
		detail = fmt.Sprintf("Devices connect over HTTPS; the certificate is good for %s.", plural(*st.DaysLeft, "more day"))
	}
	return setupCheck(id, title, api.SetupOK, detail, "", "")
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) checkBackups(ctx context.Context) api.SetupCheck {
	const id, title = "backups", "Backups"
	bs := s.backupStatus(ctx)
	switch {
	case !bs.Enabled:
		return setupCheck(id, title, api.SetupFail, "Automatic backups are off: losing the server's disk loses every device's enrollment.",
			"Start the server with -backup-dir (another disk) or -backup-s3-url, and test a restore (see docs/operations.md).", "")
	case bs.Warning != "":
		return setupCheck(id, title, api.SetupFail, bs.Warning, "Check the destination is reachable and writable, then run a backup now.", "")
	case bs.LastOKAt == nil:
		return setupCheck(id, title, api.SetupWarn, "Backups are set up but none has finished yet.", "Run one now to check the destination works: armadactl backup run.", "")
	case len(bs.Destination) < 2 && !strings.Contains(strings.Join(bs.Destination, ""), "://"):
		return setupCheck(id, title, api.SetupWarn,
			"The last backup finished "+ago(s.now(), *bs.LastOKAt)+", to "+strings.Join(bs.Destination, "")+" only. A folder on the same machine doesn't survive losing the machine.",
			"Add -backup-s3-url, or make sure the folder is on another disk or host.", "")
	}
	return setupCheck(id, title, api.SetupOK, "The last backup finished "+ago(s.now(), *bs.LastOKAt)+" ("+strings.Join(bs.Destination, ", ")+").", "", "")
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute") + " ago"
	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago"
	}
	return plural(int(d/(24*time.Hour)), "day") + " ago"
}

func checkAlertRules(rules []*api.AlertRule, channels []*api.NotificationChannel, serverCert bool) api.SetupCheck {
	const id, title = "alert-rules", "Alert rules"
	exists := map[string]bool{}
	for _, c := range channels {
		exists[c.ID] = true
	}
	covered := map[string]bool{}
	silent := 0
	for _, r := range rules {
		if !r.Enabled || !scopeEmpty(r.ClientScope) || !scopeEmpty(r.Selector) || len(r.Selector.DeviceIDs) > 0 {
			continue
		}
		notifies := false
		for _, id := range r.Channels {
			if exists[id] {
				notifies = true
			}
		}
		if !notifies {
			silent++
			continue
		}
		covered[r.Condition] = true
	}
	want := recommendedRules
	if serverCert {
		want = append(want[:len(want):len(want)], struct{ cond, why string }{api.ConditionServerCertExpiry, "the server's own certificate is about to expire"})
	}
	var missing []string
	for _, w := range want {
		if !covered[w.cond] {
			missing = append(missing, w.why+" ("+w.cond+")")
		}
	}
	if len(missing) == 0 {
		return setupCheck(id, title, api.SetupOK, "Fleet-wide rules cover every recommended condition and notify a channel.", "", "")
	}
	detail := "Nobody is told when " + listSome(missing, len(missing)) + "."
	if silent > 0 {
		detail += fmt.Sprintf(" %s %s no channel.", plural(silent, "fleet-wide rule"), verb(silent, "notifies", "notify"))
	}
	st := api.SetupWarn
	if len(missing) == len(want) {
		st = api.SetupFail
	}
	return setupCheck(id, title, st, detail,
		"Add a rule for each, covering all devices and sending to a channel (Monitoring → Alert rules).", "#/monitoring/rules")
}

// notifyBacklogWarn: notifications waiting longer than this mean a channel
// is failing (they are being retried).
const notifyBacklogWarn = 15 * time.Minute

func checkChannels(channels []*api.NotificationChannel, failures []*api.Event, outbox store.OutboxStats, now time.Time) api.SetupCheck {
	const id, title = "channels", "Notification channels"
	fleet := 0
	for _, c := range channels {
		if scopeEmpty(c.ClientScope) {
			fleet++
		}
	}
	if fleet == 0 {
		return setupCheck(id, title, api.SetupFail, "There's no notification channel, so alerts reach nobody.",
			"Add a Slack, email or webhook channel (Monitoring → Notifications) and send it a test.", "#/monitoring/channels")
	}
	if len(failures) > 0 {
		return setupCheck(id, title, api.SetupWarn,
			fmt.Sprintf("%s given up on in the last day; the latest: %s", plural(len(failures), "alert notification"), failures[0].Message),
			"Fix the channel's settings, send it a test, then retry the notifications (Monitoring → Notifications).", "#/monitoring/channels")
	}
	if !outbox.OldestPending.IsZero() && now.Sub(outbox.OldestPending) > notifyBacklogWarn {
		return setupCheck(id, title, api.SetupWarn,
			fmt.Sprintf("%s waiting to be sent; the oldest for %s, so a channel is failing and being retried.",
				plural(outbox.Pending, "alert notification"), now.Sub(outbox.OldestPending).Round(time.Minute)),
			"See which channel and why under Monitoring → Notifications, and fix its settings.", "#/monitoring/channels")
	}
	return setupCheck(id, title, api.SetupOK, fmt.Sprintf("%s; no failed deliveries in the last day.", plural(fleet, "channel")), "", "")
}

// checkEventHooks reports event webhooks that were turned off after
// failing, dead letters and a delivery backlog.
func checkEventHooks(hooks []*api.EventHook, outbox store.OutboxStats, now time.Time) api.SetupCheck {
	const id, title = "event-hooks", "Event webhooks"
	if len(hooks) == 0 {
		return setupCheck(id, title, api.SetupInfo, "No event webhooks; the activity log isn't sent anywhere.",
			"To feed a SIEM or ticketing tool, add one on the Event webhooks page.", "")
	}
	for _, h := range hooks {
		if !h.Enabled && h.DisabledReason != "" {
			return setupCheck(id, title, api.SetupWarn, fmt.Sprintf("Event webhook %q was %s.", h.Name, h.DisabledReason),
				"Fix the receiver, turn the webhook back on and retry its failed deliveries (Event webhooks page).", "#/webhooks")
		}
	}
	if !outbox.LastDead.IsZero() && now.Sub(outbox.LastDead) < 24*time.Hour {
		return setupCheck(id, title, api.SetupWarn, fmt.Sprintf("%s given up on and kept for retry; the latest %s.",
			countOf(outbox.Dead, "webhook delivery", "webhook deliveries"), ago(now, outbox.LastDead)),
			"See which webhook and why (Event webhooks → Deliveries), fix it, then retry them.", "#/webhooks")
	}
	if !outbox.OldestPending.IsZero() && now.Sub(outbox.OldestPending) > notifyBacklogWarn {
		return setupCheck(id, title, api.SetupWarn,
			fmt.Sprintf("%s waiting to be sent; the oldest for %s, so a webhook is failing and being retried.",
				countOf(outbox.Pending, "webhook delivery", "webhook deliveries"), now.Sub(outbox.OldestPending).Round(time.Minute)),
			"See which webhook and why (Event webhooks → Deliveries).", "#/webhooks")
	}
	return setupCheck(id, title, api.SetupOK, fmt.Sprintf("%s; nothing given up on in the last day.", countOf(len(hooks), "webhook", "webhooks")), "", "")
}

func (s *Server) checkActivityLog() api.SetupCheck {
	const id, title = "activity-log", "Activity log"
	st := s.lastEventChain()
	switch {
	case st == nil:
		return setupCheck(id, title, api.SetupInfo, "The activity log's hash chain hasn't been checked since the server started.",
			"Check it now: armadactl events verify.", "")
	case !st.Intact:
		return setupCheck(id, title, api.SetupFail, "The activity log's hash chain is broken: events were changed or removed outside the server.",
			"Compare with a backup and an exported copy of the log; see docs/operations.md.", "#/activity")
	}
	return setupCheck(id, title, api.SetupOK, "The hash chain was intact when checked "+ago(s.now(), st.CheckedAt)+".", "", "")
}

// checkAuditCopy reports whether checkpoints and events leave the server.
func (s *Server) checkAuditCopy(ctx context.Context, hooks []*api.EventHook) api.SetupCheck {
	const id, title = "audit-copy", "Activity log copy"
	if s.cfg.CheckpointEvery <= 0 {
		return setupCheck(id, title, api.SetupWarn, "Checkpoints are off (-audit-checkpoint-every 0): nothing attests the activity log, so whoever controls the server can rewrite it whole.",
			"Turn checkpoints back on (the default is hourly); see docs/security.md (Activity log).", "")
	}
	if err := s.checkpointExportError(); err != nil {
		return setupCheck(id, title, api.SetupWarn, "Checkpoints can't be written to "+s.cfg.CheckpointDir+": "+err.Error()+".",
			"Fix the folder (space, permissions, mount); the server catches up on its own.", "")
	}
	if on, lastErr := s.forwardStatus(); on && lastErr != "" {
		return setupCheck(id, title, api.SetupWarn, "Events can't be forwarded to syslog: "+lastErr+".",
			"Check the collector and the network; forwarding resumes where it stopped.", "")
	}
	var where []string
	if s.cfg.CheckpointDir != "" {
		where = append(where, "checkpoints to "+s.cfg.CheckpointDir)
	}
	if on, _ := s.forwardStatus(); on {
		where = append(where, "events to syslog")
	}
	for _, h := range hooks {
		if h.Enabled && scopeEmpty(h.ClientScope) && hookWants(h, store.CheckpointEventType) {
			where = append(where, "checkpoints to event webhooks")
			break
		}
	}
	if len(where) == 0 {
		return setupCheck(id, title, api.SetupInfo, "The activity log is signed hourly, but the checkpoints stay on this server: someone who controls it could rewrite the log and its checkpoints together.",
			"Keep a copy elsewhere: -audit-checkpoint-dir on other storage, -audit-syslog to a SIEM, or armadactl audit checkpoints --save from another machine.", "")
	}
	return setupCheck(id, title, api.SetupOK, "Copies leave the server: "+strings.Join(where, ", ")+".", "", "")
}

// checkReleaseTrust reports the release root and delegations.
func (s *Server) checkReleaseTrust(ctx context.Context) api.SetupCheck {
	const id, title, link = "release-trust", "Release signing", "#/releases"
	st, err := s.trustStatus(ctx)
	if err != nil {
		return setupCheck(id, title, api.SetupFail, "The release root stored on the server doesn't check out: "+err.Error()+".",
			"Restore the database from a backup; see docs/security.md (Release trust).", link)
	}
	if st.RootVersion == 0 {
		return setupCheck(id, title, api.SetupInfo, "Releases are signed with the server's own key only: whoever controls the server can sign an update.",
			"Keep a release root offline and delegate signing: armadactl trust keygen, trust init, trust delegate (docs/security.md, Release trust).", link)
	}
	detail := fmt.Sprintf("Release root version %d.", st.RootVersion)
	if st.DelegationsExpire != nil {
		detail += fmt.Sprintf(" %s delegated until %s.", countOf(len(st.Delegated), "release key", "release keys"), st.DelegationsExpire.Format("2006-01-02"))
	}
	if len(st.Warnings) > 0 {
		status := api.SetupWarn
		if st.DelegationsVersion == 0 || st.DelegationsExpire == nil || !st.DelegationsExpire.After(s.now()) {
			status = api.SetupFail // devices with the root take no updates at all
		}
		return setupCheck(id, title, status, detail+" "+strings.Join(st.Warnings, "; ")+".",
			"armadactl trust status; renew with armadactl trust delegate (needs the root key).", link)
	}
	return setupCheck(id, title, api.SetupOK, detail, "", "")
}

// checkAgents lists agents older than the newest one in use on the same
// kind of system (or than the server, for the desktop agent).
func (s *Server) checkAgents(devices []*api.Device) api.SetupCheck {
	const id, title = "agents", "Agent versions"
	family := func(d *api.Device) string {
		if d.Info.OS == "android" {
			return "android"
		}
		return "agent"
	}
	newest := map[string]string{}
	if v := strings.TrimPrefix(s.cfg.Version, "v"); v != "" && v[0] >= '0' && v[0] <= '9' {
		newest["agent"] = v // the desktop agent ships with the server
	}
	var live []*api.Device
	for _, d := range devices {
		if d.ParentID != "" || !d.Alerting() || d.Info.AgentVersion == "" || d.Info.AgentVersion == "dev" {
			continue
		}
		live = append(live, d)
		f := family(d)
		if newest[f] == "" || rollout.Compare(d.Info.AgentVersion, newest[f]) > 0 {
			newest[f] = strings.TrimPrefix(d.Info.AgentVersion, "v")
		}
	}
	if len(live) == 0 {
		return setupCheck(id, title, api.SetupInfo, "No devices report an agent version yet.", "", "#/enroll")
	}
	behind := map[string]int{} // version -> devices
	n := 0
	for _, d := range live {
		if rollout.Compare(d.Info.AgentVersion, newest[family(d)]) < 0 {
			behind[family(d)+" "+d.Info.AgentVersion]++
			n++
		}
	}
	if n == 0 {
		return setupCheck(id, title, api.SetupOK, fmt.Sprintf("Every agent is up to date (%s).", newestText(newest)), "", "")
	}
	var parts []string
	for v, c := range behind {
		parts = append(parts, fmt.Sprintf("%d on %s", c, v))
	}
	sort.Strings(parts)
	return setupCheck(id, title, api.SetupWarn,
		fmt.Sprintf("%s %s an older agent than %s: %s.", plural(n, "device"), verb(n, "runs", "run"), newestText(newest), listSome(parts, 5)),
		"Upload the new agent as a release and roll it out to them (see \"Self-update safety\" in docs/agent.md).", "#/reports")
}

func newestText(newest map[string]string) string {
	var parts []string
	for _, f := range []string{"agent", "android"} {
		if v := newest[f]; v != "" {
			parts = append(parts, f+" "+v)
		}
	}
	return strings.Join(parts, ", ")
}

func (s *Server) checkSilentDevices(devices []*api.Device) api.SetupCheck {
	const id, title = "silent-devices", "Silent devices"
	cut := s.now().Add(-silentAfter)
	var names []string
	for _, d := range devices {
		if d.ParentID != "" || !d.Alerting() || d.LastSeenAt.IsZero() || d.LastSeenAt.After(cut) {
			continue
		}
		names = append(names, d.Name)
	}
	if len(names) == 0 {
		return setupCheck(id, title, api.SetupOK, "Every active device checked in within the last week.", "", "")
	}
	sort.Strings(names)
	return setupCheck(id, title, api.SetupWarn,
		fmt.Sprintf("%s %s checked in for over a week: %s.", plural(len(names), "active device"), verb(len(names), "hasn't", "haven't"), listSome(names, 5)),
		"Find out what happened to them, or mark them spare, in repair or retired so they stop counting as missing.", "#/devices?status=offline")
}

func (s *Server) checkDisk() api.SetupCheck {
	const id, title = "disk", "Disk space"
	free, total, err := disk.Space(s.cfg.DataDir)
	if err != nil || total == 0 {
		return setupCheck(id, title, api.SetupInfo, "Couldn't read the free space on the data directory's disk.", "", "")
	}
	pct := float64(free) * 100 / float64(total)
	detail := fmt.Sprintf("%s free of %s (%.0f%%) on the data directory's disk.", bytesText(int64(free)), bytesText(int64(total)), pct)
	const gib = 1 << 30
	switch {
	case free < gib || pct < 2:
		return setupCheck(id, title, api.SetupFail, detail, "Free up space or grow the disk: uploads, backups and the database fail when it's full.", "")
	case free < 5*gib || pct < 5:
		return setupCheck(id, title, api.SetupWarn, detail, "Plan more space: releases and the database grow with the fleet.", "")
	}
	return setupCheck(id, title, api.SetupOK, detail, "", "")
}

// verb picks the singular or plural form: verb(1, "has", "have").
func verb(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// listSome joins up to max items, saying how many more there are.
func listSome(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}
