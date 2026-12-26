package api

import (
	"time"
)

// NotificationChannel is where alerts are sent.
type NotificationChannel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type is webhook | slack | email.
	Type    string         `json:"type"` // webhook | slack | email | rotation
	Webhook *WebhookConfig `json:"webhook,omitempty"`
	Slack   *SlackConfig   `json:"slack,omitempty"`
	Email   *EmailConfig   `json:"email,omitempty"`
	// Rotation makes this an on-call rotation: it forwards to whichever
	// member channel is on shift.
	Rotation *Rotation `json:"rotation,omitempty"`
	// Schedule limits when the channel is notified (quiet hours outside
	// it); notifications wait until it opens.
	Schedule *ChannelSchedule `json:"schedule,omitempty"`
	// Set when listed: who is on call now (rotations), and whether the
	// channel is in its quiet hours.
	OnCallNow string    `json:"on_call_now,omitempty"`
	QuietNow  bool      `json:"quiet_now,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// ClientScope makes this a client's channel (e.g. customer=acme): only
	// that client's rules can use it, and its users can manage it. Client
	// webhooks must use public HTTPS addresses; client email goes through
	// the server's SMTP relay. Empty means a vendor (fleet-wide) channel.
	ClientScope Selector `json:"client_scope"`
}

// WebhookConfig posts alerts to any HTTP endpoint (PagerDuty, Opsgenie,
// Teams, Discord, your own service…).
type WebhookConfig struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"` // default POST
	Headers map[string]string `json:"headers,omitempty"`
	// Secret, if set, signs the body: X-Armada-Signature: sha256=<hex HMAC>.
	Secret string `json:"secret,omitempty"`
	// BodyTemplate is a Go text/template rendering the request body from the
	// notification (see AlertNotification). Empty sends the JSON notification.
	BodyTemplate string `json:"body_template,omitempty"`
}

// SlackConfig posts to a Slack incoming webhook.
type SlackConfig struct {
	WebhookURL string `json:"webhook_url"`
}

// EmailConfig sends alerts over SMTP.
type EmailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"` // 587 (STARTTLS) by default; 465 uses implicit TLS
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Alert rule conditions.
const (
	ConditionDeviceOffline    = "device_offline"
	ConditionHealth           = "health"
	ConditionUpdateFailed     = "update_failed"
	ConditionDeploymentPaused = "deployment_paused"
	// ConditionServerCertExpiry fires when the server's own TLS certificate
	// is within ExpiryDays of expiring (default 21; critical within 7), or
	// devices may not trust it. Vendor rules only.
	ConditionServerCertExpiry = "server_cert_expiry"
	// ConditionCertExpiry fires when a managed certificate on a device is
	// within ExpiryDays of expiring (critical within 7 days or expired).
	ConditionCertExpiry = "cert_expiry"
	// ConditionFlakyConnectivity: a device lost its connection at least
	// Disconnections times within WindowHours.
	ConditionFlakyConnectivity = "flaky_connectivity"
	// ConditionSiteOutage: many devices sharing a label value (a site,
	// project or customer) are offline at once, which usually means the
	// site's internet or proxy is down.
	ConditionSiteOutage = "site_outage"
	// ConditionSiteSilent: a site server (see Sites) hasn't reported for
	// OfflineMinutes (default 30).
	ConditionSiteSilent = "site_silent"
	// ConditionConfig: a device's configuration failed to apply, or was
	// changed on the device (drift), for ForMinutes (default 10).
	ConditionConfig = "config"
	// ConditionDeviceIdentity: a device's identity is in question (two
	// copies of it check in, or it reports different hardware).
	ConditionDeviceIdentity = "device_identity"
	// ConditionForecast: at the current rate, a device's disk fills, its
	// memory runs out, its storage wears out or it gets too hot within
	// WithinDays (default 7). CheckKinds limits it to some of disk_space,
	// memory, storage and temperature.
	ConditionForecast = "forecast"
	// ConditionServiceDue: devices are overdue for planned servicing, or
	// with WithinDays, due within that many days. One alert per service
	// plan and customer, however many devices.
	ConditionServiceDue = "service_due"
	// ConditionVulnerability: devices have packages with known critical
	// vulnerabilities (with MinSeverity warning, high ones too) that an
	// update fixes. One alert for the vulnerabilities found at the same
	// time, however many devices, so new ones always notify.
	ConditionVulnerability = "vulnerability"
)

// AlertRule decides when to notify whom.
type AlertRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Condition is device_offline | health | cert_expiry | forecast | flaky_connectivity |
	// site_outage | update_failed | deployment_paused | server_cert_expiry.
	Condition string `json:"condition"`
	// Selector limits the rule to some devices (ignored for deployment_paused).
	Selector Selector `json:"selector"`
	// OfflineMinutes is how long a device must be silent (device_offline, default 10).
	OfflineMinutes int `json:"offline_minutes,omitempty"`
	// ForMinutes is how long a config problem must last before it fires
	// (config rules; default 10).
	ForMinutes int `json:"for_minutes,omitempty"`
	// MinSeverity is warning or critical (health and vulnerability, default
	// critical; for vulnerabilities, warning adds the high ones).
	MinSeverity string `json:"min_severity,omitempty"`
	// ExpiryDays is how early a cert_expiry rule fires (default 30).
	ExpiryDays int `json:"expiry_days,omitempty"`
	// WithinDays is how far ahead a forecast rule looks (default 7).
	WithinDays int `json:"within_days,omitempty"`
	// CheckKinds limits a health rule to some kinds of check, e.g. ["storage", "power"].
	CheckKinds []string `json:"check_kinds,omitempty"`
	// Disconnections and WindowHours tune flaky_connectivity (default 5 in 24).
	Disconnections int `json:"disconnections,omitempty"`
	WindowHours    int `json:"window_hours,omitempty"`
	// GroupBy is the label key a site_outage rule groups devices by (default
	// site); it fires when at least MinDevices (default 3) and MinPercent
	// (default 50) of a group's devices are offline (OfflineMinutes, default 5).
	GroupBy    string `json:"group_by,omitempty"`
	MinDevices int    `json:"min_devices,omitempty"`
	MinPercent int    `json:"min_percent,omitempty"`
	// Channels are notification channel IDs.
	Channels []string `json:"channels"`
	// RepeatMinutes re-sends a still-firing alert (0 = never).
	RepeatMinutes int `json:"repeat_minutes,omitempty"`
	// NotifyResolved also notifies when the condition clears.
	NotifyResolved bool `json:"notify_resolved"`
	// RunbookURL is your own page on what to do (a wiki, a ticket
	// template). Empty: notifications link to Armada's built-in runbook
	// for the rule's condition.
	RunbookURL string `json:"runbook_url,omitempty"`
	// Escalation notifies more channels while nobody acknowledges the
	// alert: each step after its delay from when the alert started.
	Escalation []EscalationStep `json:"escalation,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
	// ClientScope makes this a client's rule: it only ever matches devices
	// in that scope, notifies that client's channels, and is managed by its
	// users. Client rules support device_offline and health. Empty means a
	// vendor (fleet-wide) rule.
	ClientScope Selector `json:"client_scope"`
	CreatedBy   string   `json:"created_by,omitempty"`
}

// Alert statuses.
const (
	AlertFiring   = "firing"
	AlertResolved = "resolved"
)

// Alert is one occurrence of a rule's condition.
type Alert struct {
	ID             string     `json:"id"`
	RuleID         string     `json:"rule_id"`
	RuleName       string     `json:"rule_name"`
	Condition      string     `json:"condition"`
	Key            string     `json:"key"`
	Status         string     `json:"status"`
	Severity       string     `json:"severity"` // warning | critical
	Summary        string     `json:"summary"`
	DeviceID       string     `json:"device_id,omitempty"`
	DeviceName     string     `json:"device_name,omitempty"`
	DeploymentID   string     `json:"deployment_id,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	LastNotifiedAt time.Time  `json:"last_notified_at"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
	Count          int        `json:"count"` // occurrences folded into this alert
	UpdatedAt      time.Time  `json:"updated_at"`
	// Acknowledged: someone is handling it. Repeat notifications stop until
	// it resolves or gets worse (a severity escalation clears the ack).
	AckedBy string     `json:"acked_by,omitempty"`
	AckedAt *time.Time `json:"acked_at,omitempty"`
	AckNote string     `json:"ack_note,omitempty"`
	// RunbookURL is set when alerts are listed: what to do about it.
	RunbookURL string `json:"runbook_url,omitempty"`
	// EscalationLevel is how many of the rule's escalation steps have been
	// notified (0: only the rule's own channels).
	EscalationLevel int        `json:"escalation_level,omitempty"`
	EscalatedAt     *time.Time `json:"escalated_at,omitempty"`
	// ClosedOutOfService means it closed because its device left service
	// (spare, repair, retired or removed), not because the problem was fixed.
	ClosedOutOfService bool `json:"closed_out_of_service,omitempty"`
	// InMaintenance is set (on read) when the alert's device is in a
	// maintenance window: the alert neither repeats nor resolves meanwhile.
	InMaintenance bool `json:"in_maintenance,omitempty"`
	// GroupedUnder is the key of a site outage alert that explains this
	// one (its device is offline with the rest of its site). While set,
	// the alert is not notified, repeated or escalated on its own: the
	// site outage alert reaches the same channels. If the site recovers
	// and this device does not, it is notified then.
	GroupedUnder string `json:"grouped_under,omitempty"`
}

// AckRequest acknowledges a firing alert.
type AckRequest struct {
	Note string `json:"note,omitempty"`
}

// BulkAckRequest acknowledges several firing alerts, e.g. an incident's.
type BulkAckRequest struct {
	IDs  []string `json:"ids"`
	Note string   `json:"note,omitempty"`
}

// BulkAckResult says which alerts were acknowledged and why others were not.
type BulkAckResult struct {
	Acked   []string      `json:"acked"`
	Skipped []BulkAckSkip `json:"skipped"`
}

// BulkAckSkip is an alert a bulk acknowledgement left alone.
type BulkAckSkip struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Incident is a set of firing alerts that are probably one problem: the
// devices of a site outage, or alerts from one rule with the same reason
// that started together (within IncidentWindow of each other).
type Incident struct {
	// Key identifies the incident while it lasts: the site outage alert's
	// key, or the rule, reason and first alert.
	Key       string `json:"key"`
	Title     string `json:"title"`
	Condition string `json:"condition"`
	RuleName  string `json:"rule_name"`
	Severity  string `json:"severity"`
	// Summary is the root alert's summary, or the latest alert's.
	Summary string `json:"summary"`
	// RootAlertID is the alert that explains the others (a site outage).
	RootAlertID string `json:"root_alert_id,omitempty"`
	Alerts      int    `json:"alerts"`
	Acked       int    `json:"acked"`
	// Devices counts distinct devices; DeviceNames lists the first 20.
	Devices     int      `json:"devices"`
	DeviceNames []string `json:"device_names"`
	// DeviceIDs are those devices' IDs, in the same order.
	DeviceIDs []string `json:"device_ids"`
	// Customers are the devices' customers (by the customer label), most
	// affected first.
	Customers []string `json:"customers,omitempty"`
	// AckedBy names who acknowledged its alerts.
	AckedBy   []string  `json:"acked_by,omitempty"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// RunbookURL says what to do about it.
	RunbookURL string `json:"runbook_url,omitempty"`
	// AlertIDs lists the incident's alerts (at most 500), for acknowledging.
	AlertIDs []string `json:"alert_ids"`
}

// Maintenance is a planned period during which devices are expected to be
// down or noisy: alerts for them are held and updates are not offered.
type Maintenance struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
	// Selector picks the devices (device IDs, labels, channel); it must not be empty.
	Selector Selector `json:"selector"`
	// StartsAt/EndsAt bound the maintenance. Both are required for a
	// one-off window; a recurring one may leave EndsAt empty (no end).
	StartsAt time.Time  `json:"starts_at"`
	EndsAt   *time.Time `json:"ends_at,omitempty"`
	// Windows, Days and TimeZone make it recurring, e.g. "02:00-04:00" on
	// ["sun"] in "Europe/Berlin": it is active only inside those windows
	// (and between StartsAt and EndsAt).
	Windows  string   `json:"windows,omitempty"`
	Days     []string `json:"days,omitempty"`
	TimeZone string   `json:"time_zone,omitempty"`
	// SuppressAlerts holds alerts for covered devices (default true).
	SuppressAlerts *bool `json:"suppress_alerts,omitempty"`
	// PauseUpdates stops rollouts offering updates to covered devices (default true).
	PauseUpdates *bool `json:"pause_updates,omitempty"`
	// ClientScope is set when a client account created it (or it was made
	// for a client): it only ever covers that client's devices.
	ClientScope Selector  `json:"client_scope"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// Active and State are computed on read: state is scheduled | active |
	// waiting (recurring, between windows) | ended.
	Active bool   `json:"active"`
	State  string `json:"state,omitempty"`
}

// Holds reports whether the maintenance holds alerts.
func (m *Maintenance) Holds() bool { return m.SuppressAlerts == nil || *m.SuppressAlerts }

// Pauses reports whether the maintenance pauses update offers.
func (m *Maintenance) Pauses() bool { return m.PauseUpdates == nil || *m.PauseUpdates }

// Recurring reports whether the maintenance repeats in windows.
func (m *Maintenance) Recurring() bool { return m.Windows != "" || len(m.Days) > 0 }

// MaintenanceInfo annotates a device covered by an active maintenance.
type MaintenanceInfo struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Until  *time.Time `json:"until,omitempty"` // end of the current window, if known
	Note   string     `json:"note,omitempty"`
	Alerts bool       `json:"alerts_held"`
	Update bool       `json:"updates_paused"`
}

// AlertNotification is what channels receive (and what webhook templates render).
type AlertNotification struct {
	Version      string            `json:"version"` // "1"
	AlertID      string            `json:"alert_id"`
	Status       string            `json:"status"` // firing | resolved | test
	Severity     string            `json:"severity"`
	Rule         string            `json:"rule"`
	Condition    string            `json:"condition"`
	Summary      string            `json:"summary"`
	DeviceID     string            `json:"device_id,omitempty"`
	DeviceName   string            `json:"device_name,omitempty"`
	DeviceLabels map[string]string `json:"device_labels,omitempty"`
	DeploymentID string            `json:"deployment_id,omitempty"`
	URL          string            `json:"url,omitempty"`
	RunbookURL   string            `json:"runbook_url,omitempty"` // what to do about it
	// Escalation names the escalation step this notification is for
	// ("L2"); empty for the rule's own channels.
	Escalation string     `json:"escalation,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Count      int        `json:"count"`
}

// Notification delivery statuses: waiting to be sent (or retried), sent,
// or given up on after too many attempts or too long.
const (
	DeliveryPending   = "pending"
	DeliveryDelivered = "delivered"
	DeliveryDead      = "dead"
)

// DeliveryAttempt is one try at sending a notification.
type DeliveryAttempt struct {
	At         time.Time `json:"at"`
	DurationMS int64     `json:"duration_ms"`
	Error      string    `json:"error,omitempty"` // empty: delivered
	// Note marks an attempt that wasn't a send, such as a manual retry.
	Note string `json:"note,omitempty"`
}

// NotificationDelivery is an alert notification in the delivery outbox.
type NotificationDelivery struct {
	ID            int64             `json:"id"`
	ChannelID     string            `json:"channel_id"`
	ChannelName   string            `json:"channel_name,omitempty"`
	Status        string            `json:"status"`
	Attempts      int               `json:"attempts"`
	CreatedAt     time.Time         `json:"created_at"`
	NextAttemptAt *time.Time        `json:"next_attempt_at,omitempty"` // pending only
	DeliveredAt   *time.Time        `json:"delivered_at,omitempty"`
	GiveUpAt      time.Time         `json:"give_up_at"` // dead-lettered if not delivered by then
	LastError     string            `json:"last_error,omitempty"`
	History       []DeliveryAttempt `json:"history"`
	Notification  AlertNotification `json:"notification"`
}
