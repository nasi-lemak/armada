package api

import (
	"encoding/json"
	"time"
)

// CertInfo describes a certificate as installed on a device.
type CertInfo struct {
	Subject    string `json:"subject"`
	CommonName string `json:"common_name,omitempty"`
	// Fields are the subject's parts, so a renewal can ask for the same.
	Fields      CertSubject `json:"subject_fields"`
	DNSNames    []string    `json:"dns_names,omitempty"`
	IPAddresses []string    `json:"ip_addresses,omitempty"`
	Issuer      string      `json:"issuer"`
	Serial      string      `json:"serial"`
	NotBefore   time.Time   `json:"not_before"`
	NotAfter    time.Time   `json:"not_after"`
	KeyType     string      `json:"key_type"` // ecdsa-p256, rsa-2048, …
	// Fingerprint is the SHA-256 of the certificate (hex).
	Fingerprint string `json:"fingerprint"`
	// KeyMatches is false if the key file doesn't belong to the certificate.
	KeyMatches bool `json:"key_matches"`
}

// CertReport is what an agent reports about one managed certificate.
type CertReport struct {
	Target string    `json:"target"` // the managed_certs name, e.g. "mosquitto"
	Info   *CertInfo `json:"info,omitempty"`
	// Error explains a missing or unreadable certificate.
	Error string `json:"error,omitempty"`
}

// CertSubject is the subject a CSR asks for. Any field left empty is
// copied from the installed certificate.
type CertSubject struct {
	CommonName         string `json:"common_name,omitempty"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizational_unit,omitempty"`
	Country            string `json:"country,omitempty"`
	Province           string `json:"province,omitempty"`
	Locality           string `json:"locality,omitempty"`
}

// CertCSRSpec tells an agent what CSR to make (ActionCertCSR).
type CertCSRSpec struct {
	Target      string      `json:"target"`
	RenewalID   string      `json:"renewal_id"`
	Subject     CertSubject `json:"subject"`
	DNSNames    []string    `json:"dns_names,omitempty"`
	IPAddresses []string    `json:"ip_addresses,omitempty"`
	KeyType     string      `json:"key_type"`
}

// CertInstallSpec tells an agent to install a signed certificate (ActionCertInstall).
type CertInstallSpec struct {
	Target      string `json:"target"`
	RenewalID   string `json:"renewal_id"`
	Certificate string `json:"certificate"`     // PEM
	Chain       string `json:"chain,omitempty"` // PEM, intermediates
}

// Renewal statuses.
const (
	RenewalRequested  = "requested"  // waiting for the device to make the CSR
	RenewalCSRReady   = "csr_ready"  // waiting for a signed certificate
	RenewalInstalling = "installing" // certificate sent to the device
	RenewalInstalled  = "installed"
	RenewalFailed     = "failed"
	RenewalCancelled  = "cancelled"
)

// CertRenewal is one renewal of a device's certificate.
type CertRenewal struct {
	ID      string      `json:"id"`
	Status  string      `json:"status"`
	Message string      `json:"message,omitempty"`
	Spec    CertCSRSpec `json:"spec"`
	CSR     string      `json:"csr,omitempty"` // PEM
	// PublicKey is the SHA-256 of the CSR's public key (hex): signed
	// certificates are matched to renewals by it.
	PublicKey   string     `json:"public_key,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	RequestedAt time.Time  `json:"requested_at"`
	CSRAt       *time.Time `json:"csr_at,omitempty"`
	UploadedBy  string     `json:"uploaded_by,omitempty"`
	UploadedAt  *time.Time `json:"uploaded_at,omitempty"`
	Certificate *CertInfo  `json:"certificate,omitempty"` // the signed certificate
	InstalledAt *time.Time `json:"installed_at,omitempty"`
	ActionID    string     `json:"action_id,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
	// PolicyID is set when a renewal policy started it.
	PolicyID   string `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	// EmailedAt/EmailedTo record when the CSR was emailed to be signed;
	// RemindedAt the last reminder.
	EmailedAt  *time.Time `json:"emailed_at,omitempty"`
	EmailedTo  []string   `json:"emailed_to,omitempty"`
	RemindedAt *time.Time `json:"reminded_at,omitempty"`
}

// CertPolicy renews certificates automatically before they expire: it
// starts renewals (a new key and CSR on each device) RenewDays before
// expiry, emails the CSRs to whoever signs them, and reminds them while
// certificates haven't come back. Returned certificates install as usual.
type CertPolicy struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// ClientScope is the client it's for (empty: every client; admins only).
	ClientScope Selector `json:"client_scope"`
	// Selector narrows the devices; Targets the certificates (managed_certs
	// names; empty: all of them).
	Selector Selector `json:"selector"`
	Targets  []string `json:"targets,omitempty"`
	// RenewDays: start this many days before expiry (default 30).
	RenewDays int `json:"renew_days"`
	// KeyType for the new keys (empty: the same type as now).
	KeyType string `json:"key_type,omitempty"`
	// Recipients get the CSRs by email once they're ready (one email per
	// batch). Without recipients, CSRs wait on the Certificates page.
	Recipients []string `json:"recipients,omitempty"`
	// ReminderDays re-sends CSRs still waiting after this many days (0: no reminders).
	ReminderDays int       `json:"reminder_days"`
	Note         string    `json:"note,omitempty"` // added to the emails, e.g. a contract number
	CreatedBy    string    `json:"created_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// LastRunAt is when the policy last checked the certificates.
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
}

// DeviceCert is a certificate managed on a device, with its latest renewal.
type DeviceCert struct {
	ID         string       `json:"id"` // device ID + "/" + target
	DeviceID   string       `json:"device_id"`
	DeviceName string       `json:"device_name"`
	Target     string       `json:"target"`
	Installed  *CertInfo    `json:"installed,omitempty"`
	Error      string       `json:"error,omitempty"`
	ReportedAt time.Time    `json:"reported_at"`
	Renewal    *CertRenewal `json:"renewal,omitempty"`
	// DaysLeft is computed on read (negative once expired).
	DaysLeft *int `json:"days_left,omitempty"`
}

// RenewCertsRequest starts renewals: a CSR is made on each device.
type RenewCertsRequest struct {
	Selector Selector `json:"selector"`
	All      bool     `json:"all,omitempty"`
	// Targets limits which managed certificates (empty: all of them).
	Targets []string `json:"targets,omitempty"`
	// Overrides; empty fields copy the installed certificate. Values may
	// use templates: {{.Name}}, {{.ID}}, {{.Hostname}}, {{.IP}},
	// {{index .Labels "site"}}.
	Subject     CertSubject `json:"subject"`
	DNSNames    []string    `json:"dns_names,omitempty"`
	IPAddresses []string    `json:"ip_addresses,omitempty"`
	KeyType     string      `json:"key_type,omitempty"` // ecdsa-p256 | rsa-2048 | rsa-3072 | rsa-4096
}

// RenewCertsResponse lists what was started and what was skipped.
type RenewCertsResponse struct {
	Started []DeviceCert `json:"started"`
	Skipped []BulkTarget `json:"skipped"`
}

// UploadCertsRequest hands over signed certificates (PEM; any number, in
// any order, with or without their chains). Each is matched to a renewal
// by its public key.
type UploadCertsRequest struct {
	PEM string `json:"pem"`
}

// UploadCertsResponse says what happened to each certificate.
type UploadCertsResponse struct {
	Installing []DeviceCert   `json:"installing"`
	Rejected   []CertRejected `json:"rejected"`
}

// CertRejected is an uploaded certificate that wasn't used, and why.
type CertRejected struct {
	Subject string `json:"subject"`
	Serial  string `json:"serial,omitempty"`
	Reason  string `json:"reason"`
}

// EmailCSRsRequest emails waiting CSRs to someone who signs them.
type EmailCSRsRequest struct {
	Selector   Selector `json:"selector"`
	All        bool     `json:"all,omitempty"`
	Recipients []string `json:"recipients"`
	Note       string   `json:"note,omitempty"`
}

// ReportCert is a managed certificate in a report.
type ReportCert struct {
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	Target     string    `json:"target"`
	CommonName string    `json:"common_name"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	Renewal    string    `json:"renewal,omitempty"` // status of a renewal in progress
}

// ServerCertStatus is the state of the server's own TLS certificate.
type ServerCertStatus struct {
	// Source is "tls-cert" (the server's -tls-cert file) or "public-url"
	// (what -public-url presents, e.g. through a reverse proxy).
	Source      string    `json:"source"`
	Certificate *CertInfo `json:"certificate,omitempty"`
	DaysLeft    *int      `json:"days_left,omitempty"`
	// Warning means it expires within 21 days.
	Warning bool `json:"warning"`
	// Error explains a certificate devices may not trust, or a failed check.
	Error string `json:"error,omitempty"`
}

// SearchResult is one hit of the quick search.
type SearchResult struct {
	Kind     string `json:"kind"` // device | release | rollout | user
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Link     string `json:"link"` // dashboard route
}

// TimelineEntry is one thing that happened to a device: an activity-log
// event, an alert (a span), an update, or a maintenance window (a span).
type TimelineEntry struct {
	ID   string     `json:"id"`
	Time time.Time  `json:"time"`
	End  *time.Time `json:"end,omitempty"` // spans: when it ended
	// Kind is alert | update | action | lifecycle | connectivity | cert | health | config | maintenance | other.
	Kind    string `json:"kind"`
	Type    string `json:"type"` // event type, alert condition or update status
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	Tone    string `json:"tone,omitempty"` // good | warn | bad
	Actor   string `json:"actor,omitempty"`
	Link    string `json:"link,omitempty"`
	Ongoing bool   `json:"ongoing,omitempty"`
}

// Timeline is a page of a device's timeline, newest first. Pass Next as
// the cursor to get the page after it.
type Timeline struct {
	Entries []TimelineEntry `json:"entries"`
	Next    string          `json:"next,omitempty"`
}

// Registration pre-registers a device by its hardware serial number: when
// a device reporting that serial enrolls, it takes this name, channel,
// labels and inventory. The enrollment token's labels win over the
// registration's, so a registration can't move a device out of the client
// its token enrolls it for.
type Registration struct {
	Serial    string            `json:"serial"`
	Name      string            `json:"name,omitempty"`
	Channel   string            `json:"channel,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Inventory *Inventory        `json:"inventory,omitempty"`
	// ClientScope is set when a client account made it: it only applies
	// to devices that enroll into that client's devices.
	ClientScope Selector   `json:"client_scope"`
	CreatedBy   string     `json:"created_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ClaimedBy   string     `json:"claimed_by,omitempty"` // the device that enrolled with it
	ClaimedAt   *time.Time `json:"claimed_at,omitempty"`
}

// ImportResult reports what an import did (or, in a dry run, would do).
type ImportResult struct {
	DryRun  bool        `json:"dry_run"`
	Applied bool        `json:"applied"` // false when any row has an error: nothing changed
	Updated int         `json:"updated"`
	Created int         `json:"registered"`
	Errors  int         `json:"errors"`
	Rows    []ImportRow `json:"rows"`
}

// ImportRow is the outcome for one line of an import.
type ImportRow struct {
	Line     int    `json:"line"`
	Serial   string `json:"serial,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	Device   string `json:"device,omitempty"` // its name
	// Action is updated (an enrolled device), registered (waiting for the
	// device to enroll), unchanged, or error.
	Action  string   `json:"action"`
	Changes []string `json:"changes,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// ScheduledAction runs a bulk operation (reboot, restart-agent, lock, wake
// or exec) at a set time on chosen days, e.g. a nightly reboot.
type ScheduledAction struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Operation string   `json:"operation"`      // reboot | restart-agent | lock | wake | exec
	Args      []string `json:"args,omitempty"` // exec: the command
	// Selector picks the devices when it runs; empty needs all=true.
	Selector Selector `json:"selector"`
	All      bool     `json:"all,omitempty"`
	At       string   `json:"at"`             // HH:MM, local time in TimeZone
	Days     []string `json:"days,omitempty"` // mon..sun; empty: every day
	TimeZone string   `json:"time_zone,omitempty"`
	// HoldAlertsMinutes holds alerts on the devices for this long from each
	// run (a maintenance window), so a reboot doesn't page anyone. 0: don't.
	// Defaults to 30 when left out.
	HoldAlertsMinutes *int `json:"hold_alerts_minutes,omitempty"`
	Enabled           bool `json:"enabled"`
	// ClientScope is set for a client's schedule: it only touches that
	// client's devices.
	ClientScope Selector      `json:"client_scope"`
	CreatedBy   string        `json:"created_by,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at,omitzero"`
	NextRunAt   *time.Time    `json:"next_run_at,omitempty"`
	LastRun     *ScheduledRun `json:"last_run,omitempty"`
	// Matches is how many devices it would act on now (on read).
	Matches int `json:"matches"`
}

// ScheduledRun is the outcome of one run of a scheduled action.
type ScheduledRun struct {
	At      time.Time `json:"at"`
	BulkID  string    `json:"bulk_id,omitempty"`
	Applied int       `json:"applied"`
	Skipped int       `json:"skipped"`
	Failed  int       `json:"failed,omitempty"`
	Missed  bool      `json:"missed,omitempty"` // the server wasn't running at the time
	Manual  bool      `json:"manual,omitempty"` // run now, by hand
	Error   string    `json:"error,omitempty"`
}

// AssetLabel is what a printed asset label shows for one device.
type AssetLabel struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Serial   string `json:"serial,omitempty"`
	AssetTag string `json:"asset_tag,omitempty"`
	Location string `json:"location,omitempty"`
	URL      string `json:"url"` // the device's page, which the QR code opens
	// QR is the code as an SVG path over a QRSize×QRSize grid (no quiet zone).
	QR     string `json:"qr"`
	QRSize int    `json:"qr_size"`
}

// EventHook sends activity-log events to a URL as they happen, signed
// like webhook channels (X-Armada-Signature).
type EventHook struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// Types are event types, or prefixes ending in "*" ("device.*");
	// empty means every event.
	Types   []string `json:"types,omitempty"`
	Enabled bool     `json:"enabled"`
	// ClientScope is set for a client's webhook: it gets only events about
	// that client's devices, and may only reach public HTTPS addresses.
	ClientScope Selector `json:"client_scope"`
	// Secret signs deliveries. It is shown once, when created or rotated;
	// stored encrypted.
	Secret    string `json:"secret,omitempty"`
	HasSecret bool   `json:"has_secret"`
	// RotateSecret, on update, makes a new secret (returned once).
	RotateSecret bool      `json:"rotate_secret,omitempty"`
	CreatedBy    string    `json:"created_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
	// LastDelivery is the most recent attempt; Failures counts deliveries
	// that failed in a row (after retries). Too many disable the webhook.
	LastDelivery   *HookDelivery `json:"last_delivery,omitempty"`
	Failures       int           `json:"failures"`
	DisabledReason string        `json:"disabled_reason,omitempty"`
}

// HookDelivery is the outcome of delivering one event.
type HookDelivery struct {
	At        time.Time `json:"at"`
	EventID   int64     `json:"event_id"`
	EventType string    `json:"event_type"`
	OK        bool      `json:"ok"`
	Attempts  int       `json:"attempts"`
	Error     string    `json:"error,omitempty"`
}

// EventHookDelivery is one event waiting for, or sent to, an event webhook
// (the webhook outbox). Statuses are those of NotificationDelivery.
type EventHookDelivery struct {
	ID            int64             `json:"id"` // also the X-Armada-Delivery header
	HookID        string            `json:"hook_id"`
	HookName      string            `json:"hook_name,omitempty"`
	EventID       int64             `json:"event_id"`
	EventType     string            `json:"event_type"`
	Status        string            `json:"status"`
	Attempts      int               `json:"attempts"`
	CreatedAt     time.Time         `json:"created_at"`
	NextAttemptAt *time.Time        `json:"next_attempt_at,omitempty"` // pending only
	DeliveredAt   *time.Time        `json:"delivered_at,omitempty"`
	GiveUpAt      time.Time         `json:"give_up_at"`
	LastError     string            `json:"last_error,omitempty"`
	History       []DeliveryAttempt `json:"history"`
	// Payload is the body sent (only when reading one delivery).
	Payload *EventHookPayload `json:"payload,omitempty"`
}

// HookRetryResult is the outcome of retrying a webhook's dead letters.
type HookRetryResult struct {
	Retried int `json:"retried"`
}

// EventHookPayload is the JSON body an event webhook receives.
type EventHookPayload struct {
	Version      string      `json:"version"` // "1"
	ID           int64       `json:"id"`      // the event's ID (unique; use it to drop duplicates)
	Time         time.Time   `json:"time"`
	Type         string      `json:"type"`
	Message      string      `json:"message"`
	Actor        string      `json:"actor,omitempty"`
	Device       *HookDevice `json:"device,omitempty"`
	DeploymentID string      `json:"deployment_id,omitempty"`
	Hook         string      `json:"hook"` // the webhook's name
}

// HookDevice is the device an event is about.
type HookDevice struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Channel string            `json:"channel,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
}

// Grouping is one label key the dashboard's picker offers (customer,
// project, ...) with the values devices you can see have.
type Grouping struct {
	Key    string          `json:"key"`
	Values []GroupingValue `json:"values"`
}

// GroupingValue is one customer or project and how many devices it has.
type GroupingValue struct {
	Value   string `json:"value"`
	Devices int    `json:"devices"`
}

// Outage is a time a device couldn't be reached: from its last check-in
// (or the agent's first failed attempt) until it checked in again.
type Outage struct {
	ID         int64     `json:"id"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	Seconds    int64     `json:"seconds"`
	// Cause is network (the device stayed up but couldn't reach the server),
	// restart (it rebooted or lost power), or unknown.
	Cause          string `json:"cause"`
	Detail         string `json:"detail,omitempty"` // the agent's last connection error
	FailedAttempts int    `json:"failed_attempts,omitempty"`
}

// Outage causes.
const (
	OutageNetwork = "network"
	OutageRestart = "restart"
	OutageUnknown = "unknown"
)

// Insights is the at-a-glance view of a set of devices (the dashboard's
// project view): what's behind on software, which certificates need
// attention, and how often devices lose their connection.
type Insights struct {
	Devices      int                 `json:"devices"`
	Online       int                 `json:"online"`
	Unknown      int                 `json:"unknown,omitempty"` // not heard from since the server was away
	OfflineNow   []InsightDevice     `json:"offline_now"`
	Software     []SoftwareStatus    `json:"software"`
	Certificates CertificateInsights `json:"certificates"`
	Connectivity ConnectivityInsight `json:"connectivity"`
}

// InsightDevice is a device in an insight list.
type InsightDevice struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Since *time.Time `json:"since,omitempty"`
}

// SoftwareStatus is one package: how many devices run the newest release
// for their channel and platform, and which don't.
type SoftwareStatus struct {
	Package  string           `json:"package"`
	Latest   string           `json:"latest"` // newest release (any channel)
	UpToDate int              `json:"up_to_date"`
	Behind   []SoftwareBehind `json:"behind"`
}

// SoftwareBehind is a device not on the newest release for it.
type SoftwareBehind struct {
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	Channel   string `json:"channel"`
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	ReleaseID string `json:"release_id"` // the release that would bring it up to date
	// Updating is the status of an update in progress to a newer version, if any.
	Updating string `json:"updating,omitempty"`
}

// CertificateInsights counts certificates needing attention.
type CertificateInsights struct {
	Total    int           `json:"total"`
	Expired  int           `json:"expired"`
	Expiring int           `json:"expiring"` // within 30 days
	Waiting  int           `json:"waiting"`  // renewal: CSR waiting to be signed
	Failed   int           `json:"failed"`   // renewal failed
	Items    []*DeviceCert `json:"items"`    // the ones needing attention, soonest first
}

// ConnectivityInsight summarizes outages over a period.
type ConnectivityInsight struct {
	From           time.Time          `json:"from"`
	To             time.Time          `json:"to"`
	Outages        int                `json:"outages"`
	Network        int                `json:"network"`
	Restart        int                `json:"restart"`
	Unknown        int                `json:"unknown"`
	OfflineSeconds int64              `json:"offline_seconds"`
	DevicesHit     int                `json:"devices_hit"`
	Worst          []DeviceOutageStat `json:"worst"`
}

// DeviceOutageStat is one device's outages over a period.
type DeviceOutageStat struct {
	DeviceID       string    `json:"device_id"`
	Name           string    `json:"name"`
	Outages        int       `json:"outages"`
	Network        int       `json:"network"`
	Restart        int       `json:"restart"`
	OfflineSeconds int64     `json:"offline_seconds"`
	LastAt         time.Time `json:"last_at"`
	LastCause      string    `json:"last_cause"`
	LastDetail     string    `json:"last_detail,omitempty"`
}

// BackupStatus is how the server's automatic backups are doing.
type BackupStatus struct {
	Enabled     bool       `json:"enabled"`
	Every       string     `json:"every,omitempty"` // e.g. "24h0m0s"
	Keep        int        `json:"keep,omitempty"`
	Destination []string   `json:"destinations,omitempty"`
	LastAt      *time.Time `json:"last_at,omitempty"`    // last attempt
	LastOKAt    *time.Time `json:"last_ok_at,omitempty"` // last success
	LastFile    string     `json:"last_file,omitempty"`
	LastSize    int64      `json:"last_size,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	// Warning is set when the last backup failed or one is overdue.
	Warning string `json:"warning,omitempty"`
}

// Site is another Armada server (an on-prem install, a region) that reports
// to this central one, so all of them can be watched in one place.
type Site struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Note      string    `json:"note,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Token authenticates the site's reports; it's shown once, when made.
	Token     string `json:"token,omitempty"`
	TokenHash string `json:"token_hash,omitempty"` // stored; never returned
	// KeyFingerprint identifies the site server (its release-signing key),
	// recorded from its first report: a different server can't take over.
	KeyFingerprint string        `json:"key_fingerprint,omitempty"`
	LastReportAt   *time.Time    `json:"last_report_at,omitempty"`
	Source         string        `json:"source,omitempty"` // push or file
	Snapshot       *SiteSnapshot `json:"snapshot,omitempty"`
	// State is computed on read: fresh, stale (no report for 3 intervals)
	// or never.
	State string `json:"state,omitempty"`
}

// SiteSnapshot is what a site reports: its overview and what needs
// attention, without per-device detail beyond the attention lists.
type SiteSnapshot struct {
	GeneratedAt    time.Time `json:"generated_at"`
	ServerVersion  string    `json:"server_version,omitempty"`
	PublicURL      string    `json:"public_url,omitempty"` // its dashboard
	KeyFingerprint string    `json:"key_fingerprint"`
	// PublicKey is the site server's Ed25519 key (base64); reports are
	// signed with it, and the central server pins it on the first report.
	PublicKey    string       `json:"public_key"`
	EverySeconds int          `json:"every_seconds,omitempty"` // how often it reports
	Summary      FleetSummary `json:"summary"`
	Insights     Insights     `json:"insights"`
	Groupings    []Grouping   `json:"groupings,omitempty"`
	FiringAlerts []SiteAlert  `json:"firing_alerts,omitempty"`
}

// SignedSnapshot is a site snapshot with the site server's signature:
// the body of a report, and the contents of an exported snapshot file.
type SignedSnapshot struct {
	Snapshot  json.RawMessage `json:"snapshot"`
	Signature string          `json:"signature"` // base64 Ed25519 over SnapshotSigningPrefix + Snapshot
}

// SnapshotSigningPrefix separates snapshot signatures from anything else
// the site's key signs.
const SnapshotSigningPrefix = "armada-site-snapshot-v1\n"

// SiteAlert is a firing alert at a site.
type SiteAlert struct {
	Rule       string    `json:"rule"`
	Severity   string    `json:"severity"`
	Summary    string    `json:"summary"`
	DeviceName string    `json:"device_name,omitempty"`
	StartedAt  time.Time `json:"started_at"`
}

// CentralStatus is how this server's reports to its central server are doing.
type CentralStatus struct {
	URL        string     `json:"url"`
	LastPushAt *time.Time `json:"last_push_at,omitempty"`
	LastOKAt   *time.Time `json:"last_ok_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

// KeyRotation is the state of a device's key rotation: requested, the new
// key handed to the device, and done once the device used it (the old key
// stops working then).
type KeyRotation struct {
	RequestedAt time.Time  `json:"requested_at"`
	RequestedBy string     `json:"requested_by,omitempty"`
	IssuedAt    *time.Time `json:"issued_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Pending     bool       `json:"pending"`
}
