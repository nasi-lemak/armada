// Package api defines the wire types shared by the Armada server, agent and CLI.
package api

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/eventchain"
)

// AgentPackage is the reserved package name for the Armada agent itself.
// Releases of this package are applied by the agent as a self-update.
const AgentPackage = "armada-agent"

// DeviceInfo is static-ish information an agent reports about its host.
type DeviceInfo struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Kernel    string `json:"kernel,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
	// Serial is the hardware serial number, when the device reports one.
	Serial       string   `json:"serial,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	AgentVersion string   `json:"agent_version"`
	// Model and Protocol describe peripherals (hardware model, firmware update method).
	Model    string `json:"model,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// Metrics is a point-in-time health snapshot reported with every heartbeat.
type Metrics struct {
	UptimeSeconds     int64   `json:"uptime_seconds"`
	Load1             float64 `json:"load1"`
	NumCPU            int     `json:"num_cpu"`
	MemTotalBytes     uint64  `json:"mem_total_bytes"`
	MemAvailableBytes uint64  `json:"mem_available_bytes"`
	DiskTotalBytes    uint64  `json:"disk_total_bytes"`
	DiskFreeBytes     uint64  `json:"disk_free_bytes"` // available to unprivileged users
	DiskUsedBytes     uint64  `json:"disk_used_bytes"`
	// Peripherals only.
	RSSI           int `json:"rssi,omitempty"`
	BatteryPercent int `json:"battery_percent,omitempty"`
}

// Device is a managed machine as seen by the control plane.
type Device struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Channel    string            `json:"channel"`
	Labels     map[string]string `json:"labels"`
	Info       DeviceInfo        `json:"info"`
	Metrics    Metrics           `json:"metrics"`
	Packages   map[string]string `json:"packages"`
	Status     string            `json:"status"` // online | offline
	EnrolledAt time.Time         `json:"enrolled_at"`
	LastSeenAt time.Time         `json:"last_seen_at"`
	// Connected means the agent holds a live push connection, so actions
	// reach it within a second or two instead of at the next heartbeat.
	Connected   bool   `json:"connected,omitempty"`
	AgentStatus string `json:"agent_status,omitempty"` // free-form note from the agent, e.g. "update deferred"
	// Attestation is set for devices that proved a hardware-backed key at enrollment.
	Attestation *DeviceAttestation `json:"attestation,omitempty"`
	// LicenseRevoked stops the device from receiving new app licenses.
	LicenseRevoked bool `json:"license_revoked"`
	// Health is the worst status among Checks: ok | unknown | warning | critical.
	Health string        `json:"health"`
	Checks []CheckResult `json:"checks,omitempty"`
	// ParentID is set for peripherals (e.g. BLE devices) reached through a gateway device.
	ParentID string `json:"parent_id,omitempty"`
	// Maintenance is set (on read) while a maintenance window covers the device.
	Maintenance *MaintenanceInfo `json:"maintenance,omitempty"`
	// Inventory is what people record about the device (asset tag, where it is…).
	Inventory *Inventory `json:"inventory,omitempty"`
	// CustomerSince is when the device last moved to another customer
	// (transfer); its owner's accounts see only what happened after it.
	CustomerSince *time.Time `json:"customer_since,omitempty"`
	// Lifecycle is where the device is in its life: active | spare | repair | retired.
	Lifecycle     string         `json:"lifecycle"`
	LifecycleInfo *LifecycleInfo `json:"lifecycle_info,omitempty"`
	// Groups are the IDs of the device groups it is in.
	Groups []string `json:"groups,omitempty"`
}

// Inventory is what people record about a device, for finding it, RMAs
// and talking to clients. The hardware serial is reported by the device
// itself (DeviceInfo.Serial).
type Inventory struct {
	AssetTag string `json:"asset_tag,omitempty"`
	Location string `json:"location,omitempty"` // e.g. "Orchard store, 2nd floor, till 3"
	Contact  string `json:"contact,omitempty"`  // who to call on site
	Notes    string `json:"notes,omitempty"`
}

// Empty reports whether nothing is recorded.
func (i *Inventory) Empty() bool {
	return i == nil || (i.AssetTag == "" && i.Location == "" && i.Contact == "" && i.Notes == "")
}

// Lifecycle states.
//   - active: in service. Gets updates and alerts.
//   - spare: in stock, ready to replace a device. Gets updates (stays current), no alerts.
//   - repair: out of service (RMA, at the bench). No updates, no alerts; it can still check in.
//   - retired: decommissioned for good. Its key is destroyed and its licenses revoked; the
//     record and history are kept. To use the hardware again, enroll it again.
const (
	LifecycleActive  = "active"
	LifecycleSpare   = "spare"
	LifecycleRepair  = "repair"
	LifecycleRetired = "retired"
)

// ValidLifecycle reports whether s is a lifecycle state.
func ValidLifecycle(s string) bool {
	switch s {
	case LifecycleActive, LifecycleSpare, LifecycleRepair, LifecycleRetired:
		return true
	}
	return false
}

// GetsUpdates reports whether rollouts offer the device updates.
func (d *Device) GetsUpdates() bool {
	return d.Lifecycle == "" || d.Lifecycle == LifecycleActive || d.Lifecycle == LifecycleSpare
}

// Alerting reports whether alert rules watch the device.
func (d *Device) Alerting() bool { return d.Lifecycle == "" || d.Lifecycle == LifecycleActive }

// LifecycleInfo records the last lifecycle change and replacement links.
type LifecycleInfo struct {
	Note      string    `json:"note,omitempty"`
	ChangedAt time.Time `json:"changed_at"`
	ChangedBy string    `json:"changed_by,omitempty"`
	// Replaces and ReplacedBy link a device and its replacement (RMA).
	Replaces   string `json:"replaces,omitempty"`
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// LifecycleRequest changes a device's lifecycle state.
type LifecycleRequest struct {
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
}

// ReplaceRequest swaps a device for a replacement: the replacement takes
// over its name, channel and labels; the old device leaves service.
type ReplaceRequest struct {
	ReplacementID string `json:"replacement_id"`
	// OldState is what becomes of the old device: repair (default), spare or retired.
	OldState string `json:"old_state,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Health statuses, from best to worst.
const (
	HealthOK       = "ok"
	HealthUnknown  = "unknown"
	HealthWarning  = "warning"
	HealthCritical = "critical"
)

// HealthRank orders statuses by severity (higher is worse).
func HealthRank(s string) int {
	switch s {
	case HealthOK:
		return 0
	case HealthUnknown:
		return 1
	case HealthWarning:
		return 2
	case HealthCritical:
		return 3
	}
	return 1
}

// WorstHealth returns the most severe status among results ("ok" if none).
func WorstHealth(rs []CheckResult) string {
	worst := HealthOK
	for _, r := range rs {
		if HealthRank(r.Status) > HealthRank(worst) {
			worst = r.Status
		}
	}
	return worst
}

// CheckResult is the latest outcome of one health check on a device.
type CheckResult struct {
	// Name is unique per device, e.g. "storage /dev/sda", "temperature cpu", "monitor myapp".
	Name string `json:"name"`
	// Kind groups checks: storage, temperature, power, battery, disk_space, memory, raid,
	// systemd, process, http, tcp, command.
	Kind      string            `json:"kind"`
	Status    string            `json:"status"`
	Message   string            `json:"message"`
	Value     *float64          `json:"value,omitempty"`
	Unit      string            `json:"unit,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
	CheckedAt time.Time         `json:"checked_at"`
}

// CheckSpec defines a program check that agents run.
type CheckSpec struct {
	// Type is systemd | process | http | tcp | command.
	Type string `json:"type"`
	// Target is the systemd unit, process name, URL or host:port.
	Target string `json:"target,omitempty"`
	// Command (type command) follows the Nagios plugin convention:
	// exit 0 = ok, 1 = warning, 2 = critical, anything else = unknown.
	Command []string `json:"command,omitempty"`
	// ExpectStatus is the HTTP status required (default: any 2xx).
	ExpectStatus int `json:"expect_status,omitempty"`
	// Contains must appear in the HTTP body or command output.
	Contains string `json:"contains,omitempty"`
	// WarnMs flags slow HTTP/TCP responses as warning.
	WarnMs          int `json:"warn_ms,omitempty"`
	IntervalSeconds int `json:"interval_seconds,omitempty"` // default 60
	TimeoutSeconds  int `json:"timeout_seconds,omitempty"`  // default 10
}

// Monitor is a server-defined check run on every device its selector matches.
type Monitor struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Selector  Selector  `json:"selector"`
	Check     CheckSpec `json:"check"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// MonitorCheck is a monitor as sent to an agent.
type MonitorCheck struct {
	Name  string    `json:"name"`
	Check CheckSpec `json:"check"`
}

// DeviceAttestation summarises a verified Android key attestation.
type DeviceAttestation struct {
	SecurityLevel string    `json:"security_level"` // tee | strongbox
	BootState     string    `json:"boot_state"`     // verified | self-signed | unverified | failed
	DeviceLocked  bool      `json:"device_locked"`
	OSPatchLevel  int64     `json:"os_patch_level,omitempty"`
	VerifiedAt    time.Time `json:"verified_at"`
}

// PeripheralOS is DeviceInfo.OS for peripherals reached over Bluetooth Low
// Energy. Firmware releases for them are uploaded with this OS.
const PeripheralOS = "ble"

// Device statuses.
const (
	DeviceOnline  = "online"
	DeviceOffline = "offline"
)

// EnrollmentToken lets new devices join the fleet.
type EnrollmentToken struct {
	ID          string            `json:"id"`
	Description string            `json:"description"`
	Channel     string            `json:"channel"`
	Labels      map[string]string `json:"labels"`
	MaxUses     int               `json:"max_uses"` // 0 = unlimited
	Uses        int               `json:"uses"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	Revoked     bool              `json:"revoked"`
	CreatedAt   time.Time         `json:"created_at"`
	// Lifecycle is the state devices start in: active, or spare for stock.
	Lifecycle string `json:"lifecycle"`
	// Token is only populated in the response to a create call.
	Token string `json:"token,omitempty"`
	// ClientScope is set when a client account made the token: its devices
	// are that client's, and vendor pre-registrations don't apply to them.
	ClientScope Selector `json:"client_scope,omitempty"`
}

// CreateTokenRequest is the admin request to mint an enrollment token.
type CreateTokenRequest struct {
	Description string            `json:"description"`
	Channel     string            `json:"channel"`
	Labels      map[string]string `json:"labels"`
	MaxUses     int               `json:"max_uses"`
	TTLSeconds  int64             `json:"ttl_seconds"` // 0 = never expires
	// Lifecycle: "spare" enrolls devices as stock (updates, no alerts);
	// empty or "active" puts them in service. Spare tokens need a fleet-wide operator.
	Lifecycle string `json:"lifecycle,omitempty"`
}

// Release is a versioned, signed artifact for a package.
type Release struct {
	ID        string `json:"id"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Channel   string `json:"channel"`
	OS        string `json:"os,omitempty"`   // empty = any
	Arch      string `json:"arch,omitempty"` // empty = any
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"` // base64 ed25519 over SigningPayload
	Notes     string `json:"notes,omitempty"`
	// VersionCode is the Android versionCode for APK releases (0 otherwise).
	VersionCode int64     `json:"version_code,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// SecurityVersion only goes up between releases of a package: devices
	// with a release root refuse one below a security version they have
	// already accepted (anti-rollback).
	SecurityVersion int64 `json:"security_version"`
	// Manifest is the release's signed manifest (a trust.Envelope), when it
	// has one: signed by a key the release root delegates.
	Manifest json.RawMessage `json:"manifest,omitempty"`
	// SignedBy names the delegated key that signed the manifest ("" if
	// none or no longer delegated).
	SignedBy string `json:"signed_by,omitempty"`
}

// SigningPayload is the canonical message the server signs for a release.
// Binding package, version and digest together means a valid artifact cannot
// be replayed under a different package or version.
func SigningPayload(pkg, version, sha256hex string) []byte {
	return []byte("armada-release-v1\n" + pkg + "\n" + version + "\n" + sha256hex + "\n")
}

// TrustStatus is the server's release trust set-up (GET /api/v1/trust).
type TrustStatus struct {
	// RootVersion is 0 while no release root is set (devices then check the
	// server's single signing key, as before).
	RootVersion   int      `json:"root_version"`
	RootHash      string   `json:"root_hash,omitempty"`
	RootKeys      []string `json:"root_keys,omitempty"`
	RootThreshold int      `json:"root_threshold,omitempty"`
	// FirstRootHash is what to pin in agents' release_root (any root of
	// the chain works; the first is valid forever).
	FirstRootHash      string          `json:"first_root_hash,omitempty"`
	DelegationsVersion int             `json:"delegations_version,omitempty"`
	DelegationsExpire  *time.Time      `json:"delegations_expire,omitempty"`
	Delegated          []TrustDelegate `json:"delegated,omitempty"`
	// ServerKeyID is the server's online signing key; ServerKeyDelegated
	// says whether the root lets it sign manifests (for which packages).
	ServerKeyID             string   `json:"server_key_id"`
	ServerKeyPublic         string   `json:"server_key_public"`
	ServerKeyDelegated      bool     `json:"server_key_delegated"`
	ServerKeyPackages       []string `json:"server_key_packages,omitempty"`
	ReleasesWithoutManifest int      `json:"releases_without_manifest"`
	Warnings                []string `json:"warnings,omitempty"`
	// Roots and Delegations are the signed documents themselves, for
	// tools that make the next version.
	Roots       []json.RawMessage `json:"roots,omitempty"`
	Delegations json.RawMessage   `json:"delegations,omitempty"`
}

// TrustDelegate is one key the root lets sign releases.
type TrustDelegate struct {
	Name     string   `json:"name"`
	KeyID    string   `json:"key_id"`
	Packages []string `json:"packages,omitempty"`
}

// Selector picks the devices a deployment targets. All non-empty fields must match.
type Selector struct {
	Channel   string            `json:"channel,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	DeviceIDs []string          `json:"device_ids,omitempty"`
	// Group is a device group's ID: the devices in that group (as the
	// group is defined at the time).
	Group string `json:"group,omitempty"`
}

// Strategy controls how fast a deployment rolls out and when it stops itself.
type Strategy struct {
	// Stages are cumulative percentages of targeted devices, e.g. [5, 25, 100].
	Stages []int `json:"stages"`
	// StageDurationSeconds is the soak time before auto-advancing to the next stage.
	StageDurationSeconds int64 `json:"stage_duration_seconds"`
	// AutoAdvance moves to the next stage automatically once the soak time passes.
	AutoAdvance bool `json:"auto_advance"`
	// MaxFailureRate (0..1) pauses the deployment once exceeded.
	MaxFailureRate float64 `json:"max_failure_rate"`
	// MinSamples is how many finished updates are needed before the failure rate is evaluated.
	MinSamples int `json:"min_samples"`
	// AllowDowngrade permits installing a version lower than the one on the device (rollbacks).
	AllowDowngrade bool `json:"allow_downgrade"`

	// StartAt schedules the rollout: it stays "scheduled" until then.
	StartAt *time.Time `json:"start_at,omitempty"`
	// Windows limits when the rollout offers updates to new devices and
	// advances stages, e.g. "22:00-05:00" or "01:00-04:00,13:00-14:00".
	// Installs already under way finish regardless. Empty means any time.
	Windows string `json:"windows,omitempty"`
	// Days limits windows to weekdays ("mon".."sun"). An overnight window
	// belongs to the day it starts on.
	Days []string `json:"days,omitempty"`
	// TimeZone (IANA name) the windows are in; default UTC. Devices also
	// honour their own maintenance_window.
	TimeZone string `json:"time_zone,omitempty"`

	// Progression gates. A stage advances (automatically or by hand) only
	// when its cohort shows enough evidence; soak time alone is not enough.
	// See docs/server.md#rollout-progression.

	// MinSuccesses is how many devices in the current stage must have
	// installed the release and stayed in contact for ObserveSeconds
	// (verified) before the next stage. 0 means the default, 1.
	MinSuccesses int `json:"min_successes,omitempty"`
	// MinCompletionPercent (0-100) of the stage's installable devices must
	// have finished (verified, failed or rolled back) before advancing.
	MinCompletionPercent int `json:"min_completion_percent,omitempty"`
	// MaxUnresolvedPercent (0-100) of the devices offered the update may
	// still be installing, awaiting reboot, observing or unaccounted for
	// when the stage advances. 0 (the default) waits for all of them.
	MaxUnresolvedPercent int `json:"max_unresolved_percent,omitempty"`
	// ObserveSeconds is how long a device must keep checking in after
	// reporting success before it counts as a verified success.
	ObserveSeconds int64 `json:"observe_seconds,omitempty"`
	// MaxRollbackRate (0..1) pauses the rollout once rolled-back devices
	// exceed this share of finished ones. Unset: only MaxFailureRate applies.
	MaxRollbackRate *float64 `json:"max_rollback_rate,omitempty"`
	// MaxOfflineRate (0..1) pauses the rollout once devices that took the
	// update and then went offline exceed this share of those offered it.
	MaxOfflineRate *float64 `json:"max_offline_rate,omitempty"`
	// MinStageDevices is the smallest number of installable devices each
	// stage before the last includes, so a small fleet's 5% canary isn't
	// empty. 0 means the default, 1.
	MinStageDevices int `json:"min_stage_devices,omitempty"`
	// MaxConcurrent is how many of this rollout's devices may be updating
	// (offered and not finished) at once. 0: no limit of its own (the
	// server's limits still apply).
	MaxConcurrent int `json:"max_concurrent,omitempty"`
}

// RolloutFreeze stops rollouts from offering new updates. With an empty
// selector it freezes the whole fleet, which also stops stages advancing
// and scheduled rollouts starting. Installs already under way finish.
type RolloutFreeze struct {
	ID string `json:"id"`
	// Selector picks the frozen devices (labels such as customer=acme or
	// site=sg, a channel, a group); empty means every device.
	Selector  Selector   `json:"selector"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	EndsAt    *time.Time `json:"ends_at,omitempty"` // lifts itself then; nil: until lifted
	LiftedBy  string     `json:"lifted_by,omitempty"`
	LiftedAt  *time.Time `json:"lifted_at,omitempty"`
	Active    bool       `json:"active"` // computed on read
}

// FleetWide reports whether the freeze covers every device.
func (f *RolloutFreeze) FleetWide() bool {
	return f.Selector.Channel == "" && f.Selector.Group == "" && len(f.Selector.Labels) == 0 && len(f.Selector.DeviceIDs) == 0
}

// CreateFreezeRequest freezes rollouts.
type CreateFreezeRequest struct {
	Selector Selector   `json:"selector"`
	Reason   string     `json:"reason"`
	EndsAt   *time.Time `json:"ends_at,omitempty"`
}

// RolloutLimits are the server's limits on devices updating at once.
type RolloutLimits struct {
	// MaxConcurrent across the fleet; 0: none.
	MaxConcurrent int `json:"max_concurrent"`
	// PerLabel limits devices sharing a label value, e.g. {"site": 2}: at
	// most 2 devices of each site at once.
	PerLabel map[string]int `json:"per_label,omitempty"`
	// InFlight is how many devices are updating now.
	InFlight int `json:"in_flight"`
}

// FreezeList is GET /api/v1/freezes.
type FreezeList struct {
	Freezes []*RolloutFreeze `json:"freezes"`
	Limits  RolloutLimits    `json:"limits"`
}

// Deployment rolls a release out to a set of devices.
type Deployment struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	ReleaseID      string    `json:"release_id"`
	Package        string    `json:"package"`
	Version        string    `json:"version"`
	Selector       Selector  `json:"selector"`
	Strategy       Strategy  `json:"strategy"`
	Status         string    `json:"status"`
	StatusReason   string    `json:"status_reason,omitempty"`
	StageIndex     int       `json:"stage_index"`
	StageStartedAt time.Time `json:"stage_started_at"`
	// AcknowledgedFailures is the failure count at the last admin resume; only
	// failures beyond it count towards MaxFailureRate.
	AcknowledgedFailures int       `json:"acknowledged_failures"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
	// Revision counts changes of state; a change based on an older
	// revision is refused, so concurrent changes can't undo each other.
	Revision int64           `json:"revision"`
	Stats    DeploymentStats `json:"stats"`
	// CreatedBy and ApprovedBy name who started and who approved the
	// rollout. With rollout approval on, it can't go past its first
	// (canary) stage until someone else approves it.
	CreatedBy  string     `json:"created_by,omitempty"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	// NeedsApproval is set in responses while approval is outstanding.
	NeedsApproval bool `json:"needs_approval,omitempty"`
	// StageCutoff widens the current stage beyond its percentage so it
	// holds at least Strategy.MinStageDevices installable devices. The
	// server works it out on each engine pass; it is not stored.
	StageCutoff int `json:"stage_cutoff,omitempty"`
}

// CurrentPercent is the share of targeted devices currently eligible.
func (d *Deployment) CurrentPercent() int {
	if len(d.Strategy.Stages) == 0 {
		return 100
	}
	i := d.StageIndex
	if i >= len(d.Strategy.Stages) {
		i = len(d.Strategy.Stages) - 1
	}
	return d.Strategy.Stages[i]
}

// Deployment statuses.
const (
	DeploymentScheduled = "scheduled"
	// DeploymentAwaitingApproval offers nothing until someone other than
	// its creator approves it (when rollout approval is on).
	DeploymentAwaitingApproval = "awaiting_approval"
	DeploymentRunning          = "running"
	DeploymentPaused           = "paused"
	DeploymentAborted          = "aborted"
	// DeploymentCompleted means an admin retired the rollout: it no longer
	// offers its release, including to devices enrolled later.
	DeploymentCompleted = "completed"
)

// CohortStats breaks down the devices in a deployment's current stage
// (cumulative: earlier stages included) by where they are in the update.
// Every device counts in exactly one bucket.
type CohortStats struct {
	Size           int `json:"size"`            // devices in the stage (or with progress)
	Excluded       int `json:"excluded"`        // can't take this release (platform, app not registered, lifecycle)
	AlreadyCurrent int `json:"already_current"` // already ran the version; no install needed
	Waiting        int `json:"waiting"`         // online, not offered yet (e.g. busy, maintenance)
	Offline        int `json:"offline"`         // not offered or not acknowledged, and offline
	Pending        int `json:"pending"`         // offered, not acknowledged yet
	Downloading    int `json:"downloading"`
	Installing     int `json:"installing"`
	AwaitingReboot int `json:"awaiting_reboot"` // installed, rebooting to activate
	Observing      int `json:"observing"`       // reported success, within the observation period
	Verified       int `json:"verified"`        // reported success and stayed in contact
	Failed         int `json:"failed"`
	RolledBack     int `json:"rolled_back"`
	Unknown        int `json:"unknown"` // went offline mid-install or during observation
	// OfflineAfterUpdate counts devices that installed (or were installing)
	// and are now offline. They overlap the buckets above.
	OfflineAfterUpdate int `json:"offline_after_update"`
}

// Reached is how many cohort devices were offered the update.
func (c CohortStats) Reached() int {
	return c.Pending + c.Downloading + c.Installing + c.AwaitingReboot + c.Observing + c.Verified + c.Failed + c.RolledBack + c.Unknown
}

// Installable is how many cohort devices are expected to install it.
func (c CohortStats) Installable() int { return c.Size - c.Excluded - c.AlreadyCurrent }

// Finished is how many reached a final outcome (verified, failed, rolled back).
func (c CohortStats) Finished() int { return c.Verified + c.Failed + c.RolledBack }

// Unresolved is how many were offered it and have no outcome yet.
func (c CohortStats) Unresolved() int {
	return c.Downloading + c.Installing + c.AwaitingReboot + c.Observing + c.Unknown
}

// GateResult is one progression check for advancing a stage.
type GateResult struct {
	Gate   string `json:"gate"` // soak, cohort, successes, completion, unresolved
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Progression explains whether a deployment's current stage may advance.
type Progression struct {
	Stage      int          `json:"stage"`   // index into Strategy.Stages
	Percent    int          `json:"percent"` // the stage's percentage
	Final      bool         `json:"final"`   // no further stage
	Cohort     CohortStats  `json:"cohort"`
	Gates      []GateResult `json:"gates"`
	CanAdvance bool         `json:"can_advance"`       // every evidence gate passes (soak aside)
	Blocked    string       `json:"blocked,omitempty"` // why it can't advance, once soak time is up
}

// DeploymentOpRequest is the optional body of a deployment operation.
// Override (admins only, with a Reason) advances a stage whose evidence
// gates are not met; it is recorded in the activity log.
type DeploymentOpRequest struct {
	Override bool   `json:"override,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// DeploymentStats summarises per-device progress of a deployment.
type DeploymentStats struct {
	Pending     int     `json:"pending"`
	InProgress  int     `json:"in_progress"`
	Succeeded   int     `json:"succeeded"`
	Failed      int     `json:"failed"`
	RolledBack  int     `json:"rolled_back"`
	Total       int     `json:"total"`
	FailureRate float64 `json:"failure_rate"`
}

// FailureGroup is a deployment's devices that failed or rolled back for
// the same reason. The reason is the devices' message with what differs
// from one device to the next (numbers, addresses, IDs, URLs) taken out,
// so that 300 "connection refused" failures read as one line.
type FailureGroup struct {
	Reason  string `json:"reason"`
	Example string `json:"example"` // one device's message, as it sent it
	Count   int    `json:"count"`
	// Statuses counts the group's devices by update status (failed,
	// rolled_back).
	Statuses map[string]int `json:"statuses"`
	// Devices names the first ones, most recent first (at most 20).
	Devices []string `json:"devices"`
	// What the group's devices have in common, or don't: counts by the
	// version they updated from, OS/architecture, and customer (by the
	// server's customer label; "" when a device has none).
	FromVersions map[string]int `json:"from_versions"`
	Platforms    map[string]int `json:"platforms"`
	Customers    map[string]int `json:"customers,omitempty"`
	LastAt       time.Time      `json:"last_at"`
}

// CreateDeploymentRequest is the admin request to start a rollout.
type CreateDeploymentRequest struct {
	Name      string    `json:"name"`
	ReleaseID string    `json:"release_id"`
	Selector  Selector  `json:"selector"`
	Strategy  *Strategy `json:"strategy,omitempty"` // nil = server default
}

// DeviceUpdate tracks one device's progress within one deployment.
type DeviceUpdate struct {
	DeploymentID string    `json:"deployment_id"`
	DeviceID     string    `json:"device_id"`
	ReleaseID    string    `json:"release_id"`
	Package      string    `json:"package"`
	Version      string    `json:"version"`
	FromVersion  string    `json:"from_version,omitempty"`
	Status       string    `json:"status"`
	Message      string    `json:"message,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Device update statuses.
const (
	UpdatePending     = "pending" // offered to the device, not yet acknowledged
	UpdateDownloading = "downloading"
	UpdateInstalling  = "installing"
	UpdateSucceeded   = "succeeded"
	UpdateFailed      = "failed"
	UpdateRolledBack  = "rolled_back"
)

// IsTerminalUpdateStatus reports whether no further progress is expected.
func IsTerminalUpdateStatus(s string) bool {
	return s == UpdateSucceeded || s == UpdateFailed || s == UpdateRolledBack
}

// Action is a one-off command queued for a device.
type Action struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	Type      string    `json:"type"`
	Args      []string  `json:"args,omitempty"`
	Status    string    `json:"status"`
	ExitCode  int       `json:"exit_code"`
	Output    string    `json:"output,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// BatchID is set when the action was queued by a bulk operation.
	BatchID string `json:"batch_id,omitempty"`
	// Delivery: how many times it was handed to the device, when last,
	// when the device confirmed it has it (agents that acknowledge), and
	// when it expires if it hasn't been delivered by then.
	Attempts     int        `json:"attempts,omitempty"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
	AckedAt      *time.Time `json:"acked_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

// Bulk operations.
const (
	BulkWake         = "wake"
	BulkSetLabels    = "set_labels"
	BulkRemoveLabels = "remove_labels"
	BulkSetChannel   = "set_channel"
	BulkLifecycle    = "lifecycle"
	// Actions: reboot, restart-agent, exec and lock (the action types).
)

// BulkRequest applies one operation to many devices. Run it with dry_run
// first: the answer says how many devices match (and which would be
// skipped, and why). Then run it with expect set to that number; if the
// devices matching have changed meanwhile, nothing happens (409).
type BulkRequest struct {
	Operation string `json:"operation"`
	// Selector picks the devices; empty needs all=true (every device you can see).
	Selector Selector `json:"selector"`
	All      bool     `json:"all,omitempty"`

	Args      []string          `json:"args,omitempty"`       // exec: the command
	Labels    map[string]string `json:"labels,omitempty"`     // set_labels
	LabelKeys []string          `json:"label_keys,omitempty"` // remove_labels
	Channel   string            `json:"channel,omitempty"`    // set_channel
	State     string            `json:"state,omitempty"`      // lifecycle
	Note      string            `json:"note,omitempty"`       // lifecycle (and the record)

	DryRun bool `json:"dry_run,omitempty"`
	Expect *int `json:"expect,omitempty"`
	// ClientScope is set by the server for operations a client's scheduled
	// action runs, so that client's accounts can see them.
	ClientScope Selector `json:"-"`
}

// BulkTarget is one device in a bulk operation.
type BulkTarget struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Reason string `json:"reason,omitempty"` // why it was skipped
	// ActionID and Status follow an action queued on the device.
	ActionID string `json:"action_id,omitempty"`
	Status   string `json:"status,omitempty"`
}

// BulkOperation records a bulk operation (or previews one).
type BulkOperation struct {
	ID        string       `json:"id,omitempty"` // empty for a dry run
	Operation string       `json:"operation"`
	Summary   string       `json:"summary"`
	DryRun    bool         `json:"dry_run,omitempty"`
	Matched   int          `json:"matched"` // devices matching the selector that you can see
	Applied   []BulkTarget `json:"applied"`
	Skipped   []BulkTarget `json:"skipped"`
	CreatedBy string       `json:"created_by,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	// ClientScope: run by a client's scheduled action (visible to that client).
	ClientScope Selector `json:"client_scope,omitempty"`
	// Progress counts the queued actions by status (on read; actions only).
	Progress map[string]int `json:"progress,omitempty"`
}

// Action types.
const (
	ActionReboot       = "reboot"
	ActionRestartAgent = "restart-agent"
	ActionExec         = "exec"
	// ActionLogs collects recent logs from the device. Args are a source
	// ("journal" or "file") followed by key=value options: unit=, name=,
	// lines=, since= (a duration such as 1h) and grep= (case-insensitive).
	ActionLogs = "logs"
	// ActionLock locks an Android device's screen now.
	ActionLock = "lock"
	// ActionCertCSR generates a new key and CSR for a managed certificate.
	// Args[0] is a CertCSRSpec (JSON); the CSR comes back as the output.
	// The key stays on the device. Queued by certificate renewals only.
	ActionCertCSR = "cert-csr"
	// ActionCertInstall installs a signed certificate with the key from
	// its CSR, reloads the service and verifies it, rolling back on
	// failure. Args[0] is a CertInstallSpec (JSON).
	ActionCertInstall = "cert-install"
	// ActionWipe factory-resets an Android device. Args must be
	// ["confirm=<device ID>"]. The device leaves the fleet until it is
	// provisioned again.
	ActionWipe = "wipe"
	// ActionNetCheck tests the device's route to the server: proxy, DNS,
	// TCP, TLS and HTTPS, plus its gateway and interfaces. The report comes
	// back as the output; it fails at the first step that doesn't work.
	ActionNetCheck = "netcheck"
	// ActionScreenshot captures the device's screen. It needs -screenshots
	// on the server and allow_screenshots in the agent's config; the image
	// is uploaded separately and kept for a limited time.
	ActionScreenshot = "screenshot"
)

// WaitResponse answers an agent's long-poll.
type WaitResponse struct {
	Wake bool `json:"wake"`
}

// WakeResponse reports whether a device had a live connection when woken.
// If not, it checks in as soon as it reconnects or at its next heartbeat.
type WakeResponse struct {
	Connected bool `json:"connected"`
}

// Action statuses. queued → sent (handed to the device in a check-in
// response) → running (the agent confirmed it has it) → succeeded, failed
// or rejected. An action not delivered before it expires is expired; one
// that may have run but whose outcome never arrived is unknown (a result
// arriving later still replaces it).
const (
	ActionQueued    = "queued"
	ActionSent      = "sent"
	ActionRunning   = "running"
	ActionSucceeded = "succeeded"
	ActionFailed    = "failed"
	ActionRejected  = "rejected"
	ActionExpired   = "expired"
	ActionUnknown   = "unknown"
)

// ActionPending reports whether an action has no outcome yet.
func ActionPending(status string) bool {
	return status == ActionQueued || status == ActionSent || status == ActionRunning
}

// Agent capabilities, announced in HeartbeatRequest.Capabilities.
const (
	// CapActionAck: the agent acknowledges actions (POST
	// /api/v1/agent/actions/ack) and journals them, so the server may hand
	// an unacknowledged action out again and the agent never runs one twice.
	CapActionAck = "action-ack"
)

// ActionAckRequest acknowledges receipt of actions.
type ActionAckRequest struct {
	IDs []string `json:"ids"`
}

// CreateActionRequest queues an action for a device.
type CreateActionRequest struct {
	Type string   `json:"type"`
	Args []string `json:"args,omitempty"`
	// ExpiresInSeconds: give up if the device hasn't received it by then
	// (default: the server's -action-ttl).
	ExpiresInSeconds int64 `json:"expires_in_seconds,omitempty"`
}

// ActionResult is reported by the agent after running an action.
type ActionResult struct {
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

// Event is an entry in the fleet activity log.
type Event struct {
	ID           int64     `json:"id"`
	Time         time.Time `json:"time"`
	Type         string    `json:"type"`
	DeviceID     string    `json:"device_id,omitempty"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	Message      string    `json:"message"`
	// Actor is who caused the event: a user's email, "admin token", or empty for the system.
	Actor string `json:"actor,omitempty"`
	// Hash chains the event to the one before it (see EventChainStatus).
	// Empty for events recorded before the chain began.
	Hash string `json:"hash,omitempty"`
}

// EventChainStatus is the result of checking the activity log's hash chain:
// each event's hash covers its contents and the previous event's hash, so
// changing, adding or removing an event outside Armada breaks the chain.
type EventChainStatus struct {
	Intact    bool      `json:"intact"`
	CheckedAt time.Time `json:"checked_at"`
	// Checked is how many events were checked.
	Checked int `json:"checked"`
	// StartsAfterID: the chain begins after this event; earlier ones were
	// removed by retention, or recorded before the chain existed.
	StartsAfterID int64 `json:"starts_after_id"`
	// Unchained events were recorded by a version without the chain.
	Unchained int `json:"unchained,omitempty"`
	// HeadID and HeadHash identify the newest event. Keep a copy of them
	// outside the server: if events are later removed from the end, or the
	// whole chain is rewritten, the head won't match.
	HeadID   int64  `json:"head_id,omitempty"`
	HeadHash string `json:"head_hash"`
	// BrokenAtID is the first event that doesn't match, if any.
	BrokenAtID int64  `json:"broken_at_id,omitempty"`
	Problem    string `json:"problem,omitempty"`
	// Problems lists everything found (Problem is the first); Warnings
	// are things that can't be confirmed either way.
	Problems []string `json:"problems,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	// Checkpoints is how many signed checkpoints were checked, and
	// CheckpointsMatched how many the chain still contains (the others
	// attest events since removed by retention).
	Checkpoints        int              `json:"checkpoints"`
	CheckpointsMatched int              `json:"checkpoints_matched"`
	LastCheckpoint     *EventCheckpoint `json:"last_checkpoint,omitempty"`
}

// EventCheckpoint is a signed checkpoint of the activity log's hash chain
// (see package eventchain).
type EventCheckpoint = eventchain.Checkpoint

// EventCheckpoints lists checkpoints with the key that signs them.
type EventCheckpoints struct {
	PublicKey   string            `json:"public_key"`
	KeyID       string            `json:"key_id"`
	Checkpoints []EventCheckpoint `json:"checkpoints"`
}

// EventChain is a page of the activity log as its hash chain covers it,
// oldest first, for checking elsewhere (armadactl audit verify).
type EventChain struct {
	StartsAfterID int64              `json:"starts_after_id"`
	StartHash     string             `json:"start_hash"`
	Events        []eventchain.Event `json:"events"`
}

// ---- Agent protocol ----

// EnrollRequest is sent by an agent the first time it starts.
type EnrollRequest struct {
	Token string     `json:"token"`
	Name  string     `json:"name,omitempty"`
	Info  DeviceInfo `json:"info"`
	// Attestation proves a hardware-backed key. Required for Android devices
	// unless the server is configured otherwise.
	Attestation *AttestationEvidence `json:"attestation,omitempty"`
}

// ChallengeResponse is a single-use nonce for attestation and license requests.
type ChallengeResponse struct {
	Challenge string `json:"challenge"` // base64
	ExpiresIn int    `json:"expires_in"`
}

// AttestationEvidence is an Android Keystore attestation certificate chain.
type AttestationEvidence struct {
	// Challenge is the base64 challenge from POST /api/v1/agent/challenge that
	// was passed to setAttestationChallenge.
	Challenge string `json:"challenge"`
	// Chain is the base64 DER certificate chain, leaf first.
	Chain []string `json:"chain"`
}

// App is an Android app Armada manages: it installs it, and may license it.
type App struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	// Signers are SHA-256 digests (hex) of the app's signing certificates.
	// Devices refuse to install an APK signed by anyone else, and licenses are
	// only issued to callers signed with one of these.
	Signers []string `json:"signers"`
	// Licensing enables device licenses for this app.
	Licensing bool `json:"licensing"`
	// LicenseTTLSeconds is how long a license lasts; revocation takes effect
	// within this time.
	LicenseTTLSeconds int64     `json:"license_ttl_seconds"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// LicenseRequest is sent by the Android agent on behalf of an app on the device.
type LicenseRequest struct {
	AppPackage string `json:"app_package"`
	// AppSigner is the SHA-256 (hex) of the calling app's signing certificate,
	// as read by the agent from the package manager.
	AppSigner string `json:"app_signer"`
	// AppKeyJWK optionally binds the license to the app's own EC P-256 key
	// (DPoP). Its RFC 7638 thumbprint goes in the license's cnf.jkt claim.
	AppKeyJWK json.RawMessage `json:"app_key_jwk,omitempty"`
	Challenge string          `json:"challenge"`
	// Signature is the hardware key's signature (SHA256withECDSA or
	// SHA256withRSA) over LicenseSigningInput.
	Signature string `json:"signature"`
}

// LicenseSigningInput is the exact byte string the device's hardware key signs
// in a LicenseRequest.
func LicenseSigningInput(deviceID, challenge, appPackage, appSigner, jkt string) []byte {
	return []byte("armada-license-request-v1\n" + deviceID + "\n" + challenge + "\n" + appPackage + "\n" + appSigner + "\n" + jkt + "\n")
}

// LicenseResponse carries a signed license (a JWT).
type LicenseResponse struct {
	License   string    `json:"license"`
	ExpiresAt time.Time `json:"expires_at"`
}

// DevicePolicy is applied by the Android agent on every check-in.
type DevicePolicy struct {
	// DisableDebugging turns off USB debugging (adb), the usual way to pull
	// APKs and data off a device.
	DisableDebugging bool `json:"disable_debugging"`
	// BlockUninstall stops users uninstalling managed apps.
	BlockUninstall bool `json:"block_uninstall"`
}

// EnrollResponse hands the agent its identity and the release-signing key.
type EnrollResponse struct {
	DeviceID                 string `json:"device_id"`
	DeviceKey                string `json:"device_key"`
	SigningPublicKey         string `json:"signing_public_key"` // base64 ed25519
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

// HeartbeatRequest is the periodic check-in from an agent.
// IdentityAlert says why a device's identity is in question: two copies
// of it seem to be checking in, or it reports different hardware.
type IdentityAlert struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

// CheckInNumber numbers a heartbeat: Epoch goes up at every agent start
// (stored on disk first), Seq at every heartbeat within it. One copy of a
// device's identity only ever counts up, so numbers going backwards mean
// another copy is checking in.
type CheckInNumber struct {
	Epoch int64 `json:"epoch"`
	Seq   int64 `json:"seq"`
}

// IdentityClearRequest clears a device's identity alert.
type IdentityClearRequest struct {
	Reason string `json:"reason"`
	// RotateKey (default true) gives the device a new key at its next
	// check-in. Whichever copy checks in first gets it and the other is
	// locked out, so turn off the copy you don't want first.
	RotateKey *bool `json:"rotate_key,omitempty"`
}

type HeartbeatRequest struct {
	// Capabilities this agent supports (Cap* constants). Older agents send
	// none and get the behaviour they were built for.
	Capabilities []string          `json:"capabilities,omitempty"`
	Info         DeviceInfo        `json:"info"`
	Metrics      Metrics           `json:"metrics"`
	Packages     map[string]string `json:"packages"`
	// Busy is true while the agent is applying an update; the server will not offer another.
	Busy bool `json:"busy"`
	// Status is a short human-readable note, e.g. "update to myapp 1.2.0 deferred: outside maintenance window".
	Status string `json:"status,omitempty"`
	// Health holds the latest result of every health check. Nil means "not
	// reported" (older agents); an empty list means "no checks".
	Health []CheckResult `json:"health"`
	// Peripherals are devices this agent can reach (e.g. BLE sensors), reported as a gateway.
	Peripherals []PeripheralReport `json:"peripherals,omitempty"`
	// Config reports every configuration key the agent has applied or
	// failed to apply. Nil means the agent doesn't support configuration.
	Config []ConfigState `json:"config"`
	// Certs reports the certificates the agent manages (its managed_certs).
	// Nil means the agent doesn't manage certificates.
	Certs []CertReport `json:"certs"`
	// Connectivity is set on the first heartbeat that gets through after
	// the agent failed to reach the server: since when, and why.
	Connectivity *ConnectivityReport `json:"connectivity,omitempty"`
	// Backlog holds readings the agent took while it couldn't reach the
	// server, oldest first (at most MaxBacklogPerHeartbeat per heartbeat).
	Backlog []BacklogSample `json:"backlog,omitempty"`
	// SelfHealing reports the fixes the agent applied since its last
	// check-in, and whether they worked.
	SelfHealing []SelfHealingReport `json:"self_healing,omitempty"`
	// Number orders this agent's heartbeats (nil from older agents).
	Number *CheckInNumber `json:"number,omitempty"`
}

// MaxBacklogPerHeartbeat bounds the readings one heartbeat carries.
const MaxBacklogPerHeartbeat = 100

// BacklogSample is a reading taken while the device was cut off.
type BacklogSample struct {
	At      time.Time     `json:"at"`
	Health  []CheckResult `json:"health,omitempty"`
	Metrics Metrics       `json:"metrics"`
}

// ConnectivityReport describes the agent's failed attempts to reach the
// server before this heartbeat.
type ConnectivityReport struct {
	Since          *time.Time `json:"since,omitempty"` // the first failed attempt (device clock)
	FailedAttempts int        `json:"failed_attempts"`
	LastError      string     `json:"last_error,omitempty"` // e.g. a DNS failure or timeout
}

// HeartbeatResponse tells the agent what to do next.
type HeartbeatResponse struct {
	HeartbeatIntervalSeconds int                `json:"heartbeat_interval_seconds"`
	Update                   *UpdateInstruction `json:"update,omitempty"`
	Actions                  []Action           `json:"actions,omitempty"`
	// ManagedPackages lists registered Android apps whose versions the agent should report.
	ManagedPackages []string `json:"managed_packages,omitempty"`
	// Policy is sent to Android devices.
	Policy *DevicePolicy `json:"policy,omitempty"`
	// Monitors are the server-defined checks this device should run.
	Monitors []MonitorCheck `json:"monitors,omitempty"`
	// SelfHealing are the fixes this device applies when a check fails.
	SelfHealing []SelfHealingFix `json:"self_healing,omitempty"`
	// NewDeviceKey replaces the device's key: save it, then use it for
	// every request. The old key stops working once the new one is used.
	NewDeviceKey string `json:"new_device_key,omitempty"`
	// PeripheralUpdates are firmware updates for peripherals behind this gateway.
	PeripheralUpdates []UpdateInstruction `json:"peripheral_updates,omitempty"`
	// Config is set when the device's configuration needs changing.
	Config *ConfigSync `json:"config,omitempty"`
}

// PeripheralReport describes a device a gateway can reach.
type PeripheralReport struct {
	// Address identifies the peripheral, e.g. a BLE MAC address "C0:98:E5:49:00:01".
	Address string `json:"address"`
	Name    string `json:"name,omitempty"`
	// Model is the hardware model; firmware releases use it as their package name.
	Model string `json:"model"`
	// Protocol is the firmware update method, e.g. mcumgr, nordic-dfu, esp-ota, or a custom driver name.
	Protocol        string            `json:"protocol,omitempty"`
	FirmwareVersion string            `json:"firmware_version,omitempty"`
	RSSI            int               `json:"rssi,omitempty"`
	BatteryPercent  int               `json:"battery_percent,omitempty"` // -1 or 0 if unknown
	Details         map[string]string `json:"details,omitempty"`
}

// UpdateInstruction asks the agent to install a release.
type UpdateInstruction struct {
	DeploymentID string `json:"deployment_id"`
	ReleaseID    string `json:"release_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Signature    string `json:"signature"`
	ArtifactPath string `json:"artifact_path"` // relative to the server URL
	// VersionCode and Signers let an Android agent check the APK itself
	// (package name, versionCode, signing certificate) before installing it.
	VersionCode int64    `json:"version_code,omitempty"`
	Signers     []string `json:"signers,omitempty"`
	// Peripheral is set when the update is for a peripheral behind the gateway.
	Peripheral *PeripheralTarget `json:"peripheral,omitempty"`
	// Manifest is the release's signed manifest (trust.Envelope). Agents
	// with a release root require it; others check Signature.
	Manifest json.RawMessage `json:"manifest,omitempty"`
}

// ChunkIndex lists a release artifact's content-defined chunks, in order.
// Agents rebuild a new artifact from chunks of the version they have and
// download only the missing ones (delta updates).
type ChunkIndex struct {
	Algorithm string     `json:"algorithm"`
	Size      int64      `json:"size"`
	Chunks    []ChunkRef `json:"chunks"`
}

// ChunkRef is one chunk: its length and truncated SHA-256.
type ChunkRef struct {
	Len int64  `json:"l"`
	Sum string `json:"h"`
}

// PeripheralTarget says which peripheral a gateway should flash.
type PeripheralTarget struct {
	DeviceID        string `json:"device_id"`
	Address         string `json:"address"`
	Model           string `json:"model"`
	Protocol        string `json:"protocol,omitempty"`
	FirmwareVersion string `json:"firmware_version,omitempty"`
}

// UpdateReport is sent by the agent as an update progresses.
type UpdateReport struct {
	// DeviceID is set by gateways reporting on behalf of a peripheral.
	DeviceID     string `json:"device_id,omitempty"`
	DeploymentID string `json:"deployment_id"`
	ReleaseID    string `json:"release_id"`
	Status       string `json:"status"`
	Message      string `json:"message,omitempty"`
}

// ErrorResponse is the JSON body of every non-2xx API response.
type ErrorResponse struct {
	Error string `json:"error"`
}

// FleetSummary powers the dashboard overview.
type FleetSummary struct {
	Devices           int `json:"devices"`
	Online            int `json:"online"`
	Offline           int `json:"offline"`
	ActiveDeployments int `json:"active_deployments"`
	Releases          int `json:"releases"`
	Peripherals       int `json:"peripherals"`
	HealthWarning     int `json:"health_warning"`
	HealthCritical    int `json:"health_critical"`
	FiringAlerts      int `json:"firing_alerts"`
	// ServerCert is the server's own TLS certificate (fleet-wide accounts only).
	ServerCert *ServerCertStatus `json:"server_cert,omitempty"`
	// Backup is how automatic backups are doing (fleet admins only).
	Backup *BackupStatus `json:"backup,omitempty"`
	// Spare and InRepair count devices out of service; Online and Offline
	// count active devices only. Retired devices aren't counted.
	Spare           int                       `json:"spare"`
	InRepair        int                       `json:"in_repair"`
	Retired         int                       `json:"retired"`
	PackageVersions map[string]map[string]int `json:"package_versions"`
	Channels        map[string]int            `json:"channels"`
}

// Attention is the overview's answer to "what needs someone now": what is
// broken, which customers it touches, what waits for approval and what to
// do next. Items come most urgent first; it covers only what the caller
// may see.
type Attention struct {
	CheckedAt time.Time       `json:"checked_at"`
	Items     []AttentionItem `json:"items"`
	// CustomerLabel is the label that names a device's customer; Customers
	// lists those with a problem, most affected first (empty without the label).
	CustomerLabel string           `json:"customer_label,omitempty"`
	Customers     []CustomerImpact `json:"customers"`
}

// Attention item severities.
const (
	AttentionCritical = "critical"
	AttentionWarning  = "warning"
	AttentionInfo     = "info"
)

// AttentionItem is one kind of problem, counted.
type AttentionItem struct {
	// Kind: identity, alerts, health, offline, certificates, deployment_paused,
	// deployment_blocked, approval, freeze, notifications, backup.
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Count    int    `json:"count"`
	// Action says what to do next; Link opens the page to do it on.
	Action string `json:"action"`
	Link   string `json:"link,omitempty"`
	// Customers it touches (by the customer label), most affected first.
	Customers []string `json:"customers,omitempty"`
}

// CustomerImpact counts one customer's devices with a problem. Customer ""
// is devices without the customer label.
type CustomerImpact struct {
	Customer       string `json:"customer"`
	Devices        int    `json:"devices"` // active devices
	Offline        int    `json:"offline"`
	HealthCritical int    `json:"health_critical"`
	Alerts         int    `json:"alerts"` // firing alerts on its devices
	Identity       int    `json:"identity"`
}

// ---- alerting ----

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
)

// AlertRule decides when to notify whom.
type AlertRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Condition is device_offline | health | cert_expiry | flaky_connectivity |
	// site_outage | update_failed | deployment_paused | server_cert_expiry.
	Condition string `json:"condition"`
	// Selector limits the rule to some devices (ignored for deployment_paused).
	Selector Selector `json:"selector"`
	// OfflineMinutes is how long a device must be silent (device_offline, default 10).
	OfflineMinutes int `json:"offline_minutes,omitempty"`
	// ForMinutes is how long a config problem must last before it fires
	// (config rules; default 10).
	ForMinutes int `json:"for_minutes,omitempty"`
	// MinSeverity is warning or critical (health, default critical).
	MinSeverity string `json:"min_severity,omitempty"`
	// ExpiryDays is how early a cert_expiry rule fires (default 30).
	ExpiryDays int `json:"expiry_days,omitempty"`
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
	Devices     int       `json:"devices"`
	DeviceNames []string  `json:"device_names"`
	StartedAt   time.Time `json:"started_at"`
	UpdatedAt   time.Time `json:"updated_at"`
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

// ---- history ----

// HistoryPoint is one sample (raw) or one hourly roll-up of a series.
type HistoryPoint struct {
	T   int64    `json:"t"` // unix seconds (start of the hour for roll-ups)
	V   *float64 `json:"v"` // value, or hourly average
	Min *float64 `json:"min,omitempty"`
	Max *float64 `json:"max,omitempty"`
	S   string   `json:"s"` // status (worst status in a roll-up)
}

// HistorySeries is the history of one check or metric on one device.
type HistorySeries struct {
	DeviceID string `json:"device_id,omitempty"`
	// DeviceName is filled in by fleet-wide queries.
	DeviceName string `json:"device_name,omitempty"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Unit       string `json:"unit,omitempty"`
	// Numeric is true when the series has values worth charting.
	Numeric bool `json:"numeric"`
	// Availability is the share of the range the check was ok (0..1); for the
	// "online" series, the share of the range the device was checking in.
	Availability *float64       `json:"availability,omitempty"`
	Points       []HistoryPoint `json:"points"`
}

// DeviceHistory is the response of GET /api/v1/devices/{id}/history.
type DeviceHistory struct {
	DeviceID   string          `json:"device_id"`
	From       time.Time       `json:"from"`
	To         time.Time       `json:"to"`
	Resolution int64           `json:"resolution_seconds"`
	Series     []HistorySeries `json:"series"`
}

// FleetPoint is the fleet's state at one time bucket (averages over the bucket).
type FleetPoint struct {
	T        int64   `json:"t"`
	Online   float64 `json:"online"`
	Offline  float64 `json:"offline"`
	Warning  float64 `json:"warning"`
	Critical float64 `json:"critical"`
	Alerts   float64 `json:"alerts"`
}

// FleetHistory is the response of GET /api/v1/history/fleet.
type FleetHistory struct {
	From       time.Time    `json:"from"`
	To         time.Time    `json:"to"`
	Resolution int64        `json:"resolution_seconds"`
	Points     []FleetPoint `json:"points"`
}

// ---- users ----

// Roles, from least to most privileged.
const (
	RoleViewer = "viewer" // read-only
	// RoleSupport is first-line support (L1): read-only, plus the safe,
	// reversible device actions (check in now, reboot, restart the agent,
	// network check, logs, screenshots) and acknowledging alerts.
	RoleSupport  = "support"
	RoleOperator = "operator" // device actions, rollouts, releases, monitors, enrollment
	RoleAdmin    = "admin"    // everything, including users, apps, alerting and backups
)

// RoleRank orders roles.
func RoleRank(r string) int {
	switch r {
	case RoleViewer:
		return 1
	case RoleSupport:
		return 2
	case RoleOperator:
		return 3
	case RoleAdmin:
		return 4
	}
	return 0
}

// Permissions narrow what a grant's role allows. A grant without any has
// every permission its role allows; one with a list has only those. Each
// permission needs at least its role (PermissionRole).
const (
	PermActions     = "actions"     // reboot, restart the agent, network check, wake, lock
	PermLogs        = "logs"        // fetch logs and support bundles
	PermScreenshots = "screenshots" // take and view screenshots
	PermExec        = "exec"        // run commands: exec actions, command fixes and checks
	PermWipe        = "wipe"        // factory-reset Android devices
	PermReleases    = "releases"    // upload, delete and download releases
	PermDeploy      = "deploy"      // start, preview and steer rollouts; freezes
	PermApprove     = "approve"     // approve rollouts (second person)
	PermCerts       = "certs"       // renew, upload and email certificates; certificate policies
	PermConfig      = "config"      // change configuration profiles
	PermAudit       = "audit"       // read the activity log
	PermAccess      = "access"      // users, group mappings, provisioning tokens, sites, offboarding
)

// Permissions lists every permission, in display order.
var Permissions = []string{PermActions, PermLogs, PermScreenshots, PermExec, PermWipe, PermReleases,
	PermDeploy, PermApprove, PermCerts, PermConfig, PermAudit, PermAccess}

// PermissionRole is the least role a permission can be given with ("" for
// an unknown permission).
func PermissionRole(perm string) string {
	switch perm {
	case PermAudit:
		return RoleViewer
	case PermActions, PermLogs, PermScreenshots:
		return RoleSupport
	case PermExec, PermWipe, PermReleases, PermDeploy, PermApprove, PermCerts, PermConfig:
		return RoleOperator
	case PermAccess:
		return RoleAdmin
	}
	return ""
}

// TransferRequest moves a device to another customer (Customer is the new
// value of the server's customer label; empty removes it).
type TransferRequest struct {
	Customer string `json:"customer"`
	Reason   string `json:"reason"`
}

// TransferResult is the device after a transfer.
type TransferResult struct {
	Device *Device `json:"device"`
	// CancelledActions counts actions the device hadn't received yet.
	CancelledActions int `json:"cancelled_actions"`
}

// User is a person who signs in to the dashboard or uses the CLI.
type User struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	// Scope limits the user to matching devices (e.g. labels customer=acme).
	// Empty means the whole fleet. Scoped users never see fleet-wide pages.
	Scope       Selector   `json:"scope"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// TwoFactor is true once the user has set up an authenticator app.
	TwoFactor bool `json:"two_factor"`
	// SSO is true once the user has signed in with single sign-on.
	SSO bool `json:"sso"`
	// NoPassword marks users who can only sign in with single sign-on.
	NoPassword bool `json:"no_password,omitempty"`
	// Passkeys is how many passkeys (or security keys) the user has.
	Passkeys int `json:"passkeys"`
	// Provisioned users are managed by your directory over SCIM: it sets
	// their name, active state and (with group mapping) their role.
	Provisioned bool `json:"provisioned,omitempty"`
	// Groups are the user's directory groups (from SCIM, or the SSO groups
	// claim at sign-in).
	Groups        []string `json:"groups,omitempty"`
	GroupsFromSSO bool     `json:"groups_from_sso,omitempty"`
	// GroupManaged means role and device access come from group mappings.
	GroupManaged bool `json:"group_managed,omitempty"`
	// Grants give per-client access: a role on the devices matching each
	// grant's scope (an empty scope is the whole fleet). Set by group
	// mappings for group-managed users, or by an admin. When empty, Role
	// and Scope are the user's single grant.
	Grants []Grant `json:"grants,omitempty"`
	// NoGroupAccess means the user is in no mapped group and can't sign in.
	NoGroupAccess bool       `json:"no_group_access,omitempty"`
	ExternalID    string     `json:"external_id,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// Grant is a role on some devices: those matching Scope, or the whole
// fleet when Scope is empty. On a device, the highest matching grant wins.
type Grant struct {
	Role  string   `json:"role"`
	Scope Selector `json:"scope"`
	// Permissions, if set, limit the grant to these (see Permissions);
	// empty means everything the role allows.
	Permissions []string `json:"permissions,omitempty"`
}

// GroupMapping gives members of a directory group a role and, optionally,
// limits them to some devices (client accounts).
type GroupMapping struct {
	ID    string `json:"id"`
	Group string `json:"group"` // matched case-insensitively
	Role  string `json:"role"`
	// Scope limits members to matching devices; empty means the whole fleet.
	Scope Selector `json:"scope"`
	// Permissions, if set, limit what the role allows (see Grant).
	Permissions []string  `json:"permissions,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// FromFlag marks mappings set with -oidc-group-roles (read-only here).
	FromFlag bool `json:"from_flag,omitempty"`
}

// SCIMToken authenticates an identity provider's SCIM client.
type SCIMToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Token      string     `json:"token,omitempty"` // only in the create response
	// URL is the SCIM base URL to give the identity provider (create response).
	URL string `json:"url,omitempty"`
}

// SCIMGroup is a directory group pushed over SCIM. Groups named in the
// group-to-role mapping set their members' roles.
type SCIMGroup struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	ExternalID  string    `json:"external_id,omitempty"`
	Members     []string  `json:"members"` // user IDs
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Passkey is a registered passkey or security key.
type Passkey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// Synced passkeys are backed up by a password manager or platform
	// (iCloud Keychain, Google Password Manager…); others live on one device.
	Synced bool `json:"synced"`
}

// PasskeyCeremony starts a WebAuthn registration or sign-in: pass Options
// to navigator.credentials.create() or .get(), then send the result back
// with Ceremony.
type PasskeyCeremony struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

// PasskeyFinish completes a WebAuthn ceremony.
type PasskeyFinish struct {
	Ceremony   string          `json:"ceremony"`
	Challenge  string          `json:"challenge,omitempty"` // second-factor sign-in only
	Name       string          `json:"name,omitempty"`      // registration only
	Credential json.RawMessage `json:"credential"`
}

// CreateUserRequest creates a user (admin only).
type CreateUserRequest struct {
	Email string   `json:"email"`
	Name  string   `json:"name"`
	Role  string   `json:"role"`
	Scope Selector `json:"scope"`
	// Grants, if set, give per-client roles instead of Role and Scope.
	Grants   []Grant `json:"grants,omitempty"`
	Password string  `json:"password"`
}

// LoginRequest signs in with email and password.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	// Code is an authenticator or recovery code, for one-step sign-in from
	// scripts. The dashboard sends it in a second step instead.
	Code string `json:"code,omitempty"`
}

// LoginResponse returns a session token for the Authorization header.
type LoginResponse struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	User      User      `json:"user"`
	// TwoFactorRequired means the password was right and a code is needed:
	// send it with Challenge to POST /api/v1/auth/2fa (or retry the login
	// with "code" set).
	TwoFactorRequired bool   `json:"two_factor_required,omitempty"`
	Challenge         string `json:"challenge,omitempty"`
	// TwoFactorMethods lists what the user can use: "code" and/or "passkey".
	TwoFactorMethods []string `json:"two_factor_methods,omitempty"`
	// CSRFToken is set instead of Token when the sign-in asked for a
	// cookie session (header X-Armada-Session: cookie): the session is in
	// an HttpOnly cookie, and state-changing requests send this in
	// X-CSRF-Token.
	CSRFToken string `json:"csrf_token,omitempty"`
}

// TwoFactorLoginRequest completes a sign-in with an authenticator or recovery code.
type TwoFactorLoginRequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

// AuthConfig tells the sign-in page which methods are available.
type AuthConfig struct {
	PasswordLogin bool `json:"password_login"`
	// Passkeys means passwordless passkey sign-in is available.
	Passkeys bool   `json:"passkeys"`
	SSO      bool   `json:"sso"`
	SSOName  string `json:"sso_name,omitempty"` // e.g. "Google" or "Okta"
}

// TwoFactorSetup starts authenticator setup. Confirm with a code to enable.
type TwoFactorSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`    // otpauth:// link
	QRPNG  []byte `json:"qr_png"` // the link as a QR code
}

// RecoveryCodes are shown once; each signs in a single time without the app.
type RecoveryCodes struct {
	Codes []string `json:"codes"`
}

// Me describes the signed-in principal.
// Session is one of your dashboard sessions.
type Session struct {
	ID        string    `json:"id"`
	Method    string    `json:"method"` // password, passkey, sso
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt moves forward while the session is used.
	ExpiresAt time.Time `json:"expires_at"`
	Current   bool      `json:"current"` // the session making this request
}

type Me struct {
	User *User `json:"user,omitempty"` // nil for the server's admin token
	// CSRFToken is the session's CSRF token when signed in with the
	// dashboard's session cookie (send it in X-CSRF-Token).
	CSRFToken string `json:"csrf_token,omitempty"`
	// Name is who actions are attributed to.
	Name   string   `json:"name"`
	Role   string   `json:"role"`
	Scope  Selector `json:"scope"`
	Scoped bool     `json:"scoped"`
	// Scopes lists every device scope the user has (any one matching is
	// enough). Scope is the first, for older clients.
	Scopes []Selector `json:"scopes,omitempty"`
	// Grants is the full picture: a role per set of devices. Role is the
	// highest of them; FleetRole the role on the whole fleet ("" if none).
	Grants    []Grant `json:"grants"`
	FleetRole string  `json:"fleet_role"`
	// Permissions are those any of the grants allows (for showing and
	// hiding controls; the server checks each request).
	Permissions []string `json:"permissions"`
	// SignInMethod is "password", "sso", "token" or "admin-token".
	SignInMethod string `json:"sign_in_method"`
	// TwoFactorSetupRequired means the server requires two-factor sign-in
	// and this user must set it up before doing anything else.
	TwoFactorSetupRequired bool `json:"two_factor_setup_required,omitempty"`
	// Features the server has turned on that the dashboard should offer.
	Features ServerFeatures `json:"features"`
}

// ServerFeatures are optional server features.
type ServerFeatures struct {
	Screenshots bool `json:"screenshots"`
	// CustomerLabel is the device label that says which customer owns a
	// device ("" when the server doesn't protect one). It changes only
	// through a transfer.
	CustomerLabel string `json:"customer_label,omitempty"`
}

// APIToken is a personal token for scripts and the CLI.
type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Token      string     `json:"token,omitempty"` // only in the create response
}

// ---- reports ----

// Report summarises a set of devices (a client's, or the whole fleet) over a period.
type Report struct {
	Title       string              `json:"title"`
	Brand       string              `json:"brand,omitempty"`
	Scope       Selector            `json:"scope"`
	From        time.Time           `json:"from"`
	To          time.Time           `json:"to"`
	TimeZone    string              `json:"time_zone"`
	GeneratedAt time.Time           `json:"generated_at"`
	Summary     ReportSummary       `json:"summary"`
	Devices     []ReportDevice      `json:"devices"`
	Alerts      []ReportAlert       `json:"alerts"`
	AlertRules  []ReportCount       `json:"alert_rules"`
	Updates     []ReportCount       `json:"updates"`
	Changes     []Event             `json:"changes"`
	Maintenance []ReportMaintWindow `json:"maintenance"`
	// Certificates are the devices' managed certificates, soonest to expire first.
	Certificates []ReportCert `json:"certificates"`
	// Software is, per package, which devices run the newest release for
	// them (as of when the report was made).
	Software []SoftwareStatus `json:"software"`
	// Connectivity summarizes the disconnections in the period.
	Connectivity ConnectivityInsight `json:"connectivity"`
	// Notes explain what the numbers do and don't include.
	Notes []string `json:"notes"`
}

// ReportSummary is the headline numbers of a report.
type ReportSummary struct {
	Devices  int `json:"devices"`
	Active   int `json:"active"`
	Spare    int `json:"spare"`
	InRepair int `json:"in_repair"`
	Retired  int `json:"retired"` // retired during the period
	// Availability is the average over active devices (percent), if history is kept.
	Availability     *float64 `json:"availability,omitempty"`
	BelowTarget      int      `json:"below_target"` // active devices under AvailabilityTarget
	AvailabilityGoal float64  `json:"availability_target"`
	AlertsCritical   int      `json:"alerts_critical"`
	AlertsWarning    int      `json:"alerts_warning"`
	// MeanTimeToResolveMinutes is over alerts that resolved in the period.
	MeanTimeToResolveMinutes *float64       `json:"mean_time_to_resolve_minutes,omitempty"`
	UpdatesSucceeded         int            `json:"updates_succeeded"`
	UpdatesFailed            int            `json:"updates_failed"`
	Replacements             int            `json:"replacements"`
	MaintenanceWindows       int            `json:"maintenance_windows"`
	CertsExpiringSoon        int            `json:"certs_expiring_soon"` // within 30 days of the report
	HealthNow                map[string]int `json:"health_now"`
}

// ReportDevice is one device's line in a report.
type ReportDevice struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Serial          string   `json:"serial,omitempty"`
	AssetTag        string   `json:"asset_tag,omitempty"`
	Lifecycle       string   `json:"lifecycle"`
	Platform        string   `json:"platform"`
	Availability    *float64 `json:"availability,omitempty"`
	DowntimeMinutes *int     `json:"downtime_minutes,omitempty"` // outside maintenance
	// MaintenanceMinutes is time in planned maintenance, left out of availability.
	MaintenanceMinutes *int              `json:"maintenance_minutes,omitempty"`
	Alerts             int               `json:"alerts"`
	UpdatesSucceeded   int               `json:"updates_succeeded"`
	UpdatesFailed      int               `json:"updates_failed"`
	Health             string            `json:"health"`
	Packages           map[string]string `json:"packages"`
	LastSeenAt         time.Time         `json:"last_seen_at"`
	// Disconnections in the period, split by cause.
	Disconnections int `json:"disconnections"`
	NetworkDrops   int `json:"network_drops"`
	Restarts       int `json:"restarts"`
}

// ReportAlert is an alert that started in the period.
type ReportAlert struct {
	Rule            string     `json:"rule"`
	Severity        string     `json:"severity"`
	DeviceID        string     `json:"device_id,omitempty"`
	DeviceName      string     `json:"device_name,omitempty"`
	Summary         string     `json:"summary"`
	StartedAt       time.Time  `json:"started_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	DurationMinutes *int       `json:"duration_minutes,omitempty"`
	// ClosedOutOfService: it closed because the device left service.
	ClosedOutOfService bool `json:"closed_out_of_service,omitempty"`
}

// ReportCount counts something by name (alerts by rule, updates by version).
type ReportCount struct {
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Failed int    `json:"failed,omitempty"`
}

// ReportMaintWindow is a maintenance window that overlapped the period.
type ReportMaintWindow struct {
	Name     string     `json:"name"`
	Note     string     `json:"note,omitempty"`
	StartsAt time.Time  `json:"starts_at"`
	EndsAt   *time.Time `json:"ends_at,omitempty"`
	Windows  string     `json:"windows,omitempty"`
	Devices  int        `json:"devices"`
}

// ReportSchedule emails a report every week or month.
type ReportSchedule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// ClientScope is the client the report is about; empty is the whole fleet (admins only).
	ClientScope Selector  `json:"client_scope"`
	Period      string    `json:"period"` // weekly (Monday to Sunday) | monthly
	TimeZone    string    `json:"time_zone,omitempty"`
	Recipients  []string  `json:"recipients"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// LastPeriod is the start date of the last period sent ("2026-10-01").
	LastPeriod    string     `json:"last_period,omitempty"`
	LastSentAt    *time.Time `json:"last_sent_at,omitempty"`
	LastAttemptAt *time.Time `json:"last_attempt_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
}

// ---- certificates ----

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

// ---- self-healing ----

// SelfHealingRule fixes a failing health check on the device itself, as
// soon as it fails: restart a service, or run a command. The agent then
// checks again before reporting, so a fix that works raises no alert.
type SelfHealingRule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Selector Selector `json:"selector"` // which devices; empty is all
	// Check is the check's name as the device shows it ("service myapp",
	// "disk /", "monitor kiosk-web"); a trailing * matches a prefix.
	Check string `json:"check"`
	// MinStatus is how bad the check must be: warning or critical
	// (default critical).
	MinStatus string         `json:"min_status,omitempty"`
	Fix       SelfHealingAct `json:"fix"`
	// MaxAttempts per device in 24 hours (default 3), and CooldownMinutes
	// between attempts (default 10), so a fix that doesn't help can't loop.
	MaxAttempts     int       `json:"max_attempts,omitempty"`
	CooldownMinutes int       `json:"cooldown_minutes,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	CreatedBy       string    `json:"created_by,omitempty"`
}

// SelfHealingAct is what a rule does.
type SelfHealingAct struct {
	// Type is restart-service (Service: a systemd unit, launchd label or
	// Windows service) or command (Command; needs allow_exec on the device).
	Type    string   `json:"type"`
	Service string   `json:"service,omitempty"`
	Command []string `json:"command,omitempty"`
}

// Self-healing fix types.
const (
	FixRestartService = "restart-service"
	FixCommand        = "command"
)

// SelfHealingFix is a rule as sent to a device.
type SelfHealingFix struct {
	Rule            string         `json:"rule"`
	Check           string         `json:"check"`
	MinStatus       string         `json:"min_status"`
	Fix             SelfHealingAct `json:"fix"`
	MaxAttempts     int            `json:"max_attempts"`
	CooldownMinutes int            `json:"cooldown_minutes"`
}

// SelfHealingReport is one attempt, reported by the agent.
type SelfHealingReport struct {
	Rule  string    `json:"rule"`
	Check string    `json:"check"`
	At    time.Time `json:"at"`
	// Result is fixed (the check passed afterwards), failed (it still
	// fails, or the fix couldn't run) or skipped (attempts used up, or not
	// allowed on this device).
	Result  string `json:"result"`
	Message string `json:"message,omitempty"`
}

// EscalationStep is one step of an alert rule's escalation.
type EscalationStep struct {
	// AfterMinutes from when the alert started, if still unacknowledged.
	AfterMinutes int      `json:"after_minutes"`
	Channels     []string `json:"channels"`
	// Label names the step in notifications, e.g. "L2" or "on-call lead".
	Label string `json:"label,omitempty"`
}

// ChannelSchedule is when a channel is notified. Outside it (quiet hours)
// notifications are held and delivered when it opens, alerts that fired
// and resolved meanwhile as one summary.
type ChannelSchedule struct {
	Hours    string   `json:"hours,omitempty"` // "08:00-18:00[,...]"; empty: all day
	Days     []string `json:"days,omitempty"`  // mon..sun; empty: every day
	TimeZone string   `json:"time_zone,omitempty"`
	// CriticalAnytime sends critical alerts at once, even in quiet hours.
	CriticalAnytime bool `json:"critical_anytime,omitempty"`
}

// Rotation is an on-call rotation: member channels take turns, each for
// ShiftDays, handing over at HandoverAt (local time).
type Rotation struct {
	Members    []string `json:"members"`               // channel IDs, in order
	Start      string   `json:"start"`                 // YYYY-MM-DD: the first member's first shift
	ShiftDays  int      `json:"shift_days,omitempty"`  // default 7
	HandoverAt string   `json:"handover_at,omitempty"` // HH:MM, default 09:00
	TimeZone   string   `json:"time_zone,omitempty"`
}

// DeviceGroup is a named, reusable set of devices. Rollouts, schedules,
// self-healing, monitors, alert rules and maintenance can target it
// (Selector.Group), and follow it as it changes.
type DeviceGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// A device is in the group if it matches every condition given:
	// labels ("*" matches any value), channel, OS, architecture, or one of
	// DeviceIDs (when given).
	Labels    map[string]string `json:"labels,omitempty"`
	Channel   string            `json:"channel,omitempty"`
	OS        string            `json:"os,omitempty"`
	Arch      string            `json:"arch,omitempty"`
	DeviceIDs []string          `json:"device_ids,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	CreatedBy string            `json:"created_by,omitempty"`
	// Devices is how many devices are in it (when listed).
	Devices int `json:"devices"`
}

// Contains reports whether a device is in the group.
func (g *DeviceGroup) Contains(d *Device) bool {
	if g.Channel != "" && g.Channel != d.Channel {
		return false
	}
	for k, v := range g.Labels {
		got, ok := d.Labels[k]
		if !ok || v != "*" && got != v {
			return false
		}
	}
	if g.OS != "" && !strings.EqualFold(g.OS, d.Info.OS) {
		return false
	}
	if g.Arch != "" && !strings.EqualFold(g.Arch, d.Info.Arch) {
		return false
	}
	if len(g.DeviceIDs) > 0 && !slices.Contains(g.DeviceIDs, d.ID) {
		return false
	}
	return true
}

// Setup check statuses.
const (
	SetupOK   = "ok"
	SetupInfo = "info" // nothing to fix, but worth knowing
	SetupWarn = "warn"
	SetupFail = "fail"
)

// SetupCheck is one item of the setup check: a setting or habit a
// production server should have.
type SetupCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // ok | info | warn | fail
	Detail string `json:"detail"`
	// Fix says what to do about a warning or failure.
	Fix string `json:"fix,omitempty"`
	// Link is the dashboard page to fix it on (e.g. "#/users").
	Link string `json:"link,omitempty"`
}

// SetupReport is the result of the setup check.
type SetupReport struct {
	CheckedAt time.Time    `json:"checked_at"`
	Profile   string       `json:"profile,omitempty"` // standard or production
	OK        int          `json:"ok"`
	Warn      int          `json:"warn"`
	Fail      int          `json:"fail"`
	Checks    []SetupCheck `json:"checks"`
}

// Rollout preview outcomes for a device.
const (
	PreviewUpdate = "update" // offered it at its stage
	PreviewLater  = "later"  // offline, or updates paused by maintenance
	PreviewSkip   = "skip"   // never: wrong platform, already on it, in repair...
)

// PreviewDevice is one device in a rollout preview.
type PreviewDevice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Installed string `json:"installed,omitempty"` // the package's version on the device now
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
}

// DeploymentPreview is what a deployment would do, before it's created.
type DeploymentPreview struct {
	Package string `json:"package"`
	Version string `json:"version"`
	// Matched devices match the selector; each is an update, later or skip.
	Matched int `json:"matched"`
	Update  int `json:"update"`
	Later   int `json:"later"`
	Skip    int `json:"skip"`
	// FirstStage is about how many devices the first stage reaches.
	FirstStage        int  `json:"first_stage"`
	FirstStagePercent int  `json:"first_stage_percent"`
	NeedsApproval     bool `json:"needs_approval"`
	// Notes are things to know before starting it.
	Notes []string `json:"notes,omitempty"`
	// Devices lists the matched devices (at most 2000), updates first.
	Devices []PreviewDevice `json:"devices"`
}

// AgentWhoami is what the server knows about the device whose key made
// the request (armada-agent doctor checks its key with it).
type AgentWhoami struct {
	DeviceID   string    `json:"device_id"`
	Name       string    `json:"name"`
	Lifecycle  string    `json:"lifecycle,omitempty"`
	ServerTime time.Time `json:"server_time"`
}

// StepUpRequired is the 403 body when an operation needs the person to
// confirm who they are again (POST /api/v1/auth/step-up).
type StepUpRequired struct {
	Error          string `json:"error"`
	StepUpRequired bool   `json:"step_up_required"`
	// ReauthRequired is the older name, kept for older dashboards.
	ReauthRequired bool `json:"reauth_required"`
	// Methods they can use: password, totp, passkey, sso.
	Methods []string `json:"methods"`
	Action  string   `json:"action"` // what needs it, in words
}

// StepUpRequest confirms who is signed in: a password, or a code from an
// authenticator app.
type StepUpRequest struct {
	Password string `json:"password,omitempty"`
	Code     string `json:"code,omitempty"`
}

// StepUpResult says until when sensitive operations are allowed.
type StepUpResult struct {
	VerifiedUntil time.Time `json:"verified_until"`
}
