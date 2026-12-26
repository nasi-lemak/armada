// Package api defines the wire types shared by the Armada server, agent and CLI.
package api

import (
	"encoding/json"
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
	// OSUpdates: the device lets the server have OS package updates
	// installed (allow_os_updates in the agent's config, Linux).
	OSUpdates bool `json:"os_updates,omitempty"`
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
	// HardwareKey is set for devices bound to a key their hardware holds:
	// their device key works only together with it.
	HardwareKey *DeviceHardwareKey `json:"hardware_key,omitempty"`
	// LicenseRevoked stops the device from receiving new app licenses.
	LicenseRevoked bool `json:"license_revoked"`
	// Health is the worst status among Checks: ok | unknown | warning | critical.
	Health string        `json:"health"`
	Checks []CheckResult `json:"checks,omitempty"`
	// ParentID is set for peripherals (e.g. BLE devices) reached through a gateway device.
	ParentID string `json:"parent_id,omitempty"`
	// Maintenance is set (on read) while a maintenance window covers the device.
	Maintenance *MaintenanceInfo `json:"maintenance,omitempty"`
	// Busy is what Armada has the device doing right now, which explains a
	// short silence or a failing check; nil otherwise.
	Busy *DeviceBusy `json:"busy,omitempty"`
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
	// PurchasedOn and WarrantyUntil are dates ("2027-01-31"); the warranty
	// covers that last day.
	PurchasedOn   string `json:"purchased_on,omitempty"`
	WarrantyUntil string `json:"warranty_until,omitempty"`
}

// Empty reports whether nothing is recorded.
func (i *Inventory) Empty() bool {
	return i == nil || *i == Inventory{}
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
	// Snapshot is the snapshot of the old device saved when it was
	// replaced (on both devices), for restoring onto the replacement.
	Snapshot string `json:"snapshot,omitempty"`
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
	// systemd, process, http, tcp, command; on Windows also encryption (BitLocker),
	// antivirus (Defender), eventlog and certificate (LocalMachine\My).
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
	// DeviceUnknown: not heard from since the server itself was away; it
	// still has time to check in (see server.back in the activity log).
	DeviceUnknown = "unknown"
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
	// CompleteWhenFinished completes the deployment by itself once it is
	// at its last stage and every device in it has finished (verified,
	// failed or rolled back) or already had the version. Otherwise a
	// deployment stays running until someone completes it, so that devices
	// that join its selector later still get the release.
	CompleteWhenFinished bool `json:"complete_when_finished,omitempty"`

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
	// Unset, a stage doesn't advance while half of them or more are offline.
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
	Cancelled      int `json:"cancelled"` // offered, then no longer needed (e.g. a newer rollout took over)
	Unknown        int `json:"unknown"`   // went offline mid-install or during observation
	// OfflineAfterUpdate counts devices that installed (or were installing)
	// and are now offline. They overlap the buckets above.
	OfflineAfterUpdate int `json:"offline_after_update"`
}

// Reached is how many cohort devices were offered the update.
func (c CohortStats) Reached() int {
	return c.Pending + c.Downloading + c.Installing + c.AwaitingReboot + c.Observing + c.Verified + c.Failed + c.RolledBack + c.Unknown
}

// Installable is how many cohort devices are expected to install it.
func (c CohortStats) Installable() int { return c.Size - c.Excluded - c.AlreadyCurrent - c.Cancelled }

// Finished is how many reached a final outcome (verified, failed, rolled back).
func (c CohortStats) Finished() int { return c.Verified + c.Failed + c.RolledBack }

// Unresolved is how many were offered it and have no outcome yet.
func (c CohortStats) Unresolved() int {
	return c.Downloading + c.Installing + c.AwaitingReboot + c.Observing + c.Unknown
}

// GateResult is one progression check for advancing a stage.
type GateResult struct {
	Gate   string `json:"gate"` // soak, cohort, successes, completion, unresolved, contact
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
	Cancelled   int     `json:"cancelled"`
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
	// Expect is how many devices the preview matched. If others match by
	// now, nothing is created (409): preview it again.
	Expect *int `json:"expect,omitempty"`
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

// DeviceBusy is an update or restart in progress on a device.
type DeviceBusy struct {
	What   string    `json:"what"` // updating or restarting
	Detail string    `json:"detail,omitempty"`
	Since  time.Time `json:"since"`
}

// Device update statuses.
const (
	UpdatePending     = "pending" // offered to the device, not yet acknowledged
	UpdateDownloading = "downloading"
	UpdateInstalling  = "installing"
	UpdateSucceeded   = "succeeded"
	UpdateFailed      = "failed"
	UpdateRolledBack  = "rolled_back"
	// UpdateCancelled: offered, but no longer wanted before the device
	// installed it: a newer rollout took over, the rollout ended, or it no
	// longer targets the device. Neither a success nor a failure.
	UpdateCancelled = "cancelled"
)

// IsTerminalUpdateStatus reports whether no further progress is expected.
func IsTerminalUpdateStatus(s string) bool {
	return s == UpdateSucceeded || s == UpdateFailed || s == UpdateRolledBack || s == UpdateCancelled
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
	// RequestID (any unique text) makes a real run safe to send again when
	// its answer got lost: the second request gets the first one's result.
	RequestID string `json:"request_id,omitempty"`
	// ClientScope is set by the server for operations a client's scheduled
	// action runs, so that client's accounts can see them.
	ClientScope Selector `json:"-"`
}

// BulkTarget is one device in a bulk operation.
type BulkTarget struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Reason string `json:"reason,omitempty"` // why it was skipped, or failed
	// ActionID and Status follow an action queued on the device.
	ActionID string `json:"action_id,omitempty"`
	Status   string `json:"status,omitempty"`
}

// States of a bulk operation.
const (
	BulkRunning     = "running"
	BulkDone        = "done"
	BulkInterrupted = "interrupted" // the server stopped before it was through
)

// BulkOperation records a bulk operation (or previews one).
type BulkOperation struct {
	ID        string       `json:"id,omitempty"` // empty for a dry run
	Operation string       `json:"operation"`
	Summary   string       `json:"summary"`
	DryRun    bool         `json:"dry_run,omitempty"`
	Matched   int          `json:"matched"` // devices matching the selector that you can see
	Applied   []BulkTarget `json:"applied"`
	Skipped   []BulkTarget `json:"skipped"`
	// Failed are the devices the change was tried on without success, or
	// where it isn't known whether it was made.
	Failed []BulkTarget `json:"failed,omitempty"`
	// State is one of the Bulk* states (empty in records of older servers:
	// done).
	State     string    `json:"state,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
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
	// ActionOSUpdate has the device's package manager update the installed
	// packages with known vulnerabilities that an update fixes. In a
	// request, args narrow that down: severity=critical (or high, medium,
	// low: that or worse) and package=NAME, which may be repeated. The
	// action itself lists the packages, as package=NAME.
	ActionOSUpdate = "os-update"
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
