package api

import (
	"encoding/json"
	"time"
)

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
