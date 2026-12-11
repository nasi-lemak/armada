package api

import "time"

// A DeviceSnapshot records what a device was set up with at one moment: its
// place in the fleet, the software Armada installed (exact versions), its
// managed certificates, its configuration and its OS packages. Replacing a
// device saves one automatically, so the replacement can be brought to the
// same state (see RestoreRequest) and compared with what it had.
type DeviceSnapshot struct {
	ID         string    `json:"id"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	TakenAt    time.Time `json:"taken_at"`
	TakenBy    string    `json:"taken_by,omitempty"`
	// Reason says why it was taken: "manual" or "replacement".
	Reason string `json:"reason"`
	Note   string `json:"note,omitempty"`

	Name    string            `json:"name"`
	Channel string            `json:"channel"`
	Labels  map[string]string `json:"labels"`
	// Inventory is what people recorded (asset tag, location…).
	Inventory *Inventory `json:"inventory,omitempty"`
	// Info is what the device reported (OS, architecture, model, serial…).
	Info DeviceInfo `json:"info"`
	// Packages are the Armada-managed packages and their versions.
	Packages map[string]string `json:"packages"`
	Certs    []SnapshotCert    `json:"certs"`
	Config   []SnapshotConfig  `json:"config"`
	// Software is the OS package list (dpkg, apk or rpm), when reported.
	Software *SoftwareInventory `json:"software,omitempty"`
}

// DeviceSnapshotSummary is a snapshot in a list, without its contents.
type DeviceSnapshotSummary struct {
	ID         string    `json:"id"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	TakenAt    time.Time `json:"taken_at"`
	TakenBy    string    `json:"taken_by,omitempty"`
	Reason     string    `json:"reason"`
	Note       string    `json:"note,omitempty"`
	Packages   int       `json:"packages"`
	Certs      int       `json:"certs"`
	Config     int       `json:"config"`
	OSPackages int       `json:"os_packages"`
}

// Snapshot reasons.
const (
	SnapshotManual      = "manual"
	SnapshotReplacement = "replacement"
)

// SnapshotCert is one managed certificate as it was installed (public
// details only: never a key).
type SnapshotCert struct {
	Target      string      `json:"target"`
	Subject     CertSubject `json:"subject"`
	DNSNames    []string    `json:"dns_names,omitempty"`
	IPAddresses []string    `json:"ip_addresses,omitempty"`
	KeyType     string      `json:"key_type,omitempty"`
	Issuer      string      `json:"issuer,omitempty"`
	NotAfter    *time.Time  `json:"not_after,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	// Error is what the agent reported instead of a certificate.
	Error string `json:"error,omitempty"`
}

// SnapshotConfig is one configuration item the device had.
type SnapshotConfig struct {
	Key     string `json:"key"`
	Profile string `json:"profile,omitempty"`
	Hash    string `json:"hash"`
	Status  string `json:"status"`
}

// SnapshotRequest saves a snapshot of a device now.
type SnapshotRequest struct {
	Note string `json:"note,omitempty"`
}

// RestoreRequest brings a device to the state recorded in a snapshot,
// usually one taken of the device it replaced. Each part is optional; with
// DryRun nothing changes and the response is the plan.
type RestoreRequest struct {
	SnapshotID string `json:"snapshot_id"`
	// Packages installs the snapshot's package versions where the device
	// has none or an older one, each through a one-device deployment (so
	// approvals, freezes and release trust apply as for any rollout).
	Packages bool `json:"packages,omitempty"`
	// AllowDowngrade also replaces newer versions on the device.
	AllowDowngrade bool `json:"allow_downgrade,omitempty"`
	// Certificates starts renewals on the device for the snapshot's managed
	// certificates, asking for the same subject, names and key type.
	Certificates bool `json:"certificates,omitempty"`
	// Inventory copies the location and contact (not the asset tag, which
	// belongs to the hardware) where the device has none.
	Inventory bool `json:"inventory,omitempty"`
	DryRun    bool `json:"dry_run,omitempty"`
}

// RestorePlan says what a restore does (or, after a dry run, would do).
type RestorePlan struct {
	Snapshot DeviceSnapshotSummary `json:"snapshot"`
	DeviceID string                `json:"device_id"`
	Device   string                `json:"device_name"`
	DryRun   bool                  `json:"dry_run"`
	// Identity lists differences in name, channel and labels (replacing a
	// device moves these; a restore does not change them).
	Identity     []RestoreField   `json:"identity"`
	Packages     []RestorePackage `json:"packages"`
	Certificates []RestoreCert    `json:"certificates"`
	Inventory    []RestoreField   `json:"inventory"`
	Config       []RestoreConfig  `json:"config"`
	OSPackages   *OSPackageDiff   `json:"os_packages,omitempty"`
}

// Restore steps.
const (
	RestoreSame    = "same"    // nothing to do
	RestoreInstall = "install" // a deployment installs it
	RestoreRenew   = "renew"   // a renewal asks the device for a CSR
	RestoreCopy    = "copy"    // a value is copied
	RestoreSkip    = "skip"    // can't or won't: see Reason
	RestoreInfo    = "info"    // a difference shown, not changed
)

// RestoreField is one value in the snapshot and on the device.
type RestoreField struct {
	Field  string `json:"field"`
	Want   string `json:"want"`
	Have   string `json:"have"`
	Step   string `json:"step"`
	Reason string `json:"reason,omitempty"`
}

// RestorePackage is one Armada package.
type RestorePackage struct {
	Package   string `json:"package"`
	Want      string `json:"want"`
	Have      string `json:"have,omitempty"`
	ReleaseID string `json:"release_id,omitempty"`
	Step      string `json:"step"`
	Reason    string `json:"reason,omitempty"`
	// DeploymentID is the deployment started for it.
	DeploymentID string `json:"deployment_id,omitempty"`
	// Note warns about something that will change it again (another
	// rollout that targets the device).
	Note string `json:"note,omitempty"`
}

// RestoreCert is one managed certificate.
type RestoreCert struct {
	Target      string      `json:"target"`
	Subject     CertSubject `json:"subject"`
	DNSNames    []string    `json:"dns_names,omitempty"`
	IPAddresses []string    `json:"ip_addresses,omitempty"`
	KeyType     string      `json:"key_type,omitempty"`
	Step        string      `json:"step"`
	Reason      string      `json:"reason,omitempty"`
	RenewalID   string      `json:"renewal_id,omitempty"`
}

// RestoreConfig is one configuration item: profiles follow labels, so the
// device gets its configuration from them; this shows whether it matches.
type RestoreConfig struct {
	Key     string `json:"key"`
	Profile string `json:"profile,omitempty"`
	// State: same | different | missing (the snapshot had it, the device's
	// profiles don't give it) | extra (the device gets it, the snapshot
	// didn't have it).
	State string `json:"state"`
}

// OSPackageDiff compares OS package lists (shown, not changed: Armada does
// not install OS packages).
type OSPackageDiff struct {
	Same      int            `json:"same"`
	Different []OSPackageVer `json:"different"`
	Missing   []OSPackageVer `json:"missing"`
	Extra     []OSPackageVer `json:"extra"`
	// Counts before the lists were cut to MaxOSPackageDiff.
	DifferentCount int `json:"different_count"`
	MissingCount   int `json:"missing_count"`
	ExtraCount     int `json:"extra_count"`
	// Note explains when there is nothing to compare.
	Note string `json:"note,omitempty"`
}

// OSPackageVer is one package in an OSPackageDiff.
type OSPackageVer struct {
	Name string `json:"name"`
	Arch string `json:"arch,omitempty"`
	Want string `json:"want,omitempty"`
	Have string `json:"have,omitempty"`
}

// MaxOSPackageDiff caps each list in an OSPackageDiff.
const MaxOSPackageDiff = 200
