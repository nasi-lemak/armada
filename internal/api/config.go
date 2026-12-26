package api

import "time"

// Config profile kinds.
const (
	// ConfigFiles writes files into a directory the agent's managed_config
	// names (Target), then runs that entry's reload command.
	ConfigFiles = "files"
	// ConfigAndroidApp sets an Android app's managed configuration
	// (Target is the package name; Values become its restrictions bundle).
	ConfigAndroidApp = "android_app"
	// ConfigAndroidSystemUpdate sets the Android OS update policy.
	ConfigAndroidSystemUpdate = "android_system_update"
	// ConfigAgent overrides agent settings: maintenance window, auto-update.
	ConfigAgent = "agent"
)

// ConfigProfile is configuration the server keeps applied on matching
// devices. When several enabled profiles of the same kind and target match
// a device, the one with the highest priority wins (then the most recently
// updated); profiles are never merged.
type ConfigProfile struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Target   string   `json:"target,omitempty"`
	Selector Selector `json:"selector"`
	Priority int      `json:"priority"`
	Enabled  bool     `json:"enabled"`
	// OnDrift is what happens when a device's files are changed there:
	// "restore" (the default) writes the profile's files back; "report"
	// leaves them and only shows the drift.
	OnDrift string `json:"on_drift,omitempty"`

	Files        []ConfigFile        `json:"files,omitempty"`
	Values       map[string]any      `json:"values,omitempty"`
	SystemUpdate *SystemUpdatePolicy `json:"system_update,omitempty"`
	Agent        *AgentSettings      `json:"agent,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Compliance counts matching devices by state (only in list/get responses).
	Compliance map[string]int `json:"compliance,omitempty"`
	// Trial, when saving, asks to try the change on a few devices first
	// (give devices or device_ids, and minutes). In responses, the trial
	// that is running or held; without one, every device has the profile.
	Trial *ConfigTrial `json:"trial,omitempty"`
}

// States of a configuration trial.
const (
	ConfigTrialRunning = "running"
	ConfigTrialHeld    = "held" // went wrong; waits for someone to decide
)

// ConfigTrial is a configuration change being tried on a few devices, while
// the others keep the version before it.
type ConfigTrial struct {
	// Devices is how many to try it on; the server picks them (0: one in
	// twenty of those that change, 1 to 10).
	Devices int `json:"devices,omitempty"`
	// DeviceIDs are the devices it is tried on.
	DeviceIDs []string `json:"device_ids,omitempty"`
	// Minutes they must stay well after all applied it (default 15).
	Minutes int `json:"minutes,omitempty"`

	// The rest is set by the server.
	State     string     `json:"state,omitempty"`
	Reason    string     `json:"reason,omitempty"` // why it is held
	StartedAt *time.Time `json:"started_at,omitempty"`
	StartedBy string     `json:"started_by,omitempty"`
	AppliedAt *time.Time `json:"applied_at,omitempty"` // when all of them had applied it
	// Previous is what the other devices keep; none if the profile is new.
	Previous *ConfigProfile `json:"previous,omitempty"`
}

// ConfigProfileVersion is a profile as it was saved at some point.
type ConfigProfileVersion struct {
	ProfileID string    `json:"profile_id"`
	Version   int       `json:"version"`
	SavedBy   string    `json:"saved_by,omitempty"`
	SavedAt   time.Time `json:"saved_at"`
	// Note says what happened: what changed, "restored version 3", "deleted".
	Note string `json:"note,omitempty"`
	// Profile is the saved profile (left out of lists).
	Profile *ConfigProfile `json:"profile,omitempty"`
}

// ConfigProfileDiff compares two versions of a profile.
type ConfigProfileDiff struct {
	From int `json:"from"`
	To   int `json:"to"`
	// Diff is a unified diff of the two versions written out as text.
	Diff string `json:"diff"`
}

// ConfigPreviewRequest asks what saving a profile would change; with an ID,
// what saving it over that profile would, or with Delete, deleting it.
type ConfigPreviewRequest struct {
	Profile ConfigProfile `json:"profile"`
	Delete  bool          `json:"delete,omitempty"`
}

// What a configuration change does on a device.
const (
	ConfigPreviewApply  = "apply"  // gets configuration it doesn't have
	ConfigPreviewChange = "change" // gets different configuration
	ConfigPreviewRemove = "remove" // loses it
	ConfigPreviewError  = "error"  // the profile can't be filled in for it
)

// ConfigPreview is what a change to a configuration profile would do.
type ConfigPreview struct {
	Matched int `json:"matched"` // devices the profile is for
	Apply   int `json:"apply"`
	Change  int `json:"change"`
	Remove  int `json:"remove"`
	Same    int `json:"same"`   // have the profile and see no difference
	Broken  int `json:"broken"` // can't be filled in there
	// WholeFleet: nothing limits which devices it is for.
	WholeFleet bool              `json:"whole_fleet,omitempty"`
	Checks     []PreviewCheck    `json:"checks"`
	Customers  []PreviewCustomer `json:"customers,omitempty"` // devices that change, by customer
	Diff       string            `json:"diff,omitempty"`      // against the saved profile
	Offline    int               `json:"offline"`             // of the devices that change
	// Trial has the devices it would be tried on first, if asked for.
	Trial []ConfigPreviewDevice `json:"trial,omitempty"`
	// Devices that change, at most 2000.
	Devices []ConfigPreviewDevice `json:"devices"`
}

// ConfigPreviewDevice is one device a configuration change touches.
type ConfigPreviewDevice struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Key     string `json:"key"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}

// Drift settings.
const (
	DriftRestore = "restore"
	DriftReport  = "report"
)

// ConfigFile is one file of a files profile.
type ConfigFile struct {
	// Name is the file name inside the target directory (no slashes).
	Name    string `json:"name"`
	Content string `json:"content"`
	// Mode is the octal permission, default "0644".
	Mode string `json:"mode,omitempty"`
	// Template renders Content per device with Go text/template:
	// {{.Device.Name}}, {{.Device.ID}}, {{.Device.Channel}},
	// {{index .Device.Labels "site"}}, {{.Device.Info.Hostname}}.
	Template bool `json:"template,omitempty"`
}

// SystemUpdatePolicy controls Android OS updates (DevicePolicyManager).
type SystemUpdatePolicy struct {
	// Type is automatic (install as soon as available), windowed (install
	// within the daily window), or postpone (hold for up to 30 days).
	Type        string `json:"type"`
	WindowStart string `json:"window_start,omitempty"` // "HH:MM", device local time
	WindowEnd   string `json:"window_end,omitempty"`
}

// AgentSettings override the agent's local configuration. Nil fields keep
// the local value.
type AgentSettings struct {
	MaintenanceWindow *string `json:"maintenance_window,omitempty"`
	AutoUpdate        *bool   `json:"auto_update,omitempty"`
}

// ConfigItem is the rendered configuration for one device and one key.
type ConfigItem struct {
	Key          string              `json:"key"` // kind or kind:target
	Kind         string              `json:"kind"`
	Target       string              `json:"target,omitempty"`
	Hash         string              `json:"hash"`
	ProfileID    string              `json:"profile_id"`
	Files        []ConfigFile        `json:"files,omitempty"`
	Values       map[string]any      `json:"values,omitempty"`
	SystemUpdate *SystemUpdatePolicy `json:"system_update,omitempty"`
	Agent        *AgentSettings      `json:"agent,omitempty"`
}

// ConfigSync is sent in a heartbeat response when the device's applied
// configuration differs from what the server wants.
type ConfigSync struct {
	// Desired maps every key the device should have to its hash. Keys the
	// device has applied but which are missing here should be removed.
	Desired map[string]string `json:"desired"`
	// Items carries the full content of keys whose hash the device lacks.
	Items []ConfigItem `json:"items,omitempty"`
}

// Config apply states.
const (
	ConfigApplied = "applied"
	ConfigFailed  = "failed"
	// ConfigDrifted: applied, then changed on the device (files edited,
	// replaced or deleted there). The message names the files.
	ConfigDrifted = "drifted"
	ConfigPending = "pending" // server-side only: not yet reported
)

// ConfigState is a device's report on one configuration key.
type ConfigState struct {
	Key       string    `json:"key"`
	Hash      string    `json:"hash"`
	Status    string    `json:"status"` // applied | failed | drifted
	Message   string    `json:"message,omitempty"`
	ProfileID string    `json:"profile_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// ConfigDriftItem is one configuration key on one device that doesn't
// match its profile.
type ConfigDriftItem struct {
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name"`
	DeviceStatus string `json:"device_status"` // online | offline
	Key          string `json:"key"`
	ProfileID    string `json:"profile_id,omitempty"`
	ProfileName  string `json:"profile_name,omitempty"`
	// State is drifted (changed on the device), failed (didn't apply),
	// pending (not applied yet) or removing (no longer wanted, still there).
	State   string     `json:"state"`
	Message string     `json:"message,omitempty"`
	Since   *time.Time `json:"since,omitempty"` // when the device last reported on this key
	// Restoring is true when the server is putting drifted files back
	// (the profile's on_drift is restore).
	Restoring bool `json:"restoring,omitempty"`
}

// ConfigDriftReport is the fleet's configuration drift.
type ConfigDriftReport struct {
	Devices   int               `json:"devices"`   // devices with configuration to apply
	Compliant int               `json:"compliant"` // of those, devices with all of it applied
	Counts    map[string]int    `json:"counts"`    // items by state
	Items     []ConfigDriftItem `json:"items"`
}
