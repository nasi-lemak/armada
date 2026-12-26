package api

import (
	"slices"
	"strings"
	"time"
)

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
	// Checks are findings worth a look before starting it, most serious
	// first: facts about the devices, the release and the strategy.
	Checks []PreviewCheck `json:"checks"`
	// Customers says how many devices of each customer get it now or later,
	// most first ("" is no customer). Empty without a customer label.
	Customers []PreviewCustomer `json:"customers,omitempty"`
	// WholeFleet: nothing limits which devices it targets.
	WholeFleet bool `json:"whole_fleet,omitempty"`
	// Devices lists the matched devices (at most 2000), updates first.
	Devices []PreviewDevice `json:"devices"`
}

// PreviewCheck is one finding of a rollout's preview.
type PreviewCheck struct {
	Severity string `json:"severity"` // critical, warning or info
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	// Count devices are concerned (0: the rollout as a whole); DeviceNames
	// has the first 20.
	Count       int      `json:"count,omitempty"`
	DeviceNames []string `json:"device_names,omitempty"`
}

// PreviewCustomer counts one customer's devices in a preview.
type PreviewCustomer struct {
	Customer string `json:"customer"`
	Devices  int    `json:"devices"`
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
