package api

import (
	"time"
)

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
	// Services is the servicing done in the period, oldest first.
	Services []ReportServicing `json:"services"`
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
	ServicesDone             int            `json:"services_done"`
	ServicesOverdue          int            `json:"services_overdue"` // when the report was made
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
	MaintenanceMinutes *int   `json:"maintenance_minutes,omitempty"`
	Alerts             int    `json:"alerts"`
	UpdatesSucceeded   int    `json:"updates_succeeded"`
	UpdatesFailed      int    `json:"updates_failed"`
	Health             string `json:"health"`
	// Status is whether it is online now; Health is from before it went.
	Status     string            `json:"status,omitempty"`
	Packages   map[string]string `json:"packages"`
	LastSeenAt time.Time         `json:"last_seen_at"`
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

// ReportServicing is servicing done on a device in the period.
type ReportServicing struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Title      string `json:"title"`
	Date       string `json:"date"`
	DoneBy     string `json:"done_by,omitempty"`
	Note       string `json:"note,omitempty"`
	// Problems are the checklist items that found a problem, with notes.
	Problems []string `json:"problems,omitempty"`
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
