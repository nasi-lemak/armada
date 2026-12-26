package api

import (
	"time"
)

// FleetSummary powers the dashboard overview.
type FleetSummary struct {
	Devices int `json:"devices"`
	Online  int `json:"online"`
	Offline int `json:"offline"`
	// Unknown devices haven't checked in since the server itself was away.
	Unknown           int `json:"unknown,omitempty"`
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
	// Kind: identity, alerts, health, offline, certificates, forecast, deployment_paused,
	// deployment_blocked, config_trial, approval, freeze, notifications, backup.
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
	// Since is when it started, when that is known.
	Since *time.Time `json:"since,omitempty"`
	// RunbookURL says what to do about it, for an incident.
	RunbookURL string `json:"runbook_url,omitempty"`
}

// CustomerImpact counts one customer's devices with a problem. Customer ""
// is devices without the customer label.
type CustomerImpact struct {
	Customer       string `json:"customer"`
	Devices        int    `json:"devices"` // active devices
	Offline        int    `json:"offline"`
	Unknown        int    `json:"unknown,omitempty"` // not heard from since the server was away
	HealthCritical int    `json:"health_critical"`
	Alerts         int    `json:"alerts"` // firing alerts on its devices
	Identity       int    `json:"identity"`
}
