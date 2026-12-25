package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// SoftwareInventory is the list of OS packages installed on a device, as
// the agent reads it from the package manager's database. The agent sends
// it only when it changed (see HeartbeatRequest.SoftwareHash).
type SoftwareInventory struct {
	// Ecosystem names the distribution release the way vulnerability
	// databases do (OSV): "Debian:12", "Ubuntu:24.04", "Alpine:v3.19",
	// "AlmaLinux:9", "Rocky Linux:9". Empty if the agent can't tell.
	Ecosystem string `json:"ecosystem"`
	// Format is the package format: dpkg, apk or rpm.
	Format string `json:"format"`
	// OS is the distribution's own name for itself ("Ubuntu 24.04.1 LTS").
	OS       string      `json:"os,omitempty"`
	Packages []OSPackage `json:"packages"`
}

// OSPackage is one installed package.
type OSPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Source is the source package it was built from, when that differs
	// from Name (Debian, Ubuntu: the Source field; Alpine: the origin;
	// rpm: the source RPM's name). Vulnerability records name source
	// packages.
	Source string `json:"source,omitempty"`
	// SourceVersion is the source package's version when it differs from
	// Version (a Debian binary rebuild, "1.2-3+b1" from source "1.2-3").
	SourceVersion string `json:"source_version,omitempty"`
	Arch          string `json:"arch,omitempty"`
}

// MaxSoftwarePackages bounds one inventory.
const MaxSoftwarePackages = 20000

// Normalize sorts the packages (a total order) so equal inventories hash
// the same.
func (s *SoftwareInventory) Normalize() {
	sort.Slice(s.Packages, func(i, j int) bool {
		a, b := s.Packages[i], s.Packages[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.SourceVersion < b.SourceVersion
	})
}

// Hash identifies an inventory's contents: the agent and the server
// compute it the same way, so the agent knows when to send the list.
func (s *SoftwareInventory) Hash() string {
	c := *s
	c.Packages = append([]OSPackage(nil), s.Packages...)
	c.Normalize()
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// DeviceSoftware is a device's inventory as the server holds it.
type DeviceSoftware struct {
	DeviceID  string    `json:"device_id"`
	Hash      string    `json:"hash"`
	UpdatedAt time.Time `json:"updated_at"`
	SoftwareInventory
}

// ---- vulnerabilities ----

// VulnFinding is one vulnerability affecting one installed package.
type VulnFinding struct {
	ID        string   `json:"id"` // the OSV record, e.g. DEBIAN-CVE-2024-6387, USN-6859-1, ALSA-2024:4312
	Aliases   []string `json:"aliases,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Severity  string   `json:"severity"` // critical, high, medium, low, unknown
	Score     float64  `json:"score,omitempty"`
	Package   string   `json:"package"`   // the package as the record names it (Debian: the source package)
	Installed string   `json:"installed"` // the version on the device
	// Fixed is the first version that fixes it; empty if no fix is published.
	Fixed string `json:"fixed,omitempty"`
}

// DeviceVulns is the vulnerability report for one device.
type DeviceVulns struct {
	DeviceID  string        `json:"device_id"`
	Ecosystem string        `json:"ecosystem,omitempty"`
	Packages  int           `json:"packages"`
	ScannedAt *time.Time    `json:"scanned_at,omitempty"` // when the inventory was last received
	Covered   bool          `json:"covered"`              // the imported database has records for this ecosystem
	Note      string        `json:"note,omitempty"`       // why there is no report, if there isn't
	Findings  []VulnFinding `json:"findings"`
}

// FleetVuln is one vulnerability across the devices the caller can see.
type FleetVuln struct {
	VulnFinding
	Devices    int      `json:"devices"`
	DeviceIDs  []string `json:"device_ids,omitempty"` // up to 50
	Ecosystems []string `json:"ecosystems"`
}

// FleetVulns summarises vulnerabilities across devices.
type FleetVulns struct {
	Devices         int            `json:"devices"`          // devices with an inventory
	DevicesAffected int            `json:"devices_affected"` // with at least one finding
	BySeverity      map[string]int `json:"by_severity"`      // findings per severity (distinct records)
	Fixable         int            `json:"fixable"`          // distinct records with a fix published
	Database        VulnDBStatus   `json:"database"`
	Vulns           []FleetVuln    `json:"vulns"`
	Uncovered       []string       `json:"uncovered,omitempty"` // ecosystems devices run that the database has no records for
}

// VulnDBStatus describes the imported vulnerability database.
type VulnDBStatus struct {
	Records    int            `json:"records"`
	Ecosystems map[string]int `json:"ecosystems"` // records per ecosystem
	ImportedAt *time.Time     `json:"imported_at,omitempty"`
	Imports    []VulnImport   `json:"imports,omitempty"`
	// CurrentAt is when the data was last known to be up to date: with
	// automatic updates, the last successful check of the distribution
	// checked longest ago (nil until every one was); otherwise the last
	// import, or such a check if it was later.
	CurrentAt *time.Time `json:"current_at,omitempty"`
	// Updates describes automatic updates (accounts limited to some
	// devices only see whether they are on).
	Updates VulnUpdates `json:"updates"`
}

// VulnUpdates is how automatic updates of the vulnerability data stand.
type VulnUpdates struct {
	Enabled    bool             `json:"enabled"`
	Source     string           `json:"source,omitempty"`
	EveryHours float64          `json:"every_hours,omitempty"`
	Running    bool             `json:"running,omitempty"`
	Feeds      []VulnFeedStatus `json:"feeds,omitempty"`
}

// VulnFeedStatus is one distribution's data, among those devices run.
type VulnFeedStatus struct {
	Name     string     `json:"name"` // as osv.dev names it: Debian, Ubuntu, Rocky Linux, ...
	TriedAt  *time.Time `json:"tried_at,omitempty"`
	OKAt     *time.Time `json:"ok_at,omitempty"`     // last successful check, whether or not anything had changed
	Error    string     `json:"error,omitempty"`     // why the last check failed, if it did
	NewestAt *time.Time `json:"newest_at,omitempty"` // the newest change seen
}

// VulnImport records one import of OSV data.
type VulnImport struct {
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	File     string    `json:"file"`
	Records  int       `json:"records"`   // records for supported ecosystems in the file
	Added    int       `json:"added"`     // new
	Updated  int       `json:"updated"`   // newer than the copy held
	Skipped  int       `json:"skipped"`   // records for ecosystems Armada doesn't match
	Withdraw int       `json:"withdrawn"` // withdrawn records removed
}
