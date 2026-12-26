package api

import "time"

// IncidentDetail is one incident for the person looking into it: its
// alerts (also those already resolved), what its devices have in common,
// what changed on them beforehand and what people wrote down.
type IncidentDetail struct {
	Incident
	// Alerts are its alerts, firing ones first, at most 500.
	AlertList []*Alert `json:"alert_list"`
	// Affected are the devices it is about, at most 500. For failed updates
	// these are every device of the rollout whose update failed.
	Affected []IncidentDevice `json:"affected"`
	// DeploymentID is the rollout it is about, if any (staff only).
	DeploymentID string `json:"deployment_id,omitempty"`
	// Firing is how many of its alerts still fire; ResolvedAt is when the
	// last one ended, once none does.
	Firing     int        `json:"firing"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	// Common is what sets the affected devices apart from the rest of the
	// fleet, most telling first. It says what is the case, not why.
	Common []CommonTrait `json:"common"`
	// Compared is how many other devices they were compared with.
	Compared int `json:"compared"`
	// Before is what happened to the affected devices, or was changed for
	// the fleet, from ChangesFrom until the incident started, latest first.
	Before      []IncidentChange `json:"before"`
	ChangesFrom time.Time        `json:"changes_from"`
	Notes       []IncidentNote   `json:"notes"`
	// CanShare says notes by the caller can be shared with customers
	// (fleet-wide accounts).
	CanShare bool `json:"can_share"`
}

// IncidentDevice is a device an incident is about.
type IncidentDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Recovered says none of its alerts in the incident fires any more.
	Recovered bool `json:"recovered,omitempty"`
}

// CommonTrait is something most affected devices share and most others don't.
type CommonTrait struct {
	// Kind: label, platform, model, package or channel.
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Value string `json:"value"`
	// Affected of the incident's devices have it, and Others of the others.
	Affected int `json:"affected"`
	Others   int `json:"others"`
}

// IncidentChange is something that happened before an incident.
type IncidentChange struct {
	Time  time.Time `json:"time"`
	Type  string    `json:"type"`
	Title string    `json:"title"`
	// Devices is how many of the affected devices it happened to; 0 for a
	// fleet-wide change.
	Devices      int    `json:"devices"`
	Actor        string `json:"actor,omitempty"`
	DeploymentID string `json:"deployment_id,omitempty"`
}

// IncidentNote is what someone found or did while looking into an incident.
type IncidentNote struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Author string    `json:"author"`
	Text   string    `json:"text"`
	// Shared notes by fleet-wide staff are also shown to the customer's
	// accounts; other staff notes stay internal. Notes by customer accounts
	// are always shared.
	Shared bool `json:"shared"`
}

// IncidentNoteRequest adds a note.
type IncidentNoteRequest struct {
	Text   string `json:"text"`
	Shared bool   `json:"shared,omitempty"`
}
