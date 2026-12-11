package api

import "time"

// ActionTunnel asks a device's agent to open a remote support tunnel
// (args: the tunnel ID and its target host:port).
const ActionTunnel = "tunnel"

// Tunnel states.
const (
	TunnelWaiting = "waiting" // the device hasn't connected yet
	TunnelOpen    = "open"
	TunnelClosed  = "closed"
)

// Tunnel is a remote support tunnel: TCP connections from an operator's
// machine (armadactl tunnel) to one host:port the device's agent allows in
// its tunnel_targets, relayed through the server. Tunnels end when they
// expire, after 15 minutes without traffic, when closed, or when the
// device or server disconnects; the server keeps none across a restart.
type Tunnel struct {
	ID         string `json:"id"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	// Target is the host:port the agent connects to, e.g. 127.0.0.1:22.
	Target   string `json:"target"`
	Reason   string `json:"reason"`
	OpenedBy string `json:"opened_by"`
	Status   string `json:"status"`
	// Message says why it closed (expired, idle, closed by someone, the
	// device refused or disconnected).
	Message   string     `json:"message,omitempty"`
	ActionID  string     `json:"action_id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	OpenedAt  *time.Time `json:"opened_at,omitempty"`
	ClosedAt  *time.Time `json:"closed_at,omitempty"`
	// Connections is how many are open now; TotalConnections how many
	// there have been.
	Connections      int       `json:"connections"`
	TotalConnections int       `json:"total_connections"`
	BytesToDevice    int64     `json:"bytes_to_device"`
	BytesFromDevice  int64     `json:"bytes_from_device"`
	LastActivityAt   time.Time `json:"last_activity_at"`
}

// CreateTunnelRequest opens a tunnel to a device.
type CreateTunnelRequest struct {
	// Target must be one of the device's tunnel_targets, e.g. 127.0.0.1:22.
	Target string `json:"target"`
	// Reason is recorded in the activity log (required).
	Reason string `json:"reason"`
	// TTLSeconds is how long it may stay open (default 1 hour, at most 8).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}
