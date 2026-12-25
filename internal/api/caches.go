package api

import "time"

// ArtifactCache is a site cache: an agent that keeps release files for the
// devices near it, so each file crosses the site's internet link once.
// Devices try it first and fall back to the server; they check every file
// against the release's size, SHA-256 and signature as always, so a cache
// can delay an update but not change one.
type ArtifactCache struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"`
	// URL is where devices reach the cache, e.g. http://10.0.4.2:8089.
	URL string `json:"url"`
	// Serves selects the devices that use it, by labels (all must match).
	// A cache on a customer's device serves only that customer's devices.
	Serves    map[string]string `json:"serves"`
	CreatedAt time.Time         `json:"created_at"`
	CreatedBy string            `json:"created_by,omitempty"`
	// Report is what the cache said in its last check-in.
	Report   *CacheReport `json:"report,omitempty"`
	ReportAt *time.Time   `json:"report_at,omitempty"`
	// Devices is how many devices it serves now; Online whether the cache
	// device is.
	Devices int  `json:"devices"`
	Online  bool `json:"online"`
}

// ArtifactCacheRequest registers a site cache.
type ArtifactCacheRequest struct {
	Name     string            `json:"name"`
	DeviceID string            `json:"device_id"`
	URL      string            `json:"url"`
	Serves   map[string]string `json:"serves"`
}

// CacheReport is a site cache's state, sent with its agent's check-ins.
type CacheReport struct {
	Listen   string `json:"listen,omitempty"`
	Files    int    `json:"files"`
	Bytes    int64  `json:"bytes"`
	MaxBytes int64  `json:"max_bytes"`
	// Hits counts files served from the cache, Fills files fetched from the
	// server, Errors failed fetches (since the agent started).
	Hits        int64  `json:"hits"`
	Fills       int64  `json:"fills"`
	Errors      int64  `json:"errors"`
	BytesServed int64  `json:"bytes_served"`
	LastError   string `json:"last_error,omitempty"`
}
