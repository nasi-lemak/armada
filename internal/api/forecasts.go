package api

import "time"

// Forecast says a device's measurement is rising steadily toward a limit,
// and when it would reach it at the current rate (predictive maintenance).
type Forecast struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"`
	// Check is the health check or metric, e.g. "disk-space /var".
	Check string `json:"check"`
	Kind  string `json:"kind"` // disk_space, memory, storage, temperature
	Unit  string `json:"unit,omitempty"`
	// What happens at the limit: "disk full", "out of memory",
	// "storage worn out", "too hot".
	What string `json:"what"`
	// Current is the level now, Limit the level the forecast is about, both
	// in Unit (memory: % used). RatePerDay is the rise per day.
	Current    float64 `json:"current"`
	Limit      float64 `json:"limit"`
	RatePerDay float64 `json:"rate_per_day"`
	// Days until the limit; At is that moment.
	Days float64   `json:"days"`
	At   time.Time `json:"at"`
	// BasisDays is how much history the fit used (since the last cleanup
	// or restart).
	BasisDays float64 `json:"basis_days"`
	Severity  string  `json:"severity"` // warning | critical
	Summary   string  `json:"summary"`
}

// Forecasts is the response of GET /api/v1/forecasts and
// GET /api/v1/devices/{id}/forecasts: soonest first.
type Forecasts struct {
	CheckedAt time.Time  `json:"checked_at"`
	Forecasts []Forecast `json:"forecasts"`
}
