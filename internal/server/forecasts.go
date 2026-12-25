package server

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
	"github.com/nasi-lemak/armada/internal/trend"
)

// Predictive maintenance: forecasts of when a device's disk fills, its
// memory runs out, its storage wears out or it gets too hot, from the health
// history the server keeps (hourly summaries). See docs/health.md#trends.

type forecastRule struct {
	kind, unit string
	what       string
	shownUnit  string
	// value reads one bucket: the worst of it for levels that matter at
	// their peak.
	value func(store.TrendPoint) float64
	rule  trend.Rule
	long  bool // fit over forecastLongWindow in days, not forecastWindow
}

const (
	forecastWindow     = 14 * 24 * time.Hour
	forecastBucket     = 6 * time.Hour
	forecastLongWindow = 90 * 24 * time.Hour
	forecastLongBucket = 24 * time.Hour
	// forecastMaxAge: the fleet's forecasts are worked out again when older
	// (the history they read is rolled up hourly).
	forecastMaxAge = 30 * time.Minute
)

var forecastRules = []forecastRule{
	{kind: "disk_space", unit: "%", what: "disk full", shownUnit: "%",
		value: func(p store.TrendPoint) float64 { return p.Max },
		rule:  trend.Rule{Limit: 100, Horizon: 30, Critical: 7, MinSpan: 2, MinPoints: 8, MinRate: 0.1, Reset: 5}},
	// Linux and Android report memory available; the worst of each bucket
	// is its lowest. A restart frees memory and starts the series again.
	{kind: "memory", unit: "% available", what: "out of memory", shownUnit: "% used",
		value: func(p store.TrendPoint) float64 { return 100 - p.Min },
		rule:  trend.Rule{Limit: 100, Horizon: 14, Critical: 3, MinSpan: 3, MinPoints: 12, MinRate: 0.5, Reset: 10}},
	{kind: "memory", unit: "%", what: "out of memory", shownUnit: "% used",
		value: func(p store.TrendPoint) float64 { return p.Max },
		rule:  trend.Rule{Limit: 100, Horizon: 14, Critical: 3, MinSpan: 3, MinPoints: 12, MinRate: 0.5, Reset: 10}},
	// SSD, NVMe and eMMC wear: slow, so a longer window in daily steps.
	{kind: "storage", unit: "% life used", what: "storage worn out", shownUnit: "% life used", long: true,
		value: func(p store.TrendPoint) float64 { return p.Max },
		rule:  trend.Rule{Limit: 100, Horizon: 365, Critical: 30, MinSpan: 14, MinPoints: 7, MinRate: 0.01}},
	// 90 °C is the agent's default critical temperature.
	{kind: "temperature", unit: "°C", what: "too hot", shownUnit: "°C",
		value: func(p store.TrendPoint) float64 { return p.Avg },
		rule:  trend.Rule{Limit: 90, Horizon: 30, Critical: 7, MinSpan: 3, MinPoints: 12, MinRate: 0.2}},
}

func forecastRuleFor(kind, unit string) *forecastRule {
	for i := range forecastRules {
		if forecastRules[i].kind == kind && forecastRules[i].unit == unit {
			return &forecastRules[i]
		}
	}
	return nil
}

// forecastKinds lists the check kinds forecasts read, for the short or
// long window.
func forecastKinds(long bool) []string {
	var out []string
	for _, r := range forecastRules {
		if r.long == long && !containsStr(out, r.kind) {
			out = append(out, r.kind)
		}
	}
	return out
}

// computeForecasts works out forecasts for one device, or the whole fleet
// when deviceID is "", keyed by device.
func (s *Server) computeForecasts(ctx context.Context, deviceID string, now time.Time) (map[string][]api.Forecast, error) {
	out := map[string][]api.Forecast{}
	for _, long := range []bool{false, true} {
		window, bucket := forecastWindow, forecastBucket
		if long {
			window, bucket = forecastLongWindow, forecastLongBucket
		}
		err := s.store.TrendHistory(ctx, forecastKinds(long), deviceID, now.Add(-window), bucket, func(ts *store.TrendSeries) error {
			if f, ok := forecastSeries(ts, now); ok {
				out[ts.DeviceID] = append(out[ts.DeviceID], f)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// forecastSeries fits one series.
func forecastSeries(ts *store.TrendSeries, now time.Time) (api.Forecast, bool) {
	fr := forecastRuleFor(ts.Kind, ts.Unit)
	if fr == nil {
		return api.Forecast{}, false
	}
	pts := make([]trend.Point, 0, len(ts.Points))
	for _, p := range ts.Points {
		v := fr.value(p)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		pts = append(pts, trend.Point{T: now.Sub(p.At).Hours() / -24, V: v})
	}
	fit, ok := trend.Fit(pts, fr.rule)
	if !ok {
		return api.Forecast{}, false
	}
	// The fit measures days from the last bucket; the bucket may have
	// started a while ago.
	last := ts.Points[len(ts.Points)-1].At
	at := last.Add(time.Duration(fit.Days * 24 * float64(time.Hour)))
	if at.Before(now) {
		at = now
	}
	days := at.Sub(now).Hours() / 24
	f := api.Forecast{DeviceID: ts.DeviceID, Check: ts.Name, Kind: ts.Kind, Unit: fr.shownUnit, What: fr.what,
		Current: round2(fit.Current), Limit: fr.rule.Limit, RatePerDay: round2(fit.Rate), Days: math.Round(days*10) / 10,
		At: at.UTC().Truncate(time.Hour), BasisDays: math.Round(fit.Basis*10) / 10, Severity: api.HealthWarning}
	// From the days as shown (and as alert rules compare them): 7.04 days
	// is "7.0", which a rule for "within 7 days" fires on, and must be as
	// critical as the threshold of 7 says.
	if f.Days <= fr.rule.Critical {
		f.Severity = api.HealthCritical
	}
	f.Summary = fmt.Sprintf("%s: %s within %s at the current rate (%s now, rising %s a day over %s)",
		ts.Name, fr.what, forecastWhen(days), forecastValue(f.Current, fr.shownUnit), forecastValue(f.RatePerDay, unitOnly(fr.shownUnit)),
		forecastWhen(fit.Basis))
	return f, true
}

func unitOnly(u string) string {
	if len(u) > 0 && u[0] == '%' {
		return "%"
	}
	return u
}

func forecastValue(v float64, unit string) string {
	s := fmt.Sprintf("%.1f", v)
	if math.Abs(v) < 0.1 {
		s = fmt.Sprintf("%.2f", v)
	}
	if unit == "" {
		return s
	}
	if unit[0] == '%' {
		return s + unit
	}
	return s + " " + unit
}

func forecastWhen(days float64) string {
	switch {
	case days < 1:
		return "a day"
	case days < 1.5:
		return "1 day"
	default:
		return fmt.Sprintf("%.0f days", math.Round(days))
	}
}

// forecastCache holds the fleet's forecasts for forecastMaxAge.
type forecastCache struct {
	mu       sync.Mutex
	at       time.Time
	byDevice map[string][]api.Forecast
}

// fleetForecasts returns every device's forecasts, worked out again when
// the last ones are older than forecastMaxAge.
func (s *Server) fleetForecasts(ctx context.Context) (map[string][]api.Forecast, time.Time, error) {
	c := &s.forecasts
	c.mu.Lock()
	defer c.mu.Unlock()
	now := s.now()
	if c.byDevice != nil && now.Sub(c.at) < forecastMaxAge && !now.Before(c.at) {
		return c.byDevice, c.at, nil
	}
	m, err := s.computeForecasts(ctx, "", now)
	if err != nil {
		return nil, time.Time{}, err
	}
	c.byDevice, c.at = m, now
	return m, now, nil
}

func sortForecasts(list []api.Forecast) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Days != list[j].Days {
			return list[i].Days < list[j].Days
		}
		if list[i].DeviceName != list[j].DeviceName {
			return list[i].DeviceName < list[j].DeviceName
		}
		return list[i].Check < list[j].Check
	})
}

// handleForecasts lists the forecasts for the devices in view, soonest
// first.
func (s *Server) handleForecasts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	byDevice, at, err := s.fleetForecasts(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := api.Forecasts{CheckedAt: at, Forecasts: []api.Forecast{}}
	for _, d := range devs {
		fs := byDevice[d.ID]
		if len(fs) == 0 || d.Lifecycle == api.LifecycleRetired || !p.inView(d) {
			continue
		}
		for _, f := range fs {
			f.DeviceName = d.Name
			out.Forecasts = append(out.Forecasts, f)
		}
	}
	sortForecasts(out.Forecasts)
	writeJSON(w, http.StatusOK, out)
}

// handleDeviceForecasts works out one device's forecasts now.
func (s *Server) handleDeviceForecasts(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	now := s.now()
	m, err := s.computeForecasts(r.Context(), d.ID, now)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := api.Forecasts{CheckedAt: now, Forecasts: []api.Forecast{}}
	for _, f := range m[d.ID] {
		f.DeviceName = d.Name
		out.Forecasts = append(out.Forecasts, f)
	}
	sortForecasts(out.Forecasts)
	writeJSON(w, http.StatusOK, out)
}
