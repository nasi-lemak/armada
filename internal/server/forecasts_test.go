package server

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// A device whose disk fills 2% a day: ten days of real check-ins go into
// history, and the forecast, the attention list and a forecast alert all
// say it will be full in about five days. Flat memory and temperature give
// no forecast; a cleanup ends it.
func TestForecastsFromHistory(t *testing.T) {
	e := setupAlerts(t) // kiosk-07, site=sg, linux, controllable clock
	start := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	e.clock = start
	// Only forecasts are asked of this rule; within 7 days, any kind.
	e.rule(t, api.AlertRule{Name: "Predicted to fail", Condition: api.ConditionForecast, NotifyResolved: true})
	// A rule for temperature only never fires here.
	e.rule(t, api.AlertRule{Name: "Too hot soon", Condition: api.ConditionForecast, CheckKinds: []string{"temperature"}, WithinDays: 30})

	beat := func(disk, memAvail, temp float64) {
		t.Helper()
		e.heartbeat(t, []api.CheckResult{
			{Name: "disk-space /", Kind: "disk_space", Unit: "%", Value: &disk, Status: api.HealthOK},
			{Name: "memory", Kind: "memory", Unit: "% available", Value: &memAvail, Status: api.HealthOK},
			{Name: "temperature cpu-thermal", Kind: "temperature", Unit: "°C", Value: &temp, Status: api.HealthOK},
		})
		e.tick(t)
	}
	wobble := func(i int, amp float64) float64 { return amp * math.Sin(float64(i)*1.7) }
	i := 0
	for ; e.clock.Before(start.Add(10 * 24 * time.Hour)); e.clock = e.clock.Add(2 * time.Hour) {
		d := e.clock.Sub(start).Hours() / 24
		beat(70+2*d+wobble(i, 0.4), 60+wobble(i, 4), 55+wobble(i, 3))
		i++
	}
	// The rolled-up history reaches the last full hour; one more tick an
	// hour on rolls up the last readings.
	e.clock = e.clock.Add(time.Hour)
	e.tick(t)

	var fc api.Forecasts
	if code := call(t, e.ts, admin, "GET", "/api/v1/forecasts", nil, &fc); code != 200 {
		t.Fatalf("forecasts: %d", code)
	}
	if len(fc.Forecasts) != 1 {
		t.Fatalf("want only the disk forecast, got %+v", fc.Forecasts)
	}
	f := fc.Forecasts[0]
	// 90% after ten days at 2%/day: full about five days after the last
	// reading.
	if f.DeviceID != e.devID || f.DeviceName != "kiosk-07" || f.Check != "disk-space /" || f.Kind != "disk_space" || f.What != "disk full" ||
		f.Severity != api.HealthCritical || f.Limit != 100 || math.Abs(f.RatePerDay-2) > 0.15 || math.Abs(f.Days-5) > 0.8 ||
		f.BasisDays < 9 || math.Abs(f.Current-90) > 1.5 {
		t.Fatalf("disk forecast: %+v", f)
	}
	if !strings.Contains(f.Summary, "disk full within 5 days") || !strings.Contains(f.Summary, "rising 2.0% a day") {
		t.Errorf("summary: %q", f.Summary)
	}
	if want := e.clock.Add(time.Duration(f.Days * 24 * float64(time.Hour))); f.At.Sub(want).Abs() > 2*time.Hour {
		t.Errorf("at %s, want about %s", f.At, want)
	}

	// The device's own list says the same.
	var df api.Forecasts
	call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID+"/forecasts", nil, &df)
	if len(df.Forecasts) != 1 || df.Forecasts[0].Check != "disk-space /" || math.Abs(df.Forecasts[0].Days-f.Days) > 0.2 {
		t.Errorf("device forecasts: %+v", df.Forecasts)
	}

	// The alert fires once, critical, with the forecast in its summary.
	n := notification(t, next(t, e.hook))
	if n.Status != api.AlertFiring || n.Severity != api.HealthCritical || n.Rule != "Predicted to fail" ||
		!strings.Contains(n.Summary, "kiosk-07: disk-space /: disk full within") {
		t.Fatalf("alert: %+v", n)
	}
	none(t, e.hook)

	// What needs attention lists it, pointing at the device.
	var a api.Attention
	call(t, e.ts, admin, "GET", "/api/v1/attention", nil, &a)
	var item *api.AttentionItem
	for i := range a.Items {
		if a.Items[i].Kind == "forecast" {
			item = &a.Items[i]
		}
	}
	if item == nil || item.Count != 1 || item.Link != "#/devices/"+e.devID || !strings.Contains(item.Title, "disk full") ||
		!strings.Contains(item.Detail, "kiosk-07") {
		t.Fatalf("attention: %+v", a.Items)
	}

	// Client accounts only see forecasts for their own devices.
	for _, c := range []struct {
		email, site string
		want        int
	}{{"ops@sg.example", "sg", 1}, {"ops@my.example", "my", 0}} {
		call(t, e.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: c.email, Password: "forecast-pass-1",
			Grants: []api.Grant{{Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"site": c.site}}}}}, nil)
		var lr api.LoginResponse
		call(t, e.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: c.email, Password: "forecast-pass-1"}, &lr)
		var got api.Forecasts
		if code := call(t, e.ts, lr.Token, "GET", "/api/v1/forecasts", nil, &got); code != 200 || len(got.Forecasts) != c.want {
			t.Errorf("%s: %d %+v", c.email, code, got.Forecasts)
		}
		code := call(t, e.ts, lr.Token, "GET", "/api/v1/devices/"+e.devID+"/forecasts", nil, nil)
		if (c.want == 1) != (code == 200) {
			t.Errorf("%s device forecasts: %d", c.email, code)
		}
	}

	// A cleanup: the disk drops to 40% and stays. The forecast starts again
	// from the drop, with too little history for a new one, and the alert
	// resolves.
	for k := 0; k < 6; k++ {
		e.clock = e.clock.Add(2 * time.Hour)
		beat(40+wobble(i, 0.4), 60+wobble(i, 4), 55+wobble(i, 3))
		i++
	}
	e.clock = e.clock.Add(time.Hour)
	e.tick(t)
	if n := notification(t, next(t, e.hook)); n.Status != api.AlertResolved {
		t.Fatalf("resolve after the cleanup: %+v", n)
	}
	call(t, e.ts, admin, "GET", "/api/v1/forecasts", nil, &fc)
	if len(fc.Forecasts) != 0 {
		t.Errorf("forecast after the cleanup: %+v", fc.Forecasts)
	}
	raw, _ := json.Marshal(fc)
	if !strings.Contains(string(raw), `"forecasts":[]`) {
		t.Errorf("an empty list, not null: %s", raw)
	}
}

// A memory leak (available memory falling steadily, a restart resetting it)
// and storage wear are forecast from the same history.
func TestForecastLeakAndWear(t *testing.T) {
	e := setupAlerts(t)
	start := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Hour)
	e.clock = start
	i := 0
	for ; e.clock.Before(start.Add(30 * 24 * time.Hour)); e.clock = e.clock.Add(3 * time.Hour) {
		d := e.clock.Sub(start).Hours() / 24
		// Restarted on day 25, leaking 3% a day since; before that it leaked
		// faster. Wear rises 1% every 4 days from 83%.
		mem := 90 - 6*d
		if d >= 25 {
			mem = 80 - 3*(d-25)
		}
		mem = math.Max(mem, 5) + math.Sin(float64(i))
		wear := 83 + math.Floor(d/4)
		e.heartbeat(t, []api.CheckResult{
			{Name: "memory", Kind: "memory", Unit: "% available", Value: &mem, Status: api.HealthOK},
			{Name: "storage /dev/nvme0n1", Kind: "storage", Unit: "% life used", Value: &wear, Status: api.HealthOK},
		})
		e.tick(t)
		i++
	}
	e.clock = e.clock.Add(time.Hour)
	e.tick(t)
	var fc api.Forecasts
	call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID+"/forecasts", nil, &fc)
	by := map[string]api.Forecast{}
	for _, f := range fc.Forecasts {
		by[f.Kind] = f
	}
	// Memory: 5 days since the restart at 3%/day, about 65% available (35%
	// used) now: out of memory in about 21 days, beyond the 14-day horizon.
	// The faster leak before the restart doesn't count.
	if f, ok := by["memory"]; ok {
		t.Errorf("memory forecast should be beyond the horizon after the restart: %+v", f)
	}
	// Wear: 90% used, 0.25%/day: worn out in 38 to 39 days, depending on the
	// hour this runs. That is a warning; 30 days or less would be critical.
	w, ok := by["storage"]
	if !ok || w.What != "storage worn out" || w.Unit != "% life used" || w.Severity != api.HealthWarning ||
		math.Abs(w.RatePerDay-0.25) > 0.05 || math.Abs(w.Days-38.5) > 2 || w.BasisDays < 25 {
		t.Fatalf("wear forecast: %+v (all: %+v)", w, fc.Forecasts)
	}

	// Ten more days of the new leak: 35% available, 65% used, rising 3%/day:
	// out of memory in about 12 days.
	for end := e.clock.Add(10 * 24 * time.Hour); e.clock.Before(end); e.clock = e.clock.Add(3 * time.Hour) {
		d := e.clock.Sub(start).Hours() / 24
		mem := 80 - 3*(d-25) + math.Sin(float64(i))
		wear := 83 + math.Floor(d/4)
		e.heartbeat(t, []api.CheckResult{
			{Name: "memory", Kind: "memory", Unit: "% available", Value: &mem, Status: api.HealthOK},
			{Name: "storage /dev/nvme0n1", Kind: "storage", Unit: "% life used", Value: &wear, Status: api.HealthOK},
		})
		e.tick(t)
		i++
	}
	e.clock = e.clock.Add(time.Hour)
	e.tick(t)
	call(t, e.ts, admin, "GET", "/api/v1/devices/"+e.devID+"/forecasts", nil, &fc)
	by = map[string]api.Forecast{}
	for _, f := range fc.Forecasts {
		by[f.Kind] = f
	}
	m, ok := by["memory"]
	if !ok || m.What != "out of memory" || m.Unit != "% used" || math.Abs(m.RatePerDay-3) > 0.3 || math.Abs(m.Days-12) > 2 ||
		m.BasisDays > 15.5 || m.Severity != api.HealthWarning {
		t.Fatalf("memory forecast: %+v", m)
	}
	// Soonest first.
	if fc.Forecasts[0].Kind != "memory" {
		t.Errorf("order: %+v", fc.Forecasts)
	}
}

// The severity follows the days as shown: a forecast that reads "7.0 days"
// with a critical threshold of 7 is critical, however its unrounded days
// fall. (Severity came from the unrounded days, so a rule for "within 7
// days" fired at warning when they landed between 7.00 and 7.05.)
func TestForecastSeverityMatchesShownDays(t *testing.T) {
	now := time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)
	rule := forecastRuleFor("disk_space", "%")
	checked, nearLimit := 0, 0
	for i := 0; i < 4000; i++ {
		// Disk use rising steadily over ten days, ending at 80-90%.
		rate := 1 + float64(i%97)/40 // %/day
		end := 80 + float64(i%101)/10
		lag := time.Duration(i%360) * time.Minute // the last bucket's age
		ts := &store.TrendSeries{DeviceID: "d", Name: "disk /", Kind: "disk_space", Unit: "%"}
		for h := 240; h >= 0; h -= 6 {
			v := end - rate*float64(h)/24
			ts.Points = append(ts.Points, store.TrendPoint{At: now.Add(-time.Duration(h)*time.Hour - lag), Min: v, Avg: v, Max: v})
		}
		f, ok := forecastSeries(ts, now)
		if !ok {
			continue
		}
		checked++
		if math.Abs(f.Days-rule.rule.Critical) <= 0.1 {
			nearLimit++
		}
		if want := f.Days <= rule.rule.Critical; want != (f.Severity == api.HealthCritical) {
			t.Fatalf("%.1f days (threshold %.0f) is %s", f.Days, rule.rule.Critical, f.Severity)
		}
	}
	if checked < 3000 || nearLimit == 0 {
		t.Fatalf("only %d forecasts, %d near the threshold: the test doesn't cover the boundary", checked, nearLimit)
	}
}
