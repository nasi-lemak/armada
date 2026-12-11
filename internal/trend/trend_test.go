package trend

import (
	"math"
	"math/rand"
	"testing"
)

var disk = Rule{Limit: 100, Horizon: 30, Critical: 7, MinSpan: 2, MinPoints: 8, MinRate: 0.1, Reset: 5}

// series makes points every 0.25 days from start, value f(t) plus noise.
func series(days float64, f func(t float64) float64, noise float64, seed int64) []Point {
	rng := rand.New(rand.NewSource(seed))
	var out []Point
	for t := 0.0; t <= days+1e-9; t += 0.25 {
		out = append(out, Point{T: t, V: f(t) + noise*(rng.Float64()*2-1)})
	}
	return out
}

func near(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %.3f, want %.3f ± %.3f", what, got, want, tol)
	}
}

func TestSteadyGrowth(t *testing.T) {
	// 60% → 74% over 14 days: 1%/day, so 26 days left at the end.
	pts := series(14, func(t float64) float64 { return 60 + t }, 0, 1)
	f, ok := Fit(pts, disk)
	if !ok {
		t.Fatal("no forecast for a steady rise")
	}
	near(t, "rate", f.Rate, 1, 1e-9)
	near(t, "days", f.Days, 26, 1e-9)
	near(t, "current", f.Current, 74, 1e-9)
	near(t, "basis", f.Basis, 14, 1e-9)
	if f.Critical {
		t.Error("26 days away is not critical")
	}
	// Noise around the same line barely moves it.
	f, ok = Fit(series(14, func(t float64) float64 { return 60 + t }, 1.5, 2), disk)
	if !ok {
		t.Fatal("no forecast for a noisy steady rise")
	}
	near(t, "noisy rate", f.Rate, 1, 0.1)
	near(t, "noisy days", f.Days, 26, 3)
}

func TestCriticalAndHorizon(t *testing.T) {
	f, ok := Fit(series(7, func(t float64) float64 { return 80 + 2*t }, 0, 1), disk) // 94% now, 3 days left
	if !ok || !f.Critical {
		t.Fatalf("3 days left should be critical: %+v %v", f, ok)
	}
	near(t, "days", f.Days, 3, 1e-9)
	if f, ok := Fit(series(14, func(t float64) float64 { return 10 + 0.5*t }, 0, 1), disk); ok {
		t.Errorf("170 days away is beyond the 30-day horizon: %+v", f)
	}
	if f, ok := Fit(series(3, func(t float64) float64 { return 99 + 2*t }, 0, 1), disk); ok {
		t.Errorf("already full: no forecast (the health check reports it): %+v", f)
	}
}

func TestNoTrend(t *testing.T) {
	for name, pts := range map[string][]Point{
		"flat":      series(14, func(float64) float64 { return 70 }, 0, 1),
		"noise":     series(14, func(float64) float64 { return 70 }, 8, 3),
		"falling":   series(14, func(t float64) float64 { return 90 - t }, 0, 1),
		"too slow":  series(14, func(t float64) float64 { return 95 + 0.05*t }, 0, 1),
		"too short": series(1, func(t float64) float64 { return 80 + 5*t }, 0, 1),
		// A daily cycle (a log that rotates every night) is not a trend.
		"cycle": series(14, func(t float64) float64 { return 80 + 6*math.Sin(2*math.Pi*t) }, 0, 1),
	} {
		if f, ok := Fit(pts, disk); ok {
			t.Errorf("%s: unexpected forecast %+v", name, f)
		}
	}
}

func TestResetStartsAgain(t *testing.T) {
	// Fast growth, a cleanup on day 10, then slow growth: the forecast is
	// about the slow growth only.
	pts := series(14, func(t float64) float64 {
		if t < 10 {
			return 50 + 4*t
		}
		return 40 + 0.5*(t-10)
	}, 0, 1)
	f, ok := Fit(pts, disk)
	if ok {
		t.Fatalf("after the cleanup: 4 days at 0.5%%/day, 118 days left, beyond the horizon: %+v", f)
	}
	r := disk
	r.Horizon = 365
	f, ok = Fit(pts, r)
	if !ok {
		t.Fatal("no forecast after the reset")
	}
	near(t, "rate after reset", f.Rate, 0.5, 1e-9)
	near(t, "basis after reset", f.Basis, 4, 1e-9)
	// Without the reset the fast growth before it would dominate.
	r.Reset = 0
	if f2, ok := Fit(pts, r); ok && math.Abs(f2.Rate-0.5) < 0.1 {
		t.Errorf("reset disabled should fit the whole series: %+v", f2)
	}
}

func TestSpikesIgnored(t *testing.T) {
	pts := series(14, func(t float64) float64 { return 60 + t }, 0, 1)
	for _, i := range []int{5, 17, 30, 44} {
		pts[i].V = 99 // a temporary file, quickly removed
	}
	pts[len(pts)-1].V = 99 // even at the very end
	f, ok := Fit(pts, disk)
	if !ok {
		t.Fatal("spikes hid the trend")
	}
	near(t, "rate with spikes", f.Rate, 1, 0.05)
	near(t, "days with spikes", f.Days, 26, 1)
}

func TestStaircase(t *testing.T) {
	// Storage wear reported in whole percent: one step every 5 days.
	wear := Rule{Limit: 100, Horizon: 365, Critical: 30, MinSpan: 7, MinPoints: 7, MinRate: 0.01}
	var pts []Point
	for d := 0.0; d <= 60; d++ {
		pts = append(pts, Point{T: d, V: 80 + math.Floor(d/5)})
	}
	f, ok := Fit(pts, wear)
	if !ok {
		t.Fatal("no forecast for steady wear")
	}
	near(t, "wear rate", f.Rate, 0.2, 0.02)
	near(t, "wear days", f.Days, 40, 6)
}

func TestManyPoints(t *testing.T) {
	// 90 days hourly: the subset of pairs keeps it fast and accurate.
	var pts []Point
	for h := 0; h < 90*24; h++ {
		d := float64(h) / 24
		pts = append(pts, Point{T: d, V: 20 + 0.3*d + math.Sin(float64(h))})
	}
	r := disk
	r.Horizon = 365
	f, ok := Fit(pts, r)
	if !ok {
		t.Fatal("no forecast")
	}
	near(t, "rate", f.Rate, 0.3, 0.01)
}
