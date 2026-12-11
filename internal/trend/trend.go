// Package trend forecasts when a slowly changing measurement (disk use,
// storage wear, memory, temperature) will reach a limit, from the history
// the server already keeps.
//
// The fit is deliberately robust and conservative: Theil–Sen (the median of
// the slopes between every pair of points) ignores occasional spikes, and a
// forecast is only made when the rise over the window clearly exceeds the
// noise around the line. A sudden fall (a cleanup, a restart) starts the
// series afresh, so a forecast describes the current behaviour.
package trend

import (
	"math"
	"sort"
)

// Point is one measurement: T in days (any origin), V in the series' unit.
type Point struct{ T, V float64 }

// Rule describes how to read one kind of series.
type Rule struct {
	// Limit is the value the forecast is about (100 for "% used").
	Limit float64
	// Horizon: forecasts further away than this many days are dropped.
	Horizon float64
	// Critical: forecasts within this many days are critical, others warnings.
	Critical float64
	// MinSpan is how many days of data (after the last reset) are needed.
	MinSpan float64
	// MinPoints is how many points are needed after the last reset.
	MinPoints int
	// MinRate is the smallest rise per day worth reporting.
	MinRate float64
	// Reset: a fall of at least this much between two points starts the
	// series again (0: never).
	Reset float64
}

// Forecast is a fitted trend that reaches the rule's limit.
type Forecast struct {
	Current  float64 // the latest value
	Rate     float64 // rise per day
	Days     float64 // days from the latest point until the limit
	Basis    float64 // days of data the fit used
	Points   int
	Critical bool
}

// Fit returns a forecast when pts (sorted by T) rise steadily toward the
// rule's limit and would reach it within the horizon.
func Fit(pts []Point, r Rule) (Forecast, bool) {
	pts = sinceReset(pts, r.Reset)
	n := len(pts)
	if n < max(r.MinPoints, 3) {
		return Forecast{}, false
	}
	span := pts[n-1].T - pts[0].T
	if span < r.MinSpan || span <= 0 {
		return Forecast{}, false
	}
	slope := theilSen(pts)
	if slope < r.MinRate || slope <= 0 {
		return Forecast{}, false
	}
	// The rise over the window must stand out from the scatter around the
	// line, or the "trend" is noise.
	res := make([]float64, n)
	for i, p := range pts {
		res[i] = p.V - slope*p.T
	}
	icept := median(res)
	for i := range res {
		res[i] = math.Abs(res[i] - icept)
	}
	mad := median(res)
	if slope*span < 3*mad*1.4826 {
		return Forecast{}, false
	}
	// The current level: the median of the last three readings, so one odd
	// reading doesn't move the date, or the line's value at the end if that
	// is higher.
	tail := make([]float64, 0, 3)
	for _, p := range pts[max(n-3, 0):] {
		tail = append(tail, p.V)
	}
	recent := median(tail)
	current := math.Max(recent, icept+slope*pts[n-1].T)
	if current >= r.Limit {
		return Forecast{}, false // already there: the health check says so
	}
	days := (r.Limit - current) / slope
	if days > r.Horizon {
		return Forecast{}, false
	}
	return Forecast{Current: current, Rate: slope, Days: days, Basis: span, Points: n, Critical: days <= r.Critical}, true
}

// sinceReset keeps the points after the last fall of at least reset.
func sinceReset(pts []Point, reset float64) []Point {
	if reset <= 0 {
		return pts
	}
	start := 0
	for i := 1; i < len(pts); i++ {
		if pts[i-1].V-pts[i].V >= reset {
			start = i
		}
	}
	return pts[start:]
}

// theilSen is the median of the slopes between all pairs of points with
// different times. With many points it uses an evenly spread subset of
// pairs, which keeps it fast without changing the estimate much.
func theilSen(pts []Point) float64 {
	n := len(pts)
	step := 1
	for (n/step)*(n/step) > 40000 {
		step++
	}
	slopes := make([]float64, 0, (n/step)*(n/step)/2+1)
	for i := 0; i < n; i += step {
		for j := i + 1; j < n; j += step {
			if dt := pts[j].T - pts[i].T; dt > 0 {
				slopes = append(slopes, (pts[j].V-pts[i].V)/dt)
			}
		}
	}
	if len(slopes) == 0 {
		return 0
	}
	return median(slopes)
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return s[m]
	}
	return (s[m-1] + s[m]) / 2
}
