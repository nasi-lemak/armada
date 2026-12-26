package server

import (
	"fmt"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A device's clock may be off by this much before it is a warning, and
// before it is critical: certificates, licenses and one-time codes start to
// be refused at a few minutes.
const (
	clockWarn = time.Minute
	clockCrit = 5 * time.Minute
)

const clockCheck = "clock"

// correctClock puts the times in a check-in right if the device's clock is
// off, and adds the clock to its health checks. (Readings from before the
// clock was last set can still be wrong; there is no telling.)
func correctClock(req *api.HeartbeatRequest, now time.Time) {
	if req.SentAt == nil {
		return
	}
	off := req.SentAt.Sub(now) // positive: the device is ahead
	if off.Abs() >= clockWarn {
		if c := req.Connectivity; c != nil && c.Since != nil {
			at := c.Since.Add(-off)
			c.Since = &at
		}
		for i := range req.Backlog {
			req.Backlog[i].At = req.Backlog[i].At.Add(-off)
		}
	}
	if req.Health == nil {
		return // doesn't report health
	}
	for _, c := range req.Health {
		if c.Name == clockCheck {
			return
		}
	}
	r := api.CheckResult{Name: clockCheck, Kind: "clock", Status: api.HealthOK, CheckedAt: now, Message: "within a minute of the server's"}
	if off.Abs() >= clockWarn {
		r.Status = api.HealthWarning
		if off.Abs() >= clockCrit {
			r.Status = api.HealthCritical
		}
		dir := "ahead of"
		if off < 0 {
			dir = "behind"
		}
		r.Message = fmt.Sprintf("%s %s the server's: set it, or turn on time synchronisation. Certificates and licenses are refused when it is minutes off", roundDuration(off.Abs()), dir)
	}
	req.Health = append(req.Health, r)
}
