package agent

import "time"

// clockTolerance is how far a clock may be off without mattering.
const clockTolerance = time.Minute

// setClock compares this device's clock with the server's. sent and got
// are when, by this device's clock, the check-in left and its answer came.
func (a *Agent) setClock(server *time.Time, sent, got time.Time) {
	if server == nil {
		return // an older server
	}
	took := max(got.Sub(sent), 0)
	off := server.Sub(sent.Add(took / 2))
	if off.Abs() < clockTolerance+took/2 {
		off = 0
	}
	a.mu.Lock()
	was := a.clockOff
	a.clockOff = off
	a.mu.Unlock()
	switch {
	case off == 0 && was != 0:
		a.log.Info("this device's clock agrees with the server's again")
	case off != 0 && was == 0:
		a.log.Warn("this device's clock is wrong; maintenance windows go by the server's time until it is set", "off_by", (-off).Round(time.Second).String())
	}
}

// trueNow is the time by the server's clock if this device's is known to
// be off.
func (a *Agent) trueNow() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Now().Add(a.clockOff)
}
