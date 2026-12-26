package agent

import (
	"testing"
	"time"
)

// Maintenance windows go by the server's time when the clock here is off.
func TestClockOff(t *testing.T) {
	now := time.Date(2026, 3, 1, 14, 0, 0, 0, time.UTC)
	a := &Agent{log: quietLog(), Now: func() time.Time { return now }}
	at := func(off, took time.Duration) time.Duration {
		server := now.Add(off + took/2)
		a.setClock(&server, now, now.Add(took))
		return a.trueNow().Sub(now)
	}
	for _, c := range []struct{ off, took, want time.Duration }{
		{0, 0, 0}, {50 * time.Second, 0, 0}, {-12 * time.Hour, time.Second, -12 * time.Hour}, {time.Hour, 0, time.Hour},
		{70 * time.Second, 40 * time.Second, 0}, // within what a slow answer explains
		{0, 0, 0},
	} {
		if got := at(c.off, c.took); got != c.want {
			t.Errorf("off by %s, answer after %s: %s", c.off, c.took, got)
		}
	}
	a.setClock(nil, now, now)
}
