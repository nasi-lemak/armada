package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// A device's silence says something about the device only while the server
// was there to hear it. When the server was stopped, couldn't write to its
// database, was suspended with its machine or had its clock changed, every
// device has been silent. Judged by the last check-in alone, the whole
// fleet would then be offline: an alert for each device, rollouts paused,
// updates timed out, all of it wrong.
//
// So the server records when it was last able to take check-ins, and knows
// its latest blind spot. After one, devices get time to check in again. In
// that time, those that were fine before it are "unknown"; those that were
// already offline stay offline.

// maxAgentBackoff is how long agents wait at most between tries to reach
// the server (five minutes and a tenth).
const maxAgentBackoff = 5*time.Minute + 30*time.Second

// blindSpotEvent: shorter ones (a restart) aren't worth a log entry.
const blindSpotEvent = time.Minute

const metaBlindSpot = "blind_spot"

type blindSpot struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"` // moves on while it lasts
	Why   string    `json:"why"`
}

// blindState is what is stored at each engine tick.
type blindState struct {
	Alive time.Time `json:"alive"` // could take check-ins until then
	Last  blindSpot `json:"last"`
}

type blindSpots struct {
	mu      sync.Mutex
	st      blindState
	said    bool // the last one is in the activity log
	problem string
	wall    time.Time // last tick, with the monotonic clock
}

// grace is how long after a blind spot a device may take to be back: its
// agent tries at growing intervals, up to about as long as the server was
// away. limit is how long a silence is normal at any time.
func (b blindSpot) grace(limit time.Duration) time.Duration {
	return limit + min(b.End.Sub(b.Start), maxAgentBackoff)
}

func (b blindSpot) recent(now time.Time, limit time.Duration) bool {
	return !b.End.IsZero() && now.Before(b.End.Add(b.grace(limit)))
}

// add records a blind spot; one that begins before the fleet was back from
// the last one is the same one going on.
func (s *Server) addBlindSpot(start, end time.Time, why string) {
	b := &s.blind
	b.mu.Lock()
	defer b.mu.Unlock()
	if start.Before(b.st.Last.End.Add(b.st.Last.grace(s.cfg.OfflineAfter))) && !b.st.Last.End.IsZero() {
		start = b.st.Last.Start
	}
	if b.st.Last.Start != start {
		b.said = false
	}
	b.st.Last = blindSpot{Start: start, End: end, Why: why}
}

func (s *Server) lastBlindSpot() blindSpot {
	s.blind.mu.Lock()
	defer s.blind.mu.Unlock()
	return s.blind.st.Last
}

// storageProblem is what keeps the server from writing now ("" if nothing).
func (s *Server) storageProblem() string {
	s.blind.mu.Lock()
	defer s.blind.mu.Unlock()
	return s.blind.problem
}

// loadBlindSpot finds out, on start, since when nobody was listening.
func (s *Server) loadBlindSpot(ctx context.Context, now time.Time) error {
	v, err := s.store.GetMeta(ctx, metaBlindSpot)
	if err != nil {
		return err
	}
	if v != "" {
		_ = json.Unmarshal([]byte(v), &s.blind.st)
	}
	seen, err := s.store.LastCheckIn(ctx)
	if err != nil {
		return err
	}
	alive := s.blind.st.Alive
	if seen.After(alive) {
		alive = seen // also for a database from before this was recorded
	}
	switch {
	case alive.IsZero():
	case alive.After(now.Add(time.Minute)):
		if err := s.store.ClampLastSeen(ctx, now); err != nil {
			return err
		}
		s.addBlindSpot(now, now, "its clock was set back")
	default:
		s.addBlindSpot(alive, now, "it was stopped")
	}
	return nil
}

// noteAlive runs at the start of every engine tick. An error means the
// database can't be written: nothing can be recorded or concluded.
func (s *Server) noteAlive(ctx context.Context, now time.Time) error {
	b := &s.blind
	real := time.Now()
	b.mu.Lock()
	last := b.wall
	b.wall = real
	b.mu.Unlock()
	if !last.IsZero() {
		// The wall clock and the steady one disagree: the clock was changed,
		// or the machine slept.
		switch step := real.Round(0).Sub(last.Round(0)) - real.Sub(last); {
		case step > time.Minute:
			s.addBlindSpot(now.Add(-step), now, "its clock jumped or its machine was suspended")
		case step < -time.Minute:
			if err := s.store.ClampLastSeen(ctx, now); err != nil {
				return err
			}
			s.addBlindSpot(now, now, "its clock was set back")
		}
	}
	b.mu.Lock()
	st := b.st
	st.Alive = now
	b.mu.Unlock()
	v, _ := json.Marshal(st)
	if err := s.store.SetMeta(ctx, metaBlindSpot, string(v)); err != nil {
		s.cannotRecord(now, err)
		return err
	}
	b.mu.Lock()
	b.st.Alive = now
	was := b.problem
	b.problem = ""
	spot, say := b.st.Last, !b.said
	b.said = true
	b.mu.Unlock()
	if was != "" {
		s.log.Info("the database can be written again", "was", was)
	}
	if away := spot.End.Sub(spot.Start); say && away >= blindSpotEvent {
		s.event(ctx, "server.back", "", "", fmt.Sprintf("the server took no check-ins for %s (%s to %s): %s. Devices have until %s to check in before they count as offline",
			roundDuration(away), spot.Start.UTC().Format("2006-01-02 15:04"), spot.End.UTC().Format("15:04 MST"), spot.Why,
			spot.End.Add(spot.grace(s.cfg.OfflineAfter)).UTC().Format("15:04 MST")))
	}
	return nil
}

// cannotRecord notes that a check-in, or anything else, couldn't be stored
// because of the server's disk.
func (s *Server) cannotRecord(now time.Time, err error) {
	problem := store.StorageProblem(err)
	if problem == "" {
		return
	}
	b := &s.blind
	b.mu.Lock()
	first, start := b.problem == "", b.st.Alive
	b.problem = problem
	b.mu.Unlock()
	if first {
		s.log.Error("the server can't write to its database: check-ins, reports and changes are refused until it can", "problem", problem, "data_dir", s.cfg.DataDir, "err", err)
	}
	if start.IsZero() || start.After(now) {
		start = now
	}
	s.addBlindSpot(start, now, problem)
}

// offlineLimit is how long d may be silent.
func (s *Server) offlineLimit(d *api.Device) time.Duration {
	if d.ParentID != "" {
		// Gateways scan for peripherals every few minutes, not every heartbeat.
		return max(s.cfg.OfflineAfter, s.cfg.PeripheralOfflineAfter)
	}
	return s.cfg.OfflineAfter
}

// silentFor reports whether d has been silent for at least limit, as far as
// the server can tell: after a blind spot it can't, for a device that
// wasn't silent that long when it began.
func (s *Server) silentFor(d *api.Device, now time.Time, limit time.Duration) (silent, unsure bool) {
	if now.Sub(d.LastSeenAt) < limit {
		return false, false
	}
	b := s.lastBlindSpot()
	if b.recent(now, s.offlineLimit(d)) && b.Start.Sub(d.LastSeenAt) < limit {
		return false, true
	}
	return true, false
}

// presence is a device's status.
func (s *Server) presence(d *api.Device, now time.Time) string {
	switch silent, unsure := s.silentFor(d, now, s.offlineLimit(d)+1); {
	case silent:
		return api.DeviceOffline
	case unsure:
		return api.DeviceUnknown
	}
	return api.DeviceOnline
}

// patience is timeout, longer by the time devices couldn't report in.
func (s *Server) patience(now time.Time, timeout time.Duration) time.Duration {
	b := s.lastBlindSpot()
	if b.End.IsZero() {
		return timeout
	}
	away := b.End.Sub(b.Start) + b.grace(s.cfg.OfflineAfter)
	if now.Sub(b.Start) > timeout+away {
		return timeout // anything that waits began after it
	}
	return timeout + away
}
