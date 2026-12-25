package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// On-call: channels with quiet hours (a schedule), and rotations that
// forward to whichever member channel is on shift.

func validateSchedule(sc *api.ChannelSchedule) error {
	if sc == nil {
		return nil
	}
	if _, err := rollout.ParseWindows(sc.Hours); err != nil {
		return fmt.Errorf("schedule hours: %w", err)
	}
	days, err := rollout.ParseDays(sc.Days)
	if err != nil {
		return fmt.Errorf("schedule days: %w", err)
	}
	sc.Days = days
	if _, err := time.LoadLocation(sc.TimeZone); err != nil {
		return fmt.Errorf("unknown time zone %q", sc.TimeZone)
	}
	return nil
}

func validateRotation(r *api.Rotation) error {
	if r == nil {
		return errors.New("rotation settings are required")
	}
	if len(r.Members) == 0 || len(r.Members) > 20 {
		return errors.New("a rotation needs 1 to 20 member channels")
	}
	if r.ShiftDays == 0 {
		r.ShiftDays = 7
	}
	if r.ShiftDays < 1 || r.ShiftDays > 28 {
		return errors.New("shift_days is 1 to 28")
	}
	if r.HandoverAt == "" {
		r.HandoverAt = "09:00"
	}
	if _, err := time.Parse("15:04", r.HandoverAt); err != nil {
		return errors.New("handover_at is HH:MM")
	}
	if _, err := time.Parse("2006-01-02", r.Start); err != nil {
		return errors.New("start is the first shift's date, YYYY-MM-DD")
	}
	if _, err := time.LoadLocation(r.TimeZone); err != nil {
		return fmt.Errorf("unknown time zone %q", r.TimeZone)
	}
	return nil
}

// checkRotationMembers: members exist, belong to the same client, and are
// ordinary channels (rotations don't nest).
func (s *Server) checkRotationMembers(ctx context.Context, c *api.NotificationChannel) error {
	if c.Type != "rotation" {
		return nil
	}
	for _, id := range c.Rotation.Members {
		m, err := s.store.GetChannel(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unknown member channel %s", id)
		} else if err != nil {
			return err
		}
		if m.Type == "rotation" || m.ID == c.ID {
			return errors.New("a rotation's members are ordinary channels, not rotations")
		}
		if !sameScope(m.ClientScope, c.ClientScope) {
			return fmt.Errorf("member %s belongs to a different client", m.Name)
		}
	}
	return nil
}

// scheduleOpen reports whether a channel is outside its quiet hours.
func scheduleOpen(sc *api.ChannelSchedule, now time.Time) bool {
	if sc == nil {
		return true
	}
	loc, err := time.LoadLocation(sc.TimeZone)
	if err != nil {
		return true // validated on save; fail open rather than lose alerts
	}
	t := now.In(loc)
	if len(sc.Days) > 0 && !slices.Contains(sc.Days, strings.ToLower(t.Weekday().String()[:3])) {
		return false
	}
	ws, _ := rollout.ParseWindows(sc.Hours)
	return rollout.InWindow(ws, t)
}

// onCall returns the member on shift and when the shift ends.
func onCall(r *api.Rotation, now time.Time) (string, time.Time) {
	loc, err := time.LoadLocation(r.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	hand, _ := time.Parse("15:04", r.HandoverAt)
	start, _ := time.ParseInLocation("2006-01-02", r.Start, loc)
	start = time.Date(start.Year(), start.Month(), start.Day(), hand.Hour(), hand.Minute(), 0, 0, loc)
	t := now.In(loc)
	// Count calendar days from the first handover, so daylight saving time
	// doesn't move the handover.
	shiftStart := start
	idx := 0
	if !t.Before(start) {
		days := int(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Sub(
			time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)).Hours() / 24)
		if t.Hour()*60+t.Minute() < hand.Hour()*60+hand.Minute() {
			days-- // before today's handover: still yesterday's shift
		}
		idx = days / r.ShiftDays
		shiftStart = start.AddDate(0, 0, idx*r.ShiftDays)
	}
	end := shiftStart.AddDate(0, 0, r.ShiftDays)
	if t.Before(start) {
		end = start
	}
	return r.Members[idx%len(r.Members)], end
}

// deliver sends a notification to a channel now, or holds it for the end
// of the channel's quiet hours. Rotations forward to the member on shift.
func (s *Server) deliver(ctx context.Context, ch *api.NotificationChannel, n api.AlertNotification, now time.Time) {
	urgent := ch.Schedule != nil && ch.Schedule.CriticalAnytime && n.Status == api.AlertFiring && n.Severity == api.HealthCritical
	if !scheduleOpen(ch.Schedule, now) && !urgent {
		if err := s.store.HoldNotification(ctx, ch.ID, n, now); err != nil {
			s.log.Error("could not hold a notification for quiet hours; sending it now", "channel", ch.Name, "err", err)
		} else {
			return
		}
	}
	if ch.Type == "rotation" {
		member, _ := onCall(ch.Rotation, now)
		m, err := s.store.GetChannel(ctx, member)
		if err != nil {
			s.log.Error("on-call rotation's member channel is missing", "rotation", ch.Name, "member", member)
			return
		}
		s.deliver(ctx, m, n, now)
		return
	}
	s.queueNotification(ctx, ch, n)
}

// flushHeld delivers held notifications of channels whose quiet hours have
// ended. Alerts that fired and resolved meanwhile become one summary.
func (s *Server) flushHeld(ctx context.Context, now time.Time) error {
	held, err := s.store.HeldNotifications(ctx)
	if err != nil || len(held) == 0 {
		return err
	}
	for chID, list := range held {
		ch, err := s.store.GetChannel(ctx, chID)
		if errors.Is(err, store.ErrNotFound) {
			s.store.DeleteHeldNotifications(ctx, chID, list[len(list)-1].ID)
			continue
		} else if err != nil {
			return err
		}
		if !scheduleOpen(ch.Schedule, now) {
			continue
		}
		// The latest notification of each alert, in order.
		latest := map[string]api.AlertNotification{}
		fired := map[string]bool{}
		var order []string
		for _, h := range list {
			id := h.Notification.AlertID
			if _, seen := latest[id]; !seen {
				order = append(order, id)
			}
			latest[id] = h.Notification
			if h.Notification.Status == api.AlertFiring {
				fired[id] = true
			}
		}
		var cameAndWent []string
		for _, id := range order {
			n := latest[id]
			if n.Status == api.AlertResolved && fired[id] {
				what := n.Rule
				if n.DeviceName != "" {
					what += " — " + n.DeviceName
				}
				cameAndWent = append(cameAndWent, what)
				continue
			}
			s.deliver(ctx, ch, n, now)
		}
		if len(cameAndWent) > 0 {
			sum := fmt.Sprintf("While %s was in its quiet hours, %d alert(s) fired and resolved on their own: %s.",
				ch.Name, len(cameAndWent), strings.Join(cameAndWent, "; "))
			s.deliver(ctx, ch, api.AlertNotification{Version: "1", Status: "summary", Severity: "info", Rule: "Quiet hours",
				Summary: truncate(sum, 2000), StartedAt: list[0].HeldAt, Count: len(cameAndWent)}, now)
		}
		if err := s.store.DeleteHeldNotifications(ctx, chID, list[len(list)-1].ID); err != nil {
			return err
		}
	}
	return nil
}

// decorateChannel sets who's on call and whether it's quiet, for listing.
func decorateChannel(c *api.NotificationChannel, names map[string]string, now time.Time) {
	if c.Type == "rotation" && c.Rotation != nil && len(c.Rotation.Members) > 0 {
		m, until := onCall(c.Rotation, now)
		c.OnCallNow = fmt.Sprintf("%s until %s", names[m], until.Format("Mon 2 Jan 15:04"))
	}
	c.QuietNow = !scheduleOpen(c.Schedule, now)
}
