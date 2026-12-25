package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// What happens when a device's identity comes into question.
const (
	CloneAlert = "alert"
	CloneBlock = "block"
)

// regressionsForClone is how many check-ins numbered below an earlier one
// (within a day) make a device's identity suspect. One can happen without
// a copy: a slow heartbeat overtaken by the agent's next one.
const regressionsForClone = 2

// checkIdentity compares a heartbeat with what the device reported before:
// its check-in numbering, machine ID and serial. When something says two
// devices share one identity, the device gets an identity alert. It
// returns the reason to refuse the heartbeat ("" to go on).
func (s *Server) checkIdentity(ctx context.Context, dev *api.Device, req *api.HeartbeatRequest, now time.Time) (string, error) {
	var reasons []string
	if old, cur := dev.Info.MachineID, req.Info.MachineID; old != "" && cur != "" && old != cur {
		reasons = append(reasons, fmt.Sprintf("it reports machine ID %s but checked in before with %s", shortID(cur), shortID(old)))
	}
	if old, cur := dev.Info.Serial, req.Info.Serial; old != "" && cur != "" && old != cur {
		reasons = append(reasons, fmt.Sprintf("it reports serial %s but checked in before with %s", shortID(cur), shortID(old)))
	}
	if n := req.Number; n != nil && n.Epoch > 0 && n.Seq >= 0 {
		back, err := s.store.CheckInSequence(ctx, dev.ID, n.Epoch, n.Seq, now)
		if err != nil {
			return "", err
		}
		if back >= regressionsForClone {
			reasons = append(reasons, fmt.Sprintf("its check-ins went back in sequence %d times in a day: another copy of its key is checking in, or its state was restored from an old copy", back))
		}
	}
	if len(reasons) > 0 {
		reason := strings.Join(reasons, "; ")
		first, err := s.store.SetIdentityAlert(ctx, dev.ID, reason, now)
		if err != nil {
			return "", err
		}
		if first {
			s.log.Warn("device identity in question", "device", dev.ID, "reason", reason)
			s.event(ctx, "device.identity_suspect", dev.ID, "", fmt.Sprintf("%s: identity in question: %s", dev.Name, reason))
		}
		if s.cfg.DeviceCloneAction == CloneBlock {
			return reason, nil
		}
	}
	return "", nil
}

func shortID(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// refuseIdentity answers a device whose identity is in question, when the
// server blocks such devices.
func refuseIdentity(w http.ResponseWriter, reason string) {
	writeError(w, http.StatusForbidden, "this device's identity is in question ("+reason+"); an administrator must clear it on the device's page")
}

// handleClearIdentity clears a device's identity alert, by default giving
// it a new key so only one copy keeps working.
func (s *Server) handleClearIdentity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req api.IdentityClearRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) < 3 || len(req.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "give a reason (3 to 500 characters): it goes in the activity log")
		return
	}
	rotate := req.RotateKey == nil || *req.RotateKey
	if rotate && !notRetired(w, d) {
		return
	}
	cleared, err := s.store.ClearIdentityAlert(ctx, d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	_, err = s.store.UpdateHardwareKey(ctx, d.ID, func(k *api.DeviceHardwareKey) (*api.DeviceHardwareKey, error) {
		if k == nil || k.Refused == nil {
			return nil, errKeepKey
		}
		cleared = cleared || refusedLately(k, s.now())
		k.Refused = nil
		return k, nil
	})
	if err != nil && !errors.Is(err, errKeepKey) && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	if !cleared {
		writeError(w, http.StatusConflict, "the device's identity isn't in question")
		return
	}
	msg := d.Name + ": identity alert cleared: " + req.Reason
	if rotate {
		if err := s.store.RequestKeyRotation(ctx, d.ID, principalFrom(ctx).name, s.now()); err != nil {
			s.internalError(w, err)
			return
		}
		msg += "; it gets a new key at its next check-in, and the copy that doesn't get it is locked out"
		s.push.wake(d.ID)
	}
	s.logEvent(ctx, "device.identity_cleared", d.ID, "", msg)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true, "rotate_key": rotate})
}
