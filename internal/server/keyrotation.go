package server

import (
	"context"
	"fmt"
	"net/http"

	"github.com/nasi-lemak/armada/internal/api"
)

// handleRotateKey asks for a device's key to be replaced at its next
// check-in. Use it when a key may have been copied (a device's disk was
// imaged, a backup leaked) or routinely; -device-key-max-age does it
// automatically.
func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok || !needDeviceRole(w, r, d, api.RoleOperator) || !notRetired(w, d) {
		return
	}
	if d.ParentID != "" {
		writeError(w, http.StatusBadRequest, "peripherals have no key; their gateway talks to the server")
		return
	}
	if err := s.store.RequestKeyRotation(ctx, d.ID, principalFrom(ctx).name, s.now()); err != nil {
		s.internalError(w, err)
		return
	}
	kr, err := s.store.KeyRotation(ctx, d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device.key_rotation_requested", d.ID, "", fmt.Sprintf("%s gets a new key at its next check-in", d.Name))
	s.push.wake(d.ID) // a connected agent checks in now
	writeJSON(w, http.StatusOK, kr)
}

// keyAgeTick asks for new keys on devices whose key is older than
// -device-key-max-age.
func (s *Server) keyAgeTick(ctx context.Context) {
	max := s.cfg.DeviceKeyMaxAge
	if max <= 0 {
		return
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		return
	}
	rots, err := s.store.KeyRotations(ctx)
	if err != nil {
		return
	}
	now := s.now()
	n := 0
	for _, d := range devs {
		if d.ParentID != "" {
			continue
		}
		since := d.EnrolledAt
		if kr := rots[d.ID]; kr != nil {
			if kr.Pending {
				continue
			}
			since = *kr.CompletedAt
		}
		if now.Sub(since) < max {
			continue
		}
		if err := s.store.RequestKeyRotation(ctx, d.ID, "key age", now); err == nil {
			n++
		}
	}
	if n > 0 {
		s.event(ctx, "device.key_rotation_requested", "", "", fmt.Sprintf("%d devices get a new key at their next check-in: their keys are older than %s", n, max))
	}
}
