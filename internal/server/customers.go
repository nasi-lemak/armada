package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// Customer isolation: the label named by -customer-label (default
// "customer") says which customer owns a device. Client accounts are scoped
// by labels, so changing that label moves a device, and everything recorded
// about it, from one customer's view into another's. It therefore changes
// only through a transfer: admin-only, confirmed, with a reason, recorded in
// the activity log. A transfer cancels actions the device hasn't been handed
// yet, and the new customer's accounts see only what happened after it.

// errUseTransfer is returned when an edit would change a device's customer.
func errUseTransfer(key string) error {
	return fmt.Errorf("the %s label says which customer owns a device; move it with a transfer (Transfer on the device page, POST /api/v1/devices/{id}/transfer)", key)
}

// checkCustomerChange refuses label edits that move a device between
// customers. Giving a device without one its first customer is allowed for
// fleet-wide operators (devices usually get one from their enrollment token).
func (s *Server) checkCustomerChange(p *principal, before, after map[string]string) (int, error) {
	key := s.cfg.CustomerLabel
	if key == "" {
		return 0, nil
	}
	old, now := before[key], after[key] // an empty value is no customer
	switch {
	case old != "" && now != old:
		return http.StatusConflict, errUseTransfer(key)
	case old == "" && now != "" && api.RoleRank(p.fleetRole()) < api.RoleRank(api.RoleOperator):
		return http.StatusForbidden, fmt.Errorf("only fleet-wide operators give a device its %s", key)
	}
	return 0, nil
}

// customerChanged starts the device's history over for its customer's
// accounts when its labels give it a different customer than before: a
// device that had none (a spare, a returned unit) may carry another
// customer's past. Call it after the change has been allowed.
func (s *Server) customerChanged(d *api.Device, before map[string]string) {
	if key := s.cfg.CustomerLabel; key != "" && before[key] != d.Labels[key] {
		now := s.now()
		d.CustomerSince = &now
	}
}

// customerText names a customer for the activity log.
func (s *Server) customerText(c string) string {
	if c == "" {
		return "no customer"
	}
	return s.cfg.CustomerLabel + "=" + c
}

// historyFrom is the earliest time p may see records about d: the time it
// moved to its current customer for accounts limited to some devices
// (zero otherwise). Fleet-wide staff see the whole history.
func (p *principal) historyFrom(d *api.Device) time.Time {
	if d == nil || d.CustomerSince == nil || !p.scoped() {
		return time.Time{}
	}
	return *d.CustomerSince
}

// historyStarts maps device IDs to historyFrom for the devices p can see
// that have one (nil when p sees whole histories).
func (s *Server) historyStarts(ctx context.Context, p *principal) map[string]time.Time {
	if !p.scoped() {
		return nil
	}
	devs, err := s.store.ListAllDevices(ctx)
	if err != nil {
		return nil
	}
	out := map[string]time.Time{}
	for _, d := range devs {
		if from := p.historyFrom(d); !from.IsZero() && p.sees(d) {
			out[d.ID] = from
		}
	}
	return out
}

// before reports whether something about device id at t is from before
// its current customer (and so hidden from that customer's accounts).
func before(starts map[string]time.Time, id string, t time.Time) bool {
	from, ok := starts[id]
	return ok && !t.After(from)
}

func (s *Server) handleTransferDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key := s.cfg.CustomerLabel
	if key == "" {
		writeError(w, http.StatusBadRequest, "customer labels are off on this server (-customer-label)")
		return
	}
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req api.TransferRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Customer, req.Reason = strings.TrimSpace(req.Customer), strings.TrimSpace(req.Reason)
	if len(req.Reason) < 3 || len(req.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "give a reason (3 to 500 characters): it goes in the activity log")
		return
	}
	labels := maps.Clone(d.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	if req.Customer == "" {
		delete(labels, key)
	} else {
		labels[key] = req.Customer
		if err := validLabels(labels); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	from, to := s.customerText(d.Labels[key]), s.customerText(req.Customer)
	if d.Labels[key] == req.Customer {
		writeError(w, http.StatusConflict, "the device already belongs to "+to)
		return
	}
	now := s.now()
	cancelled, err := s.store.TransferDevice(ctx, d.ID, labels, now, "cancelled: the device moved from "+cmp.Or(d.Labels[key], "no customer")+" to "+cmp.Or(req.Customer, "no customer")+" before it received this")
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "device not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	msg := fmt.Sprintf("%s moved from %s to %s: %s", d.Name, from, to, req.Reason)
	if len(cancelled) > 0 {
		msg += fmt.Sprintf(" (%s cancelled)", countOf(len(cancelled), "waiting action", "waiting actions"))
	}
	s.logEvent(ctx, "device.transferred", d.ID, "", msg)
	d, err = s.store.GetDevice(ctx, d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.decorate(d)
	writeJSON(w, http.StatusOK, api.TransferResult{Device: d, CancelledActions: len(cancelled)})
}

// actionsSince drops actions created at or before from (none if from is zero).
func actionsSince(acts []*api.Action, from time.Time) []*api.Action {
	if from.IsZero() {
		return acts
	}
	kept := acts[:0]
	for _, a := range acts {
		if a.CreatedAt.After(from) {
			kept = append(kept, a)
		}
	}
	return kept
}
