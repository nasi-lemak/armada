package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

func (s *Server) decorate(d *api.Device) {
	limit := s.cfg.OfflineAfter
	if d.ParentID != "" {
		// Gateways scan for peripherals every few minutes, not every heartbeat.
		limit = max(limit, s.cfg.PeripheralOfflineAfter)
	}
	if s.now().Sub(d.LastSeenAt) > limit {
		d.Status = api.DeviceOffline
	} else {
		d.Status = api.DeviceOnline
	}
	d.Connected = s.push.connected(d.ID)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// lifecycle: empty = every device but retired ones; "all"; or one state.
	life := q.Get("lifecycle")
	if life != "" && life != "all" && !api.ValidLifecycle(life) {
		writeError(w, http.StatusBadRequest, "lifecycle must be active, spare, repair, retired or all")
		return
	}
	list := s.store.ListDevices
	if life == "all" || life == api.LifecycleRetired {
		list = s.store.ListAllDevices
	}
	devs, err := list(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sel := api.Selector{Channel: q.Get("channel"), Labels: map[string]string{}, Group: q.Get("group")}
	for _, l := range q["label"] {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			v = "*"
		}
		sel.Labels[k] = v
	}
	status, health := q.Get("status"), q.Get("health")
	out := []*api.Device{}
	for _, d := range devs {
		s.decorate(d)
		if !principalFrom(r.Context()).inView(d) || !rollout.Matches(sel, d) || (status != "" && d.Status != status) || (health != "" && d.Health != health) ||
			(life != "" && life != "all" && d.Lifecycle != life) {
			continue
		}
		out = append(out, d)
	}
	s.annotateDevices(r.Context(), out...)
	writeJSON(w, http.StatusOK, out)
}

type deviceDetail struct {
	Device      *api.Device         `json:"device"`
	Peripherals []*api.Device       `json:"peripherals"`
	Updates     []*api.DeviceUpdate `json:"updates"`
	Actions     []*api.Action       `json:"actions"`
	Events      []*api.Event        `json:"events"`
	Config      []DeviceConfigView  `json:"config"`
	// Certificates are the device's managed certificates (its managed_certs).
	Certificates []*api.DeviceCert `json:"certificates"`
	// KeyRotation is the state of the device's key rotation, if any.
	KeyRotation *api.KeyRotation `json:"key_rotation,omitempty"`
	// Identity says why the device's identity is in question, if it is.
	Identity *api.IdentityAlert `json:"identity,omitempty"`
	// Attention lists what needs doing on this device, most urgent first.
	Attention []api.AttentionItem `json:"attention"`
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	s.decorate(d)
	s.annotateDevices(ctx, d)
	det := deviceDetail{Device: d}
	var err error
	if det.Updates, err = s.store.ListDeviceUpdates(ctx, "", d.ID); err != nil {
		s.internalError(w, err)
		return
	}
	if det.Actions, err = s.store.ListActions(ctx, d.ID, 50); err != nil {
		s.internalError(w, err)
		return
	}
	if det.Events, err = s.store.ListEvents(ctx, d.ID, "", 50); err != nil {
		s.internalError(w, err)
		return
	}
	if det.KeyRotation, err = s.store.KeyRotation(ctx, d.ID); err != nil {
		s.internalError(w, err)
		return
	}
	if det.Identity, err = s.store.IdentityAlert(ctx, d.ID); err != nil {
		s.internalError(w, err)
		return
	}
	if det.Identity == nil {
		det.Identity = s.refusalAlert(d)
	}
	periph, err := s.store.ListPeripherals(ctx, d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	for _, p := range periph {
		if principalFrom(ctx).sees(p) {
			s.decorate(p)
			det.Peripherals = append(det.Peripherals, p)
		}
	}
	if !principalFrom(ctx).scoped() { // profiles are fleet-wide
		profiles, err := s.store.ListConfigProfiles(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		if det.Config, err = s.deviceConfigView(ctx, d, profiles); err != nil {
			s.internalError(w, err)
			return
		}
	}
	if det.Certificates, err = s.store.ListDeviceCerts(ctx, d.ID); err != nil {
		s.internalError(w, err)
		return
	}
	for _, c := range det.Certificates {
		c.DeviceName, c.DaysLeft = d.Name, daysLeft(c.Installed, s.now())
	}
	det.Updates, det.Actions, det.Events, det.Peripherals, det.Config = nonNil(det.Updates), nonNil(det.Actions), nonNil(det.Events), nonNil(det.Peripherals), nonNil(det.Config)
	det.Certificates = nonNil(det.Certificates)
	if det.Attention, err = s.deviceAttention(ctx, &det, s.now()); err != nil {
		s.internalError(w, err)
		return
	}
	det.Attention = nonNil(det.Attention)
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) loadDevice(w http.ResponseWriter, r *http.Request) (*api.Device, bool) {
	d, err := s.store.GetDevice(r.Context(), r.PathValue("id"))
	if err == nil && !principalFrom(r.Context()).sees(d) {
		err = store.ErrNotFound // out of scope looks the same as missing
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "device not found")
		return nil, false
	} else if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	return d, true
}

type patchDeviceRequest struct {
	Name         *string           `json:"name"`
	Channel      *string           `json:"channel"`
	Labels       map[string]string `json:"labels"`        // replaces all labels when non-nil
	SetLabels    map[string]string `json:"set_labels"`    // merged into labels
	RemoveLabels []string          `json:"remove_labels"` // deleted from labels
	// LicenseRevoked revokes (true) or reinstates (false) the device's app licenses.
	LicenseRevoked *bool `json:"license_revoked"`
	// Inventory replaces what's recorded about the device (asset tag, location, contact, notes).
	Inventory *api.Inventory `json:"inventory"`
}

// cleanInventory trims inventory fields and checks their lengths.
func cleanInventory(inv *api.Inventory) error {
	inv.AssetTag, inv.Location, inv.Contact, inv.Notes = strings.TrimSpace(inv.AssetTag), strings.TrimSpace(inv.Location),
		strings.TrimSpace(inv.Contact), strings.TrimSpace(inv.Notes)
	if len(inv.AssetTag) > 64 || len(inv.Location) > 200 || len(inv.Contact) > 200 || len(inv.Notes) > 4000 {
		return errors.New("asset tag is limited to 64 characters, location and contact to 200, notes to 4000")
	}
	inv.PurchasedOn, inv.WarrantyUntil = strings.TrimSpace(inv.PurchasedOn), strings.TrimSpace(inv.WarrantyUntil)
	for _, f := range []struct{ name, v string }{{"purchase", inv.PurchasedOn}, {"warranty", inv.WarrantyUntil}} {
		if f.v == "" {
			continue
		}
		if _, err := parseDate(f.v); err != nil {
			return fmt.Errorf("%s date: %w", f.name, err)
		}
	}
	if inv.PurchasedOn != "" && inv.WarrantyUntil != "" && inv.WarrantyUntil < inv.PurchasedOn {
		return errors.New("the warranty ends before the purchase date")
	}
	return nil
}

var labelKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,62}$`)

func validLabels(m map[string]string) error {
	for k, v := range m {
		if !labelKeyRe.MatchString(k) {
			return fmt.Errorf("invalid label key %q", k)
		}
		if len(v) > 256 {
			return fmt.Errorf("label %q value too long", k)
		}
	}
	return nil
}

func (s *Server) handlePatchDevice(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if !needDeviceRole(w, r, d, api.RoleOperator) {
		return
	}
	var req patchDeviceRequest
	if !readJSON(w, r, &req) {
		return
	}
	// Licensing is the vendor's anti-redistribution control: only fleet-wide
	// operators can lift a revocation (or impose one).
	if req.LicenseRevoked != nil && *req.LicenseRevoked != d.LicenseRevoked && api.RoleRank(principalFrom(r.Context()).fleetRole()) < api.RoleRank(api.RoleOperator) {
		writeError(w, http.StatusForbidden, "only fleet-wide accounts can change app licensing")
		return
	}
	if code, err := s.applyPatch(principalFrom(r.Context()), d, req); err != nil {
		writeError(w, code, err.Error())
		return
	}
	if req.Inventory != nil {
		inv := *req.Inventory
		if err := cleanInventory(&inv); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.store.SetDeviceInventory(r.Context(), d.ID, &inv); err != nil {
			s.internalError(w, err)
			return
		}
		d.Inventory = &inv
		if inv.Empty() {
			d.Inventory = nil
		}
	}
	if err := s.store.UpdateDeviceMeta(r.Context(), d.ID, d.Name, d.Channel, d.Labels, d.CustomerSince); err != nil {
		s.internalError(w, err)
		return
	}
	if req.LicenseRevoked != nil && *req.LicenseRevoked != d.LicenseRevoked {
		if err := s.store.SetLicenseRevoked(r.Context(), d.ID, *req.LicenseRevoked); err != nil {
			s.internalError(w, err)
			return
		}
		d.LicenseRevoked = *req.LicenseRevoked
		verb := "reinstated"
		if d.LicenseRevoked {
			verb = "revoked; apps stop working when their current license expires"
		}
		s.event(r.Context(), "device.license", d.ID, "", fmt.Sprintf("%s: licenses %s", d.Name, verb))
	}
	s.decorate(d)
	writeJSON(w, http.StatusOK, d)
}

// applyPatch changes a device's name, channel and labels in memory and
// checks the caller may make the change: in particular, that it doesn't
// move the device out of the devices they manage.
func (s *Server) applyPatch(p *principal, d *api.Device, req patchDeviceRequest) (int, error) {
	if req.Name != nil {
		d.Name = truncate(strings.TrimSpace(*req.Name), 128)
	}
	if req.Channel != nil {
		if !channelRe.MatchString(*req.Channel) {
			return http.StatusBadRequest, errors.New("invalid channel")
		}
		d.Channel = *req.Channel
	}
	labels := map[string]string{}
	if req.Labels == nil {
		req.Labels = d.Labels
	}
	for k, v := range req.Labels {
		labels[k] = v
	}
	for k, v := range req.SetLabels {
		labels[k] = v
	}
	for _, k := range req.RemoveLabels {
		delete(labels, k)
	}
	if err := validLabels(labels); err != nil {
		return http.StatusBadRequest, err
	}
	old := d.Labels
	d.Labels = labels
	if api.RoleRank(p.roleFor(d)) < api.RoleRank(api.RoleOperator) {
		return http.StatusForbidden, errors.New("this change would move the device out of the devices you can manage")
	}
	if code, err := s.checkCustomerChange(p, old, labels); err != nil {
		return code, err
	}
	s.customerChanged(d, old)
	return 0, nil
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteDevice(r.Context(), d.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.forgetSoftware(d.ID)
	s.event(r.Context(), "device.deleted", "", "", fmt.Sprintf("%s (%s) was removed from the fleet", d.Name, d.ID))
	w.WriteHeader(http.StatusNoContent)
}
