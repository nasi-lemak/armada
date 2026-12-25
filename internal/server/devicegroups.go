package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// Device groups: named, reusable sets of devices. The store works out each
// device's groups; selectors refer to a group by ID.

// groupExists checks a selector's group, if any, exists.
func (s *Server) groupExists(w http.ResponseWriter, r *http.Request, sel api.Selector) bool {
	if sel.Group == "" {
		return true
	}
	if _, err := s.store.GetDeviceGroup(r.Context(), sel.Group); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "no device group "+sel.Group)
		return false
	} else if err != nil {
		s.internalError(w, err)
		return false
	}
	return true
}

func validateGroup(g *api.DeviceGroup) error {
	g.Name, g.Description = strings.TrimSpace(g.Name), strings.TrimSpace(g.Description)
	if g.Name == "" || len(g.Name) > 100 || len(g.Description) > 1000 {
		return errors.New("give the group a name (up to 100 characters)")
	}
	if err := validLabels(g.Labels); err != nil {
		return err
	}
	if g.Channel != "" && !channelRe.MatchString(g.Channel) {
		return errors.New("invalid channel")
	}
	if len(g.DeviceIDs) > 10000 {
		return errors.New("at most 10,000 devices by ID; use labels for more")
	}
	if len(g.Labels) == 0 && g.Channel == "" && g.OS == "" && g.Arch == "" && len(g.DeviceIDs) == 0 {
		return errors.New("say which devices: labels, channel, OS, architecture or device IDs")
	}
	return nil
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	gs, err := s.store.ListDeviceGroups(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	count := map[string]int{}
	for _, d := range devs {
		for _, g := range d.Groups {
			count[g]++
		}
	}
	for _, g := range gs {
		g.Devices = count[g.ID]
	}
	writeJSON(w, http.StatusOK, nonNil(gs))
}

func (s *Server) handleSaveGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var g api.DeviceGroup
	if !readJSON(w, r, &g) {
		return
	}
	if err := validateGroup(&g); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now, verb, code := s.now(), "added", http.StatusCreated
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetDeviceGroup(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		g.ID, g.CreatedAt, g.CreatedBy, verb, code = old.ID, old.CreatedAt, old.CreatedBy, "changed", http.StatusOK
	} else {
		g.ID, g.CreatedAt, g.CreatedBy = newID("grp"), now, principalFrom(ctx).name
	}
	g.UpdatedAt = now
	if err := s.store.PutDeviceGroup(ctx, &g); err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device_group."+verb, "", "", fmt.Sprintf("device group %q %s", g.Name, verb))
	writeJSON(w, code, g)
}

// groupUsers names what targets a group, so it isn't deleted from under them.
func (s *Server) groupUsers(r *http.Request, id string) ([]string, error) {
	ctx := r.Context()
	var out []string
	deps, err := s.store.ListDeployments(ctx, api.DeploymentRunning, api.DeploymentPaused, api.DeploymentScheduled)
	if err != nil {
		return nil, err
	}
	for _, d := range deps {
		if d.Selector.Group == id {
			out = append(out, "rollout "+d.Name)
		}
	}
	sas, _ := s.store.ListScheduledActions(ctx)
	for _, a := range sas {
		if a.Selector.Group == id {
			out = append(out, "scheduled action "+a.Name)
		}
	}
	heals, _ := s.store.ListSelfHealingRules(ctx)
	for _, h := range heals {
		if h.Selector.Group == id {
			out = append(out, "self-healing rule "+h.Name)
		}
	}
	mons, _ := s.store.ListMonitors(ctx)
	for _, m := range mons {
		if m.Selector.Group == id {
			out = append(out, "monitor "+m.Name)
		}
	}
	rules, _ := s.store.ListAlertRules(ctx)
	for _, ru := range rules {
		if ru.Selector.Group == id {
			out = append(out, "alert rule "+ru.Name)
		}
	}
	profiles, _ := s.store.ListConfigProfiles(ctx)
	for _, p := range profiles {
		if p.Selector.Group == id {
			out = append(out, "configuration profile "+p.Name)
		}
	}
	mws, _ := s.store.ListMaintenance(ctx)
	for _, m := range mws {
		if m.Selector.Group == id {
			out = append(out, "maintenance "+m.Name)
		}
	}
	plans, _ := s.store.ListServicePlans(ctx)
	for _, p := range plans {
		if p.Selector.Group == id {
			out = append(out, "service plan "+p.Name)
		}
	}
	return out, nil
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	g, err := s.store.GetDeviceGroup(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "group not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	users, err := s.groupUsers(r, g.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(users) > 0 {
		writeError(w, http.StatusConflict, "the group is in use by "+strings.Join(users, ", ")+"; change those first")
		return
	}
	if err := s.store.DeleteDeviceGroup(ctx, g.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device_group.deleted", "", "", fmt.Sprintf("device group %q deleted", g.Name))
	w.WriteHeader(http.StatusNoContent)
}
