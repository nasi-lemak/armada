package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// Configuration profile history: every save is kept (the last
// store.MaxConfigVersions per profile), so a change can be compared with
// earlier ones and undone.

// recordProfileVersion keeps p as the profile's newest version. old is the
// profile before this change (nil when created); if the profile was made
// before history was kept, old is recorded first so the change can be undone.
func (s *Server) recordProfileVersion(ctx context.Context, old, p *api.ConfigProfile, note string) {
	by := principalFrom(ctx).name
	if old != nil {
		if vs, err := s.store.ListConfigVersions(ctx, p.ID); err == nil && len(vs) == 0 {
			_ = s.store.AddConfigVersion(ctx, &api.ConfigProfileVersion{ProfileID: p.ID, SavedAt: old.UpdatedAt, Profile: old,
				Note: "as it was before history was kept"})
		}
	}
	if note == "" {
		note = profileChanges(old, p)
	}
	if err := s.store.AddConfigVersion(ctx, &api.ConfigProfileVersion{ProfileID: p.ID, SavedBy: by, SavedAt: s.now(), Profile: p, Note: note}); err != nil {
		s.log.Warn("could not record a configuration profile version", "profile", p.ID, "err", err)
	}
}

// profileChanges says briefly what changed between two versions.
func profileChanges(old, p *api.ConfigProfile) string {
	if old == nil {
		return "created"
	}
	var out []string
	if old.Name != p.Name {
		out = append(out, fmt.Sprintf("renamed from %q", old.Name))
	}
	if old.Enabled != p.Enabled {
		out = append(out, map[bool]string{true: "enabled", false: "disabled"}[p.Enabled])
	}
	if !sameJSON(old.Selector, p.Selector) {
		out = append(out, "devices changed")
	}
	if old.Priority != p.Priority {
		out = append(out, fmt.Sprintf("priority %d → %d", old.Priority, p.Priority))
	}
	if old.OnDrift != p.OnDrift {
		out = append(out, "on drift: "+orDefault(p.OnDrift, api.DriftRestore))
	}
	oldFiles := map[string]api.ConfigFile{}
	for _, f := range old.Files {
		oldFiles[f.Name] = f
	}
	newNames := map[string]bool{}
	for _, f := range p.Files {
		newNames[f.Name] = true
		switch of, ok := oldFiles[f.Name]; {
		case !ok:
			out = append(out, f.Name+" added")
		case of != f:
			out = append(out, f.Name+" changed")
		}
	}
	for _, f := range old.Files {
		if !newNames[f.Name] {
			out = append(out, f.Name+" removed")
		}
	}
	if !sameJSON(old.Values, p.Values) {
		out = append(out, "app settings changed")
	}
	if !sameJSON(old.SystemUpdate, p.SystemUpdate) {
		out = append(out, "OS update policy changed")
	}
	if !sameJSON(old.Agent, p.Agent) {
		out = append(out, "agent settings changed")
	}
	if len(out) == 0 {
		return "saved without changes"
	}
	return strings.Join(out, "; ")
}

func sameJSON(a, b any) bool { return string(mustJSONBytes(a)) == string(mustJSONBytes(b)) }

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// profileText writes a profile out as text, for comparing versions.
func profileText(p *api.ConfigProfile) []string {
	if p == nil {
		return nil
	}
	lines := []string{
		"name: " + p.Name,
		"configures: " + configKey(p.Kind, p.Target),
		"devices: " + selectorText(p.Selector),
		"priority: " + strconv.Itoa(p.Priority),
		"enabled: " + strconv.FormatBool(p.Enabled),
	}
	if p.Kind == api.ConfigFiles {
		lines = append(lines, "on drift: "+orDefault(p.OnDrift, api.DriftRestore))
	}
	for _, f := range p.Files {
		head := "=== file " + f.Name + " (mode " + orDefault(f.Mode, "0644")
		if f.Template {
			head += ", template"
		}
		lines = append(lines, "", head+")")
		lines = append(lines, strings.Split(strings.TrimSuffix(f.Content, "\n"), "\n")...)
	}
	for _, x := range []struct {
		name string
		v    any
		set  bool
	}{{"app settings", p.Values, p.Values != nil}, {"OS updates", p.SystemUpdate, p.SystemUpdate != nil}, {"agent settings", p.Agent, p.Agent != nil}} {
		if !x.set {
			continue
		}
		b, _ := json.MarshalIndent(x.v, "", "  ")
		lines = append(lines, "", "=== "+x.name)
		lines = append(lines, strings.Split(string(b), "\n")...)
	}
	return lines
}

func selectorText(sel api.Selector) string {
	var parts []string
	for _, k := range sortedKeys(sel.Labels) {
		parts = append(parts, k+"="+sel.Labels[k])
	}
	if sel.Channel != "" {
		parts = append(parts, "channel "+sel.Channel)
	}
	if sel.Group != "" {
		parts = append(parts, "group "+sel.Group)
	}
	if len(sel.DeviceIDs) > 0 {
		parts = append(parts, strings.Join(sel.DeviceIDs, ","))
	}
	if len(parts) == 0 {
		return "all"
	}
	return strings.Join(parts, " ")
}

// ---- handlers ----

func (s *Server) handleListConfigVersions(w http.ResponseWriter, r *http.Request) {
	vs, err := s.store.ListConfigVersions(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(vs))
}

func (s *Server) loadVersion(w http.ResponseWriter, r *http.Request, version string) (*api.ConfigProfileVersion, bool) {
	n, err := strconv.Atoi(version)
	if err != nil || n < 1 {
		writeError(w, http.StatusBadRequest, "versions are numbered from 1")
		return nil, false
	}
	v, err := s.store.GetConfigVersion(r.Context(), r.PathValue("id"), n)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such version (the last "+strconv.Itoa(store.MaxConfigVersions)+" are kept)")
		return nil, false
	} else if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	return v, true
}

func (s *Server) handleGetConfigVersion(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.loadVersion(w, r, r.PathValue("version")); ok {
		writeJSON(w, http.StatusOK, v)
	}
}

// handleDiffConfigVersion compares a version with another (?against=N;
// default the one before it).
func (s *Server) handleDiffConfigVersion(w http.ResponseWriter, r *http.Request) {
	to, ok := s.loadVersion(w, r, r.PathValue("version"))
	if !ok {
		return
	}
	against := r.URL.Query().Get("against")
	var from *api.ConfigProfileVersion
	if against != "" {
		if from, ok = s.loadVersion(w, r, against); !ok {
			return
		}
	} else if to.Version > 1 {
		var err error
		from, err = s.store.GetConfigVersion(r.Context(), to.ProfileID, to.Version-1)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, err)
			return
		}
	}
	out := api.ConfigProfileDiff{To: to.Version}
	var fromProfile *api.ConfigProfile
	if from != nil {
		out.From, fromProfile = from.Version, from.Profile
	}
	out.Diff = unifiedDiff(fmt.Sprintf("version %d", out.From), fmt.Sprintf("version %d", out.To), profileText(fromProfile), profileText(to.Profile), 3)
	writeJSON(w, http.StatusOK, out)
}

// handleRestoreConfigVersion makes a version the profile again (bringing a
// deleted profile back, too). It's saved as a new version.
func (s *Server) handleRestoreConfigVersion(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, ok := s.loadVersion(w, r, r.PathValue("version"))
	if !ok {
		return
	}
	p := *v.Profile
	old, err := s.store.GetConfigProfile(ctx, v.ProfileID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		old = nil
	case err != nil:
		s.internalError(w, err)
		return
	default:
		p.CreatedAt = old.CreatedAt
	}
	p.ID = v.ProfileID
	if p.Selector.Group != "" && !s.groupExists(w, r, p.Selector) {
		return
	}
	if err := validateConfigProfile(&p); err != nil {
		writeError(w, http.StatusBadRequest, "that version is no longer valid: "+err.Error())
		return
	}
	p.UpdatedAt = s.now()
	if err := s.store.UpsertConfigProfile(ctx, &p); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "another profile now has that name; rename it first")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	note := fmt.Sprintf("restored version %d", v.Version)
	if old == nil {
		note += " (the profile had been deleted)"
	}
	s.recordProfileVersion(ctx, old, &p, note)
	s.event(ctx, "config.restored", "", "", fmt.Sprintf("configuration profile %q: %s", p.Name, note))
	if old != nil {
		s.wakeMatching(ctx, old.Selector)
	}
	s.wakeMatching(ctx, p.Selector)
	writeJSON(w, http.StatusOK, p)
}
