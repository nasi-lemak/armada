package server

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// handlePreviewConfigProfile says what saving (or deleting) a profile would
// change on which devices. It changes nothing.
func (s *Server) handlePreviewConfigProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.ConfigPreviewRequest
	if !readJSONLimit(w, r, &req, 4*maxConfigBytes) {
		return
	}
	p := &req.Profile
	asked := p.Trial
	p.Trial = nil
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	var old *api.ConfigProfile
	if p.ID != "" {
		if old, err = s.store.GetConfigProfile(ctx, p.ID); errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "profile not found")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
	}
	if req.Delete {
		if old == nil {
			writeError(w, http.StatusBadRequest, "say which profile (id) would be deleted")
			return
		}
		p = old
	} else {
		if !s.groupExists(w, r, p.Selector) {
			return
		}
		if err := validateConfigProfile(p); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		p.UpdatedAt = s.now()
	}
	after := slices.DeleteFunc(slices.Clone(profiles), func(q *api.ConfigProfile) bool { return q.ID == p.ID })
	if !req.Delete {
		after = append(after, p)
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	for _, d := range devs {
		s.decorate(d) // online or not
	}
	out := s.previewConfig(devs, old, p, profiles, after)
	if online := out.Apply + out.Change + out.Remove - out.Offline; asked != nil && asked.StartedAt == nil && !req.Delete {
		t, err := s.planTrial(ctx, asked, p, out, devs, s.now())
		var ve validationError
		if errors.As(err, &ve) {
			out.Checks = append(out.Checks, api.PreviewCheck{Severity: api.AttentionWarning, Title: "It can't be tried out first", Detail: upperFirst(ve.Error()) + "."})
		} else if err != nil {
			s.internalError(w, err)
			return
		} else if t != nil {
			for _, d := range devs {
				if slices.Contains(t.DeviceIDs, d.ID) {
					out.Trial = append(out.Trial, api.ConfigPreviewDevice{ID: d.ID, Name: d.Name})
				}
			}
		}
	} else if online > 1 {
		out.Checks = append(out.Checks, api.PreviewCheck{Severity: api.AttentionInfo, Title: fmt.Sprintf("%d devices change within seconds, all at once", online)})
	}
	if len(out.Devices) > previewDeviceLimit {
		out.Devices = out.Devices[:previewDeviceLimit]
	}
	if !req.Delete {
		out.Diff = unifiedDiff("now", "after saving", profileText(old), profileText(p), 3)
	}
	writeJSON(w, http.StatusOK, out)
}

// upperFirst makes an error message the start of a sentence.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// previewConfig compares what every device should have with the profiles
// before and after a change of p (old: p as it is saved now, or nil).
func (s *Server) previewConfig(devs []*api.Device, old, p *api.ConfigProfile, before, after []*api.ConfigProfile) *api.ConfigPreview {
	out := &api.ConfigPreview{Checks: []api.PreviewCheck{}, Devices: []api.ConfigPreviewDevice{}}
	keys := []string{configKey(p.Kind, p.Target)}
	if old != nil {
		if k := configKey(old.Kind, old.Target); k != keys[0] {
			keys = append(keys, k)
		}
	}
	sel := p.Selector
	out.WholeFleet = len(sel.Labels) == 0 && len(sel.DeviceIDs) == 0 && sel.Channel == "" && sel.Group == ""
	customers := map[string]int{}
	var broken, overridden, offline []string
	var brokenWhy, winner string
	for _, d := range devs {
		if configApplies(p.Kind, d) && rollout.Matches(p.Selector, d) {
			out.Matched++
		}
		was, will := winningProfiles(before, d), winningProfiles(after, d)
		for _, k := range keys {
			b, a := was[k], will[k]
			pd := api.ConfigPreviewDevice{ID: d.ID, Name: d.Name, Key: k}
			if b == nil && a == nil {
				continue
			}
			mine := a != nil && a.ID == p.ID
			if a != nil && !mine && p.Enabled && k == keys[0] && slices.Contains(after, p) && configApplies(p.Kind, d) && rollout.Matches(p.Selector, d) {
				overridden = append(overridden, d.Name)
				winner = a.Name
			}
			var had, gets api.ConfigItem
			if b != nil {
				had, _ = renderConfig(b, d) // broken now: whatever comes is a change
			}
			if a != nil {
				var err error
				if gets, err = renderConfig(a, d); err != nil {
					if mine {
						pd.Outcome, pd.Reason = api.ConfigPreviewError, err.Error()
						broken = append(broken, d.Name)
						brokenWhy = cmp.Or(brokenWhy, err.Error())
						out.Broken++
						out.Devices = append(out.Devices, pd)
					}
					continue
				}
			}
			from := func(q *api.ConfigProfile, what string) string {
				if q.ID == p.ID {
					return ""
				}
				return what + ` "` + q.Name + `"`
			}
			switch {
			case a == nil:
				pd.Outcome, pd.Reason = api.ConfigPreviewRemove, from(b, "had")
				out.Remove++
			case b == nil:
				pd.Outcome, pd.Reason = api.ConfigPreviewApply, from(a, "from")
				out.Apply++
			case had.Hash != gets.Hash:
				pd.Outcome = api.ConfigPreviewChange
				pd.Reason = cmp.Or(from(a, "goes back to"), from(b, "takes over from"))
				out.Change++
			default:
				if mine || b.ID == p.ID {
					out.Same++
				}
				continue
			}
			customers[d.Labels[s.cfg.CustomerLabel]]++
			if d.Status != api.DeviceOnline {
				offline = append(offline, d.Name)
			}
			out.Devices = append(out.Devices, pd)
		}
	}
	out.Offline = len(offline)
	add := func(severity, title, detail string, names []string) {
		slices.Sort(names)
		out.Checks = append(out.Checks, api.PreviewCheck{Severity: severity, Title: title, Detail: detail, Count: len(names), DeviceNames: names[:min(len(names), 20)]})
	}
	if n := len(broken); n > 0 {
		add(api.AttentionCritical, "The files can't be filled in for "+plural(n, "device"), truncate(brokenWhy, 300)+". They keep what they have now.", broken)
	}
	if n := len(overridden); n > 0 {
		add(api.AttentionWarning, "Another profile wins on "+plural(n, "device"),
			fmt.Sprintf("%q configures the same thing with a higher priority, or the same and saved later. Those devices don't get this one.", winner), overridden)
	}
	if out.Matched == 0 && slices.Contains(after, p) {
		add(api.AttentionWarning, "No device matches", "Nothing changes now. Devices that match later get it when they do.", nil)
	}
	if n := len(offline); n > 0 {
		add(api.AttentionInfo, countOf(n, "device is", "devices are")+" offline", "They change when they are back.", offline)
	}
	if s.cfg.CustomerLabel != "" {
		for c, n := range customers {
			out.Customers = append(out.Customers, api.PreviewCustomer{Customer: c, Devices: n})
		}
		slices.SortFunc(out.Customers, func(a, b api.PreviewCustomer) int {
			return cmp.Or(b.Devices-a.Devices, strings.Compare(a.Customer, b.Customer))
		})
	}
	rank := map[string]int{api.ConfigPreviewError: 0, api.ConfigPreviewRemove: 1, api.ConfigPreviewChange: 2, api.ConfigPreviewApply: 3}
	slices.SortFunc(out.Devices, func(a, b api.ConfigPreviewDevice) int {
		return cmp.Or(rank[a.Outcome]-rank[b.Outcome], strings.Compare(a.Name, b.Name), strings.Compare(a.Key, b.Key))
	})
	return out
}
