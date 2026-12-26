package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// A configuration change says what it does to which devices before it is
// saved, and the devices then do just that.
func TestConfigPreview(t *testing.T) {
	r := newIncidentRig(t)
	pkgs := map[string]string{}
	r.enroll(t, map[string]string{"customer": "acme", "site": "a"}, pkgs, "a1", "a2")
	r.enroll(t, map[string]string{"customer": "globex"}, pkgs, "g1")
	has := map[string][]api.ConfigState{}
	// beat checks a device in as an agent would: it applies what it is sent
	// and removes what it should no longer have.
	beat := func(n string) *api.ConfigSync {
		t.Helper()
		var resp api.HeartbeatResponse
		states := has[n]
		if states == nil {
			states = []api.ConfigState{}
		}
		if c := call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Config: states}, &resp); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		if resp.Config == nil {
			return nil
		}
		next := slices.DeleteFunc(slices.Clone(states), func(st api.ConfigState) bool { _, ok := resp.Config.Desired[st.Key]; return !ok })
		for _, it := range resp.Config.Items {
			next = slices.DeleteFunc(next, func(st api.ConfigState) bool { return st.Key == it.Key })
			next = append(next, api.ConfigState{Key: it.Key, Hash: it.Hash, Status: api.ConfigApplied, ProfileID: it.ProfileID})
		}
		has[n] = next
		return resp.Config
	}
	all := []string{"a1", "a2", "g1"}
	sync := func() {
		for _, n := range all {
			beat(n)
		}
	}
	sync()
	preview := func(p api.ConfigProfile, del bool) (out api.ConfigPreview, checks string) {
		t.Helper()
		if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles/preview", api.ConfigPreviewRequest{Profile: p, Delete: del}, &out); c != 200 {
			t.Fatalf("preview: %d", c)
		}
		for _, k := range out.Checks {
			checks += k.Severity + ": " + k.Title + " [" + strings.Join(k.DeviceNames, ",") + "]\n"
		}
		return out, checks
	}
	conf := func(content string) []api.ConfigFile {
		return []api.ConfigFile{{Name: "app.conf", Content: content, Template: true}}
	}

	// New, for everyone.
	base := api.ConfigProfile{Name: "base", Kind: api.ConfigFiles, Target: "app", Enabled: true, Files: conf("site={{index .Device.Labels \"site\"}}\n")}
	p, checks := preview(base, false)
	if p.Matched != 3 || p.Apply != 3 || !p.WholeFleet || len(p.Devices) != 3 || !strings.Contains(checks, "3 devices change within seconds") || !strings.Contains(p.Diff, "+site=") {
		t.Errorf("new: %+v\n%s", p, checks)
	}
	if len(p.Customers) != 2 || p.Customers[0] != (api.PreviewCustomer{Customer: "acme", Devices: 2}) {
		t.Errorf("customers: %+v", p.Customers)
	}
	var ps []api.ConfigProfile
	if call(t, r.ts, admin, "GET", "/api/v1/config-profiles", nil, &ps); len(ps) != 0 {
		t.Fatal("a preview saved the profile")
	}
	call(t, r.ts, admin, "POST", "/api/v1/config-profiles", base, &base)
	sync()

	// One customer's own profile takes over there; the base then loses to it.
	acme := api.ConfigProfile{Name: "acme", Kind: api.ConfigFiles, Target: "app", Enabled: true, Priority: 5, Files: conf("acme\n"),
		Selector: api.Selector{Labels: map[string]string{"customer": "acme"}}}
	if p, _ = preview(acme, false); p.Change != 2 || p.Apply != 0 || p.WholeFleet || p.Devices[0].Reason != `takes over from "base"` {
		t.Errorf("takes over: %+v", p)
	}
	call(t, r.ts, admin, "POST", "/api/v1/config-profiles", acme, &acme)
	sync()
	edit := base
	edit.Files = conf("new\n")
	p, checks = preview(edit, false)
	if p.Matched != 3 || p.Change != 1 || p.Devices[0].Name != "g1" || !strings.Contains(checks, "warning: Another profile wins on 2 devices [a1,a2]") || !strings.Contains(p.Diff, "+new") {
		t.Errorf("overridden: %+v\n%s", p, checks)
	}
	// Renaming it changes nothing on the devices.
	edit = base
	edit.Name = "basis"
	if p, checks = preview(edit, false); len(p.Devices) != 0 || p.Same != 1 {
		t.Errorf("rename: %+v\n%s", p, checks)
	}
	// Deleting: acme's devices go back to the base, others lose it.
	if p, _ = preview(api.ConfigProfile{ID: acme.ID}, true); p.Change != 2 || p.Remove != 0 || p.Devices[0].Reason != `goes back to "base"` {
		t.Errorf("delete acme: %+v", p)
	}
	if p, _ = preview(api.ConfigProfile{ID: base.ID}, true); p.Remove != 1 || p.Change != 0 || p.Devices[0].Name != "g1" {
		t.Errorf("delete base: %+v", p)
	}
	if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles/preview", api.ConfigPreviewRequest{Profile: api.ConfigProfile{ID: "cfg_nope"}, Delete: true}, nil); c != 404 {
		t.Errorf("unknown: %d", c)
	}

	// A field no device has is refused; one that fails on some devices is
	// shown, and those devices keep what they have.
	typo := base
	typo.Files = conf("{{.Device.Nmae}}\n")
	if c := call(t, r.ts, admin, "PUT", "/api/v1/config-profiles/"+base.ID, typo, nil); c != 400 {
		t.Errorf("typo saved: %d", c)
	}
	edit = base
	edit.Files = conf("{{slice (index .Device.Labels \"site\") 0 1}}\n")
	p, checks = preview(edit, false)
	if p.Broken != 1 || !strings.Contains(checks, "critical: The files can't be filled in for 1 device [g1]") {
		t.Errorf("broken: %+v\n%s", p, checks)
	}
	before := has["g1"]
	edit.UpdatedAt = base.UpdatedAt
	if c := call(t, r.ts, admin, "PUT", "/api/v1/config-profiles/"+base.ID, edit, nil); c != 200 {
		t.Fatalf("save: %d", c)
	}
	if got := beat("g1"); got != nil || len(has["g1"]) != 1 {
		t.Errorf("a profile that can't be filled in changed the device: %+v", got)
	}
	// Also when something else changes there at the same time.
	other := api.ConfigProfile{Name: "other", Kind: api.ConfigFiles, Target: "other", Enabled: true, Files: conf("x\n")}
	call(t, r.ts, admin, "POST", "/api/v1/config-profiles", other, nil)
	beat("g1")
	if len(has["g1"]) != 2 || has["g1"][0].Hash != before[0].Hash {
		t.Errorf("configuration removed: %+v", has["g1"])
	}
	var det struct {
		Config []DeviceConfigView `json:"config"`
	}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.ids["g1"], nil, &det)
	if len(det.Config) != 2 || det.Config[0].Status != api.ConfigFailed || !strings.Contains(det.Config[0].Message, "nothing changes here") {
		t.Errorf("device page: %+v", det.Config)
	}
}
