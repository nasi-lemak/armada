package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// trialRig is a fleet whose devices apply configuration as agents do.
type trialRig struct {
	*incidentRig
	has  map[string][]api.ConfigState
	fail map[string]string // devices that can't apply new configuration, and why
	off  map[string]bool
}

func newTrialRig(t *testing.T) *trialRig {
	r := &trialRig{incidentRig: newIncidentRig(t), has: map[string][]api.ConfigState{}, fail: map[string]string{}, off: map[string]bool{}}
	r.enroll(t, map[string]string{"customer": "acme"}, nil, "a1", "a2", "a3")
	r.enroll(t, map[string]string{"customer": "globex"}, nil, "g1", "g2")
	r.beatAll(t)
	return r
}

// beatAll checks every device in twice: what one is told, it reports next.
func (r *trialRig) beatAll(t *testing.T) {
	t.Helper()
	for range 2 {
		for n := range r.keys {
			if r.off[n] {
				continue
			}
			states := r.has[n]
			if states == nil {
				states = []api.ConfigState{}
			}
			var resp api.HeartbeatResponse
			if c := call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Config: states}, &resp); c != 200 {
				t.Fatalf("heartbeat: %d", c)
			}
			if resp.Config == nil {
				continue
			}
			next := slices.DeleteFunc(slices.Clone(states), func(st api.ConfigState) bool { _, ok := resp.Config.Desired[st.Key]; return !ok })
			for _, it := range resp.Config.Items {
				next = slices.DeleteFunc(next, func(st api.ConfigState) bool { return st.Key == it.Key })
				st := api.ConfigState{Key: it.Key, Hash: it.Hash, Status: api.ConfigApplied, ProfileID: it.ProfileID, UpdatedAt: r.clock()}
				if why := r.fail[n]; why != "" {
					st.Status, st.Message = api.ConfigFailed, why
				}
				next = append(next, st)
			}
			r.has[n] = next
		}
	}
}

// later lets time pass in steps short enough that nobody seems offline.
func (r *trialRig) later(t *testing.T, d time.Duration) {
	t.Helper()
	for ; d > 0; d -= 30 * time.Second {
		r.pass(30 * time.Second)
		r.beatAll(t)
		if err := r.s.evaluateTrials(t.Context(), r.clock()); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *trialRig) get(t *testing.T, id string) api.ConfigProfile {
	t.Helper()
	var p api.ConfigProfile
	if c := call(t, r.ts, admin, "GET", "/api/v1/config-profiles/"+id, nil, &p); c != 200 {
		t.Fatalf("profile: %d", c)
	}
	return p
}

// with returns the devices whose configuration has the hash of a profile's files.
func (r *trialRig) with(t *testing.T, p api.ConfigProfile) string {
	t.Helper()
	it, err := renderConfig(&p, &api.Device{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for n, states := range r.has {
		for _, st := range states {
			if st.Key == it.Key && st.Hash == it.Hash {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func trialProfile(content string) api.ConfigProfile {
	return api.ConfigProfile{Name: "kiosk", Kind: api.ConfigFiles, Target: "kiosk", Enabled: true, Files: []api.ConfigFile{{Name: "a.conf", Content: content}}}
}

func TestConfigTrial(t *testing.T) {
	r := newTrialRig(t)
	const everyone = "a1,a2,a3,g1,g2"
	save := func(p api.ConfigProfile) (out api.ConfigProfile) {
		t.Helper()
		method, path := "POST", "/api/v1/config-profiles"
		if p.ID != "" {
			method, path = "PUT", path+"/"+p.ID
		}
		if c := call(t, r.ts, admin, method, path, p, &out); c != 200 && c != 201 {
			t.Fatalf("save: %d", c)
		}
		r.beatAll(t)
		return out
	}
	v1 := save(trialProfile("one\n"))
	if got := r.with(t, v1); got != everyone || v1.Trial != nil {
		t.Fatalf("without a trial: %s %+v", got, v1.Trial)
	}

	// Two devices of two customers get the change; the preview names the same.
	v2 := v1
	v2.Files, v2.Trial = trialProfile("two\n").Files, &api.ConfigTrial{Devices: 2, Minutes: 10}
	var pv api.ConfigPreview
	call(t, r.ts, admin, "POST", "/api/v1/config-profiles/preview", api.ConfigPreviewRequest{Profile: v2}, &pv)
	r.pass(time.Second)
	v2 = save(v2)
	if v2.Trial == nil || len(v2.Trial.DeviceIDs) != 2 || v2.Trial.State != api.ConfigTrialRunning || v2.Trial.Previous == nil {
		t.Fatalf("trial: %+v", v2.Trial)
	}
	trial := r.with(t, v2)
	var named []string
	for _, d := range pv.Trial {
		named = append(named, d.Name)
	}
	slices.Sort(named)
	if strings.Join(named, ",") != trial || !strings.Contains(trial, "a") || !strings.Contains(trial, ",g") {
		t.Errorf("tried on %s, preview said %v", trial, named)
	}
	if n := len(strings.Split(r.with(t, v1), ",")); n != 3 {
		t.Errorf("others: %d keep the version before", n)
	}
	r.later(t, 9*time.Minute)
	if r.get(t, v2.ID).Trial == nil {
		t.Fatal("ended before its time")
	}
	r.later(t, 2*time.Minute)
	if p := r.get(t, v2.ID); p.Trial != nil || r.with(t, v2) != everyone {
		t.Fatalf("after it did well: %+v, on %s", p.Trial, r.with(t, v2))
	}

	// A device that can't apply it stops the change; the others never see it.
	bad := v2
	bad.Files, bad.Trial = trialProfile("bad\n").Files, &api.ConfigTrial{DeviceIDs: []string{r.ids["a1"], r.ids["g2"]}, Minutes: 10}
	r.fail["g2"] = "reload: exit status 1"
	r.pass(time.Second)
	bad = save(bad)
	r.later(t, time.Hour)
	p := r.get(t, bad.ID)
	if p.Trial == nil || p.Trial.State != api.ConfigTrialHeld || p.Trial.Reason != "g2 couldn't apply it (reload: exit status 1)" || r.with(t, v2) != "a2,a3,g1" {
		t.Fatalf("held: %+v; %s", p.Trial, r.with(t, v2))
	}
	var at api.Attention
	call(t, r.ts, admin, "GET", "/api/v1/attention", nil, &at)
	if !slices.ContainsFunc(at.Items, func(it api.AttentionItem) bool {
		return it.Kind == "config_trial" && strings.Contains(it.Detail, "kiosk: g2 couldn't")
	}) {
		t.Errorf("not among what needs attention: %+v", at.Items)
	}
	// A correction tried out while it is held: the others still keep v2, the
	// version that was everywhere, not the one that failed.
	fixed := bad
	fixed.Files, fixed.Trial = trialProfile("fixed\n").Files, &api.ConfigTrial{DeviceIDs: []string{r.ids["a1"]}, Minutes: 10}
	r.pass(time.Second)
	fixed = save(fixed)
	if r.with(t, fixed) != "a1" || r.with(t, v2) != "a2,a3,g1,g2" {
		t.Errorf("correction on %s, version before on %s", r.with(t, fixed), r.with(t, v2))
	}
	// Going back undoes it there as well, and is kept in the history.
	r.fail = map[string]string{}
	r.pass(time.Second)
	if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles/"+fixed.ID+"/trial/undo", nil, nil); c != 200 || r.get(t, fixed.ID).Trial != nil {
		t.Fatalf("undo: %d", c)
	}
	r.beatAll(t)
	if r.with(t, v2) != everyone {
		t.Errorf("after going back: %s", r.with(t, v2))
	}
	var vs []api.ConfigProfileVersion
	call(t, r.ts, admin, "GET", "/api/v1/config-profiles/"+fixed.ID+"/versions", nil, &vs)
	if vs[0].Note != "trial undone: back to the version before" {
		t.Errorf("history: %+v", vs[0])
	}
	if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles/"+fixed.ID+"/trial/finish", nil, nil); c != 409 {
		t.Errorf("finish without a trial: %d", c)
	}

	// A device that goes silent stops it too: the change may have cut it off.
	cut := v2
	cut.Files, cut.Trial = trialProfile("cut\n").Files, &api.ConfigTrial{DeviceIDs: []string{r.ids["a2"]}, Minutes: 10}
	r.pass(time.Second)
	cut = save(cut)
	r.off["a2"] = true
	r.later(t, 20*time.Minute)
	if p = r.get(t, cut.ID); p.Trial == nil || p.Trial.State != api.ConfigTrialHeld || p.Trial.Reason != "a2 went silent" {
		t.Fatalf("silent: %+v", p.Trial)
	}
	// It can't be tried on a device that is offline; "everyone" is possible.
	again := cut
	again.Trial = &api.ConfigTrial{DeviceIDs: []string{r.ids["a2"]}}
	if c := call(t, r.ts, admin, "PUT", "/api/v1/config-profiles/"+cut.ID, again, nil); c != 400 {
		t.Errorf("tried on an offline device: %d", c)
	}
	if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles/"+cut.ID+"/trial/finish", nil, nil); c != 200 || r.get(t, cut.ID).Trial != nil {
		t.Fatalf("finish: %d", c)
	}
	r.beatAll(t)
	if got := r.with(t, cut); got != everyone {
		t.Errorf("after finishing by hand: %s", got)
	}
}

// A new profile has no version before: other devices get nothing, and undoing
// the trial disables it. Saving again without a trial is for everyone.
func TestConfigTrialOfNewProfile(t *testing.T) {
	r := newTrialRig(t)
	p := trialProfile("new\n")
	p.Trial = &api.ConfigTrial{}
	if c := call(t, r.ts, admin, "POST", "/api/v1/config-profiles", p, &p); c != 201 || p.Trial == nil || len(p.Trial.DeviceIDs) != 1 || p.Trial.Minutes != trialDefaultMinutes {
		t.Fatalf("create: %d %+v", c, p.Trial)
	}
	r.beatAll(t)
	if got := r.with(t, p); len(got) != 2 {
		t.Errorf("tried on %q", got)
	}
	var undone api.ConfigProfile
	call(t, r.ts, admin, "POST", "/api/v1/config-profiles/"+p.ID+"/trial/undo", nil, &undone)
	r.beatAll(t)
	if undone.Enabled || r.with(t, p) != "" {
		t.Errorf("undone: %+v, on %q", undone, r.with(t, p))
	}
	// A client that sends back what it read doesn't restart a trial.
	r.pass(time.Second)
	p.Enabled = true
	if c := call(t, r.ts, admin, "PUT", "/api/v1/config-profiles/"+p.ID, api.ConfigProfile{Name: p.Name, Kind: p.Kind, Target: p.Target, Files: p.Files, Enabled: true, Trial: p.Trial}, &undone); c != 200 || undone.Trial != nil {
		t.Errorf("echoed trial: %d %+v", c, undone.Trial)
	}
}
