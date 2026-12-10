package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestConfigDrift(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(t.TempDir(), "kiosk")
	cfg := &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(),
		ManagedConfig: map[string]ManagedConfigTarget{"kiosk": {Dir: dir}}}
	a := newTestAgent(t, h, cfg)
	clock := time.Now()
	a.Now = func() time.Time { return clock }
	later := func() { clock = clock.Add(driftCheckEvery + time.Second) }
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var p api.ConfigProfile
	h.admin("POST", "/api/v1/config-profiles", api.ConfigProfile{Name: "kiosk", Kind: api.ConfigFiles, Target: "kiosk", Enabled: true,
		Files: []api.ConfigFile{{Name: "kiosk.conf", Content: "url = https://shop.example\n"}, {Name: "extra.conf", Content: "x = 1\n"}}}, &p)
	checkIn(t, a) // applies
	checkIn(t, a) // reports applied
	conf := filepath.Join(dir, "kiosk.conf")
	drift := func() api.ConfigDriftReport {
		var rep api.ConfigDriftReport
		h.admin("GET", "/api/v1/config/drift", nil, &rep)
		return rep
	}
	if rep := drift(); rep.Devices != 1 || rep.Compliant != 1 || len(rep.Items) != 0 {
		t.Fatalf("before drift: %+v", rep)
	}

	// Someone edits the file on the device: the agent notices at its next
	// check, and the server has it put back.
	os.WriteFile(conf, []byte("url = https://elsewhere.example\n"), 0o644)
	checkIn(t, a) // not checked yet: too soon
	if s := a.state.get().Config["files:kiosk"]; s.Status != api.ConfigApplied {
		t.Fatalf("checked drift too soon: %+v", s)
	}
	later()
	checkIn(t, a) // reports drifted; the reply restores it
	if got := readFile(t, conf); got != "url = https://shop.example" {
		t.Fatalf("not restored: %q", got)
	}
	rep := drift()
	if len(rep.Items) != 1 || rep.Items[0].State != api.ConfigDrifted || !rep.Items[0].Restoring || rep.Items[0].Message != "changed on the device: kiosk.conf" || rep.Compliant != 0 {
		t.Fatalf("drift report: %+v", rep)
	}
	var evs []api.Event
	h.admin("GET", "/api/v1/events?type=config.drifted", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "changed on the device: kiosk.conf; restoring") {
		t.Fatalf("events: %+v", evs)
	}
	checkIn(t, a) // reports it applied again
	if rep := drift(); len(rep.Items) != 0 || rep.Compliant != 1 {
		t.Fatalf("after restore: %+v", rep)
	}

	// A profile that only reports drift leaves the device alone.
	p.OnDrift = api.DriftReport
	h.admin("PUT", "/api/v1/config-profiles/"+p.ID, p, nil)
	os.Remove(filepath.Join(dir, "extra.conf"))
	later()
	checkIn(t, a)
	checkIn(t, a)
	if _, err := os.Stat(filepath.Join(dir, "extra.conf")); err == nil {
		t.Fatal("restored although the profile only reports drift")
	}
	rep = drift()
	if len(rep.Items) != 1 || rep.Items[0].State != api.ConfigDrifted || rep.Items[0].Restoring || rep.Compliant != 0 || rep.Items[0].Message != "changed on the device: extra.conf (deleted)" {
		t.Fatalf("report-only drift: %+v", rep)
	}
	h.admin("GET", "/api/v1/events?type=config.drifted", nil, &evs)
	if len(evs) != 2 || !strings.Contains(evs[0].Message, "extra.conf (deleted); left as is") {
		t.Fatalf("events: %+v", evs)
	}
	h.admin("GET", "/api/v1/config-profiles/"+p.ID, nil, &p)
	if p.Compliance[api.ConfigDrifted] != 1 {
		t.Errorf("compliance: %v", p.Compliance)
	}
	// Putting the file back by hand clears it.
	os.WriteFile(filepath.Join(dir, "extra.conf"), []byte("x = 1\n"), 0o644)
	later()
	checkIn(t, a)
	if rep := drift(); len(rep.Items) != 0 {
		t.Fatalf("after fixing by hand: %+v", rep)
	}
}

// Files applied by an older agent (no hashes recorded) are checked once
// against the profile, without rewriting or reloading them.
func TestConfigDriftAfterUpgrade(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(t.TempDir(), "kiosk")
	reloads := filepath.Join(t.TempDir(), "reloads")
	cfg := &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(),
		ManagedConfig: map[string]ManagedConfigTarget{"kiosk": {Dir: dir, ReloadCommand: []string{"/bin/sh", "-c", "echo r >> " + reloads}}}}
	a := newTestAgent(t, h, cfg)
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	h.admin("POST", "/api/v1/config-profiles", api.ConfigProfile{Name: "kiosk", Kind: api.ConfigFiles, Target: "kiosk", Enabled: true,
		Files: []api.ConfigFile{{Name: "kiosk.conf", Content: "url = https://shop.example\n"}}}, nil)
	checkIn(t, a)
	checkIn(t, a)
	forget := func() { // as an older agent would have left it
		a.state.update(func(s *State) {
			c := s.Config["files:kiosk"]
			c.FileHashes = nil
			s.Config["files:kiosk"] = c
		})
	}
	reloadCount := func() int { b, _ := os.ReadFile(reloads); return strings.Count(string(b), "r") }

	forget()
	checkIn(t, a)
	if s := a.state.get().Config["files:kiosk"]; len(s.FileHashes) != 1 || s.Status != api.ConfigApplied {
		t.Fatalf("not verified: %+v", s)
	}
	if n := reloadCount(); n != 1 {
		t.Errorf("verifying reloaded the application: %d reloads", n)
	}

	// Changed while the old agent ran: restored on upgrade.
	forget()
	os.WriteFile(filepath.Join(dir, "kiosk.conf"), []byte("url = https://elsewhere.example\n"), 0o644)
	checkIn(t, a)
	if got := readFile(t, filepath.Join(dir, "kiosk.conf")); got != "url = https://shop.example" {
		t.Fatalf("not restored: %q", got)
	}
	if s := a.state.get().Config["files:kiosk"]; len(s.FileHashes) != 1 {
		t.Fatalf("hashes after restore: %+v", s)
	}
	checkIn(t, a) // reports it
	var rep api.ConfigDriftReport
	h.admin("GET", "/api/v1/config/drift", nil, &rep)
	if len(rep.Items) != 0 {
		t.Fatalf("drift after upgrade: %+v", rep)
	}
}
