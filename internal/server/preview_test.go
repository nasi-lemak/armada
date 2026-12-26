package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestDeploymentPreview(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) { c.RolloutApproval = "second-person"; c.UnapprovedMaxPercent = 10 })
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }

	// An arm64 build of myapp 2.0.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"package": "myapp", "version": "2.0.0", "os": "linux", "arch": "arm64"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "a.bin")
	fw.Write([]byte("payload"))
	mw.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/releases", &buf)
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("upload: %v %v", err, resp.Status)
	}
	var up uploadResult
	json.NewDecoder(resp.Body).Decode(&up)
	resp.Body.Close()
	rel := up.Release

	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	ids := map[string]string{}
	add := func(name, arch, version string) {
		var er api.EnrollResponse
		info := api.DeviceInfo{OS: "linux", Arch: arch}
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: info}, &er)
		pk := map[string]string{}
		if version != "" {
			pk["myapp"] = version
		}
		call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: info, Packages: pk}, nil)
		ids[name] = er.DeviceID
	}
	add("gone", "arm64", "1.0.0")
	clock = clock.Add(time.Hour) // "gone" is offline from here on
	add("old", "arm64", "1.0.0")
	add("fresh", "arm64", "")
	add("done", "arm64", "2.0.0")
	add("ahead", "arm64", "3.0.0")
	add("intel", "amd64", "1.0.0")
	add("broken", "arm64", "1.0.0")
	add("held", "arm64", "1.0.0")
	call(t, ts, admin, "POST", "/api/v1/devices/"+ids["broken"]+"/lifecycle", api.LifecycleRequest{State: api.LifecycleRepair}, nil)
	end := clock.Add(2 * time.Hour)
	if code := call(t, ts, admin, "POST", "/api/v1/maintenance", api.Maintenance{Name: "Shop refit", Selector: api.Selector{DeviceIDs: []string{ids["held"]}},
		StartsAt: clock.Add(-time.Minute), EndsAt: &end}, nil); code != 201 {
		t.Fatalf("maintenance: %d", code)
	}
	// An older rollout of the package still targets acme.
	old := upload(t, ts, "myapp", "1.5.0")
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{Name: "myapp 1.5", ReleaseID: old.ID,
		Selector: api.Selector{Labels: map[string]string{"customer": "acme"}}, Strategy: &api.Strategy{Stages: []int{5, 100}}}, nil)

	preview := func(sel api.Selector, strat *api.Strategy) api.DeploymentPreview {
		t.Helper()
		var p api.DeploymentPreview
		if code := call(t, ts, admin, "POST", "/api/v1/deployments/preview", api.CreateDeploymentRequest{ReleaseID: rel.ID, Selector: sel, Strategy: strat}, &p); code != 200 {
			t.Fatalf("preview: %d", code)
		}
		return p
	}
	p := preview(api.Selector{Labels: map[string]string{"customer": "acme"}}, &api.Strategy{Stages: []int{25, 100}})
	got := map[string]string{}
	var order []string
	for _, d := range p.Devices {
		got[d.Name] = d.Outcome + ": " + d.Reason
		order = append(order, d.Name)
	}
	want := map[string]string{
		"old":    "update: 1.0.0 → 2.0.0",
		"fresh":  "update: installs 2.0.0",
		"gone":   "later: offline; gets it when it checks in",
		"held":   "later: in maintenance (Shop refit) until " + end.Format("2006-01-02 15:04 MST"),
		"done":   "skip: already on 2.0.0",
		"ahead":  "skip: runs a newer version (3.0.0); allow downgrades to install it",
		"intel":  "skip: built for linux/arm64, the device is linux/amd64",
		"broken": "skip: in repair: no updates",
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
	if p.Matched != 8 || p.Update != 2 || p.Later != 2 || p.Skip != 4 || p.FirstStage != 1 || p.FirstStagePercent != 25 {
		t.Errorf("counts: %+v", p)
	}
	if strings.Join(order, ",") != "fresh,old,gone,held,ahead,broken,done,intel" {
		t.Errorf("order: %v", order)
	}
	notes := strings.Join(p.Notes, " | ")
	if !p.NeedsApproval || !strings.Contains(notes, "first stage (25%) is above the 10% allowed") ||
		!strings.Contains(notes, `takes over from "myapp 1.5", which still targets 4 of these devices`) {
		t.Errorf("notes: %s", notes)
	}
	// Downgrades allowed: "ahead" would get it too. A small canary needs no approval.
	p = preview(api.Selector{DeviceIDs: []string{ids["ahead"]}}, &api.Strategy{Stages: []int{5, 100}, AllowDowngrade: true})
	if p.Update != 1 || p.Devices[0].Reason != "3.0.0 → 2.0.0" || p.NeedsApproval {
		t.Errorf("downgrade: %+v", p)
	}
	if p := preview(api.Selector{Labels: map[string]string{"customer": "nobody"}}, nil); p.Matched != 0 || len(p.Notes) == 0 || p.Notes[0] != "No device matches the selector." {
		t.Errorf("no match: %+v", p)
	}
	// Nothing is created.
	var deps []api.Deployment
	call(t, ts, admin, "GET", "/api/v1/deployments", nil, &deps)
	if len(deps) != 1 {
		t.Errorf("preview created deployments: %d", len(deps))
	}
	if code := call(t, ts, admin, "POST", "/api/v1/deployments/preview", api.CreateDeploymentRequest{ReleaseID: "rel_nope"}, nil); code != 400 {
		t.Errorf("unknown release: %d", code)
	}
}

// The preview says what is worth a look first, about the devices that would
// get the release and only those, and starting it is held to what was seen.
func TestPreviewChecks(t *testing.T) {
	r := newIncidentRig(t)
	bad := upload(t, r.ts, "pos", "2.0.0")
	pkgs := map[string]string{"pos": "1.0.0"}
	r.enroll(t, map[string]string{"customer": "acme"}, pkgs, "a1", "a2", "a3")
	r.enroll(t, map[string]string{"customer": "globex"}, pkgs, "g1")
	r.enroll(t, map[string]string{"customer": "globex"}, map[string]string{"pos": "2.0.0"}, "g2-has-it")
	beat := func(n string, m api.Metrics, health ...api.CheckResult) {
		v := "1.0.0"
		if n == "g2-has-it" {
			v = "2.0.0"
		}
		if c := call(t, r.ts, r.keys[n], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"pos": v}, Metrics: m, Health: health}, nil); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
	}
	// a1 failed this release before, a2 has no room, a3 is in trouble, and
	// so is a device that would be skipped.
	var dep api.Deployment
	call(t, r.ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: bad.ID, Selector: api.Selector{DeviceIDs: []string{r.ids["a1"]}}, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}, &dep)
	beat("a1", api.Metrics{})
	if c := call(t, r.ts, r.keys["a1"], "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: dep.ID, Status: api.UpdateRolledBack, Message: "exit status 3"}, nil); c != 200 {
		t.Fatalf("report: %d", c)
	}
	call(t, r.ts, admin, "POST", "/api/v1/deployments/"+dep.ID+"/abort", nil, nil)
	broken := api.CheckResult{Name: "disk /", Kind: "disk_space", Status: api.HealthCritical, Message: "99% used"}
	beat("a2", api.Metrics{DiskTotalBytes: 1000, DiskFreeBytes: 1})
	beat("a3", api.Metrics{DiskTotalBytes: 1 << 40, DiskFreeBytes: 1 << 39}, broken)
	beat("g2-has-it", api.Metrics{DiskTotalBytes: 1000, DiskFreeBytes: 1}, broken)

	req := api.CreateDeploymentRequest{ReleaseID: bad.ID, Strategy: &api.Strategy{Stages: []int{100}, MaxFailureRate: 1}}
	preview := func() (api.DeploymentPreview, map[string]api.PreviewCheck) {
		t.Helper()
		var p api.DeploymentPreview
		if c := call(t, r.ts, admin, "POST", "/api/v1/deployments/preview", req, &p); c != 200 {
			t.Fatalf("preview: %d", c)
		}
		by := map[string]api.PreviewCheck{}
		for _, k := range p.Checks {
			by[k.Title] = k
		}
		return p, by
	}
	p, by := preview()
	for title, dev := range map[string]string{
		"pos 2.0.0 already failed on 1 of these devices": "a1",
		"1 device may not have room":                     "a2",
		"1 device has a critical health problem now":     "a3",
		"Every device gets it at once":                   "",
		"It doesn't stop by itself when updates fail":    "",
	} {
		if k, ok := by[title]; !ok || strings.Join(k.DeviceNames, ",") != dev {
			t.Errorf("%q: %+v", title, by)
		}
	}
	if len(p.Checks) != 5 || !strings.Contains(p.Checks[0].Detail, "exit status 3") || !p.WholeFleet || p.Matched != 5 {
		t.Errorf("%+v", p)
	}
	if len(p.Customers) != 2 || p.Customers[0] != (api.PreviewCustomer{Customer: "acme", Devices: 3}) || p.Customers[1].Devices != 1 {
		t.Errorf("customers: %+v", p.Customers)
	}
	// Careful stages: only the hint about watching devices is left of the
	// strategy; a freeze of one customer shows up.
	req.Strategy = &api.Strategy{Stages: []int{25, 100}, MaxFailureRate: 0.2, AutoAdvance: true}
	req.Selector = api.Selector{Labels: map[string]string{"customer": "globex"}}
	call(t, r.ts, admin, "POST", "/api/v1/freezes", map[string]any{"reason": "stocktake", "selector": req.Selector}, nil)
	p, by = preview()
	if len(p.Checks) != 2 || by["1 device is frozen: they get nothing until the freeze is lifted"].Count != 1 || p.Checks[1].Severity != api.AttentionInfo || p.WholeFleet {
		t.Errorf("careful: %+v", p.Checks)
	}
	req.Strategy.ObserveSeconds = 300
	if p, _ = preview(); len(p.Checks) != 1 {
		t.Errorf("watching devices: %+v", p.Checks)
	}

	for _, sel := range []api.Selector{{DeviceIDs: []string{r.ids["a2"]}}, {Channel: "stable"}, {Labels: map[string]string{"customer": "*"}}} {
		was := req.Selector
		req.Selector = sel
		if p, _ := preview(); p.WholeFleet {
			t.Errorf("%+v isn't the whole fleet", sel)
		}
		req.Selector = was
	}

	// Another device joined since the preview: nothing starts.
	expect := p.Matched
	req.Expect = &expect
	r.enroll(t, map[string]string{"customer": "globex"}, pkgs, "g3")
	var before, after []api.Deployment
	call(t, r.ts, admin, "GET", "/api/v1/deployments", nil, &before)
	if c := call(t, r.ts, admin, "POST", "/api/v1/deployments", req, nil); c != 409 {
		t.Errorf("other devices than previewed: %d", c)
	}
	call(t, r.ts, admin, "GET", "/api/v1/deployments", nil, &after)
	if len(after) != len(before) {
		t.Error("a refused rollout was created")
	}
	expect++
	if c := call(t, r.ts, admin, "POST", "/api/v1/deployments", req, nil); c != 201 {
		t.Errorf("as previewed: %d", c)
	}
}
