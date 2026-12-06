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
		!strings.Contains(notes, `takes over from "myapp 1.5", which still targets 4 devices`) {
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
