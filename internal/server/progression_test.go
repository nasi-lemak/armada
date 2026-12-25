package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestRolloutGatesAndOverride(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "op@vendor.com", Role: api.RoleOperator, Password: "operator-password"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "op@vendor.com", Password: "operator-password"}, &lr)
	op := lr.Token

	// Three devices; the release only fits one of them (arm64).
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	keys := map[string]string{}
	for _, arch := range []string{"amd64", "amd64", "arm64"} {
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: arch}}, &er)
		keys[er.DeviceKey] = arch
	}
	beat := func(version string) (offered int) {
		for k, arch := range keys {
			var hr api.HeartbeatResponse
			call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: arch}, Packages: map[string]string{"app": version}}, &hr)
			if hr.Update != nil {
				offered++
			}
		}
		return offered
	}
	beat("1.0")
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "riscv64") // fits nobody
	var d api.Deployment
	call(t, ts, op, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{5, 100}, StageDurationSeconds: 60, AutoAdvance: true, MaxFailureRate: 0.5}}, &d)
	if n := beat("1.0"); n != 0 {
		t.Fatalf("offered a release that fits nobody to %d devices", n)
	}

	// The soak time passes with an empty canary: held, with an event, not advanced.
	clock = clock.Add(time.Hour)
	beat("1.0")
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Tick(context.Background()) // a second tick doesn't log it again
	var det deploymentDetail
	call(t, ts, op, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
	if det.Deployment.StageIndex != 0 || !strings.HasPrefix(det.Deployment.StatusReason, "blocked: cohort:") {
		t.Fatalf("empty canary: stage %d %q", det.Deployment.StageIndex, det.Deployment.StatusReason)
	}
	if p := det.Progression; p == nil || p.CanAdvance || p.Final || p.Blocked == "" {
		t.Fatalf("progression %+v", det.Progression)
	}
	if n := countEvents(det.Events, "deployment.blocked"); n != 1 {
		t.Fatalf("%d deployment.blocked events", n)
	}

	// By hand: refused with the failed gates; an operator can't override;
	// an admin needs a reason.
	var conflict gateConflict
	if c := callAny(t, ts, op, "POST", "/api/v1/deployments/"+d.ID+"/advance", nil, &conflict); c != 409 || len(conflict.Gates) == 0 || conflict.Gates[0].Gate != "cohort" {
		t.Fatalf("advance without evidence: %d %+v", c, conflict)
	}
	if c := call(t, ts, op, "POST", "/api/v1/deployments/"+d.ID+"/advance", api.DeploymentOpRequest{Override: true, Reason: "tested by hand on the bench"}, nil); c != 403 {
		t.Fatalf("operator override: %d", c)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/deployments/"+d.ID+"/advance", api.DeploymentOpRequest{Override: true}, nil); c != 400 {
		t.Fatalf("override without a reason: %d", c)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/deployments/"+d.ID+"/pause", api.DeploymentOpRequest{Override: true, Reason: "not an advance at all"}, nil); c != 400 {
		t.Fatalf("override on pause: %d", c)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/deployments/"+d.ID+"/advance", api.DeploymentOpRequest{Override: true, Reason: "tested by hand on the bench"}, &d); c != 200 || d.StageIndex != 1 {
		t.Fatalf("admin override: %d %+v", c, d)
	}
	call(t, ts, op, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
	if n := countEvents(det.Events, "deployment.override"); n != 1 {
		t.Fatalf("%d override events", n)
	}
	for _, e := range det.Events {
		if e.Type == "deployment.override" && (!strings.Contains(e.Message, "tested by hand on the bench") || !strings.Contains(e.Message, "cohort:") || e.Actor == "") {
			t.Fatalf("override event doesn't say who, why and what: %+v", e)
		}
	}
}

func TestCanaryNeedsVerifiedSuccess(t *testing.T) {
	s, ts := setup(t)
	clock := time.Now().UTC()
	s.now = func() time.Time { return clock }
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var keys []string
	for range 4 {
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
		keys = append(keys, er.DeviceKey)
	}
	hb := func(k, v string) *api.UpdateInstruction {
		var hr api.HeartbeatResponse
		call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": v}}, &hr)
		return hr.Update
	}
	for _, k := range keys {
		hb(k, "1.0")
	}
	rel := upload(t, ts, "app", "2.0.0")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{1, 100}, StageDurationSeconds: 60, AutoAdvance: true, MaxFailureRate: 0.5, MinStageDevices: 2, ObserveSeconds: 600}}, &d)
	// A 1% stage of four devices still gets two (MinStageDevices): at
	// least two, and more only when devices share the cutoff's bucket (the
	// stage widens to whole buckets), never everyone.
	var canary []string
	for _, k := range keys {
		if hb(k, "1.0") != nil {
			canary = append(canary, k)
		}
	}
	if len(canary) < 2 || len(canary) == len(keys) {
		t.Fatalf("canary of %d devices, want 2 (more only on a bucket tie, never all %d)", len(canary), len(keys))
	}
	// canary[0] and any tied extras install and are observed together;
	// canary[1] is the one that ends up failing.
	installed := append([]string{canary[0]}, canary[2:]...)
	hbAll := func(v string) {
		for _, k := range installed {
			hb(k, v)
		}
	}
	status := func() *api.Deployment {
		var det deploymentDetail
		call(t, ts, admin, "GET", "/api/v1/deployments/"+d.ID, nil, &det)
		return det.Deployment
	}
	// One (with any tied extras) installs and is observed for 10 minutes; the soak time is up but
	// it isn't verified yet.
	hbAll("2.0.0")
	clock = clock.Add(5 * time.Minute)
	hbAll("2.0.0")
	s.Tick(context.Background())
	if got := status(); got.StageIndex != 0 || !strings.HasPrefix(got.StatusReason, "blocked: successes: 0 of 1") {
		t.Fatalf("advanced before the success was verified: %d %q", got.StageIndex, got.StatusReason)
	}
	// Observation over, but the other canary device is still installing:
	// the default allows no unresolved devices.
	clock = clock.Add(6 * time.Minute)
	hbAll("2.0.0")
	report := func(k, status, msg string) {
		if c := call(t, ts, k, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: d.ID, ReleaseID: rel.ID, Status: status, Message: msg}, nil); c/100 != 2 {
			t.Fatalf("report %s: %d", status, c)
		}
	}
	report(canary[1], api.UpdateInstalling, "")
	s.Tick(context.Background())
	if got := status(); got.StageIndex != 0 || !strings.HasPrefix(got.StatusReason, "blocked: unresolved:") {
		t.Fatalf("advanced with a device mid-install: %d %q", got.StageIndex, got.StatusReason)
	}
	// It fails: that resolves it, and 1 failure in 2 (or more) is within the
	// 50% limit.
	report(canary[1], api.UpdateFailed, "postinst exited 1")
	s.Tick(context.Background())
	if got := status(); got.StageIndex != 1 || got.StatusReason != "" {
		t.Fatalf("not advanced with the evidence in: %d %q", got.StageIndex, got.StatusReason)
	}
}

func countEvents(es []*api.Event, typ string) int {
	n := 0
	for _, e := range es {
		if e.Type == typ {
			n++
		}
	}
	return n
}

func uploadFor(t *testing.T, ts *httptest.Server, pkg, version, os, arch string) api.Release {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("package", pkg)
	mw.WriteField("version", version)
	mw.WriteField("os", os)
	mw.WriteField("arch", arch)
	fw, _ := mw.CreateFormFile("file", "a.bin")
	fw.Write([]byte("payload " + version))
	mw.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/releases", &buf)
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var res uploadResult
	if resp.StatusCode != 201 || json.NewDecoder(resp.Body).Decode(&res) != nil {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	return *res.Release
}

// callAny is call, decoding the response (into out, if given) whatever its
// status. An empty body (204) leaves out as it was.
func callAny(t *testing.T, ts *httptest.Server, token, method, path string, in, out any) int {
	t.Helper()
	var body bytes.Buffer
	if in != nil {
		json.NewEncoder(&body).Encode(in)
	}
	req, _ := http.NewRequest(method, ts.URL+path, &body)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out == nil {
		return resp.StatusCode
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// A stage that has just started is sized once, however many devices check
// in while that runs; each gets the same answer as a check-in afterwards,
// including the widening that makes a small stage hold enough devices.
func TestStageSizedOnceForConcurrentCheckIns(t *testing.T) {
	s, ts := setup(t)
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	const n = 30
	keys := make([]string, n)
	beat := func(k string) bool {
		var hr api.HeartbeatResponse
		if c := call(t, ts, k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Packages: map[string]string{"app": "1.0"}}, &hr); c != 200 {
			t.Errorf("heartbeat: %d", c)
		}
		return hr.Update != nil
	}
	for i := range keys {
		var er api.EnrollResponse
		call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
		keys[i] = er.DeviceKey
		beat(keys[i]) // online, on 1.0
	}
	rel := uploadFor(t, ts, "app", "2.0.0", "linux", "amd64")
	var d api.Deployment
	call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{
		Stages: []int{1, 100}, StageDurationSeconds: 60, MinStageDevices: 5}}, &d)
	s.stageCutoffs.Delete(d.ID) // as after a restart: the stage isn't sized yet

	var runs atomic.Int32
	testCohortHook = func() {
		runs.Add(1)
		time.Sleep(300 * time.Millisecond) // long enough for every check-in to arrive
	}
	t.Cleanup(func() { testCohortHook = nil })
	offered := make([]bool, n)
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Add(1)
		go func() { defer wg.Done(); offered[i] = beat(k) }()
	}
	wg.Wait()
	if r := runs.Load(); r != 1 {
		t.Fatalf("the stage was sized %d times for %d concurrent check-ins, want once", r, n)
	}
	testCohortHook = nil
	got := 0
	for i, k := range keys {
		if offered[i] {
			got++
		}
		// An offer, once made, is repeated; a device left out stays out.
		if again := beat(k); again != offered[i] {
			t.Errorf("device %d: offered %v during the burst, %v after", i, offered[i], again)
		}
	}
	// 1% of 30 is nobody: the stage is widened to hold at least 5.
	if got < 5 || got == n {
		t.Errorf("%d of %d devices offered the update in a 1%% stage of at least 5", got, n)
	}
}
