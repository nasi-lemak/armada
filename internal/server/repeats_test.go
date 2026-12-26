package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// The same enrollment attempt sent again gets the same device and key,
// however often and in whatever order, and nothing else does.
func TestEnrollmentAttemptRepeated(t *testing.T) {
	_, ts := setup(t)
	var tok, other api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &tok)
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &other)
	enroll := func(token, attempt string) (r api.EnrollResponse, code int) {
		code = callAny(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: token, Attempt: attempt, Name: "kiosk", Info: api.DeviceInfo{OS: "linux"}}, &r)
		return r, code
	}
	attempt := "ea_" + strings.Repeat("5", 64)
	first, code := enroll(tok.Token, attempt)
	if code != 200 {
		t.Fatal(code)
	}
	for range 3 {
		if again, code := enroll(tok.Token, attempt); code != 200 || again != first {
			t.Fatalf("again: %d %+v, first %+v", code, again, first)
		}
	}
	if _, code := enroll(tok.Token, "ea_"+strings.Repeat("6", 64)); code != 403 {
		t.Fatalf("another attempt with a used token: %d", code)
	}
	if _, code := enroll(tok.Token, "guess"); code != 400 {
		t.Fatalf("a secret that can be guessed: %d", code)
	}
	if r, code := enroll(other.Token, attempt); code != 200 || r.DeviceID == first.DeviceID || r.DeviceKey == first.DeviceKey {
		t.Fatalf("the same attempt with another token is another enrollment: %d %+v", code, r)
	}
	var list []api.EnrollmentToken
	call(t, ts, admin, "GET", "/api/v1/tokens", nil, &list)
	for _, x := range list {
		if x.Uses != 1 {
			t.Fatalf("token used %d times", x.Uses)
		}
	}
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=device.enrolled", nil, &evs)
	if len(evs) != 2 {
		t.Fatalf("%d enrollments in the log for 2 devices", len(evs))
	}

	// Once the device has another key, its enrollment can't be repeated: it
	// would hand out a key that no longer works, or worse.
	hb := func(key string) (hr api.HeartbeatResponse) {
		t.Helper()
		if c := call(t, ts, key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, &hr); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		return hr
	}
	hb(first.DeviceKey)
	call(t, ts, admin, "POST", "/api/v1/devices/"+first.DeviceID+"/rotate-key", nil, nil)
	key := hb(first.DeviceKey).NewDeviceKey
	if key == "" {
		t.Fatal("no new key")
	}
	hb(key)
	if _, code := enroll(tok.Token, attempt); code != 403 {
		t.Fatalf("enrollment repeated after the key changed: %d", code)
	}
	hb(key)
}

// Android makes a new hardware key for every try. The latest try's counts,
// until the device has checked in with one.
func TestEnrollmentAttemptHardwareKey(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	if err := s.CreateToken(ctx, &api.EnrollmentToken{ID: "tok_1", MaxUses: 1, CreatedAt: now}, "th"); err != nil {
		t.Fatal(err)
	}
	enroll := func(hw string) (string, error) {
		d := &api.Device{ID: newID("dev"), Name: "tablet", EnrolledAt: now, LastSeenAt: now, Attestation: &api.DeviceAttestation{BootState: hw}}
		err := s.Enroll(ctx, "th", d, "", hw, now, store.EnrollOptions{Attempt: "at", KeyHash: func(id string) string { return "kh" + id }})
		return d.ID, err
	}
	id, err := enroll("hw1")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := enroll("hw2"); err != nil || again != id {
		t.Fatalf("%s %v", again, err)
	}
	if d, _ := s.GetDevice(ctx, id); d.Attestation.BootState != "hw2" {
		t.Fatalf("attestation %+v", d.Attestation)
	}
	if _, err := enroll(""); err == nil {
		t.Fatal("the hardware key was taken off")
	}
	if err := s.RecordCheckIn(ctx, id, store.CheckIn{At: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll("hw3"); err == nil {
		t.Fatal("the hardware key of a device in use was replaced")
	}
}

// An update that was offered and is no longer wanted is settled as such: it
// counts neither as a failure nor as something still to wait for.
func TestOfferedUpdateNoLongerWanted(t *testing.T) {
	_, ts := setup(t)
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &er)
	version := "1.0"
	hb := func(busy bool) *api.UpdateInstruction {
		var hr api.HeartbeatResponse
		call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}, Busy: busy, Packages: map[string]string{"app": version}}, &hr)
		return hr.Update
	}
	rollout := func(v string) string {
		var d api.Deployment
		rel := uploadFor(t, ts, "app", v, "linux", "amd64")
		call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID, Strategy: &api.Strategy{Stages: []int{100}, CompleteWhenFinished: true}}, &d)
		return d.ID
	}
	type detail struct {
		Deployment  api.Deployment
		Updates     []*api.DeviceUpdate
		Progression api.Progression
	}
	get := func(id string) (d detail) {
		call(t, ts, admin, "GET", "/api/v1/deployments/"+id, nil, &d)
		return d
	}
	a := rollout("1.1")
	if u := hb(false); u == nil || u.Version != "1.1" {
		t.Fatalf("offered %+v", u)
	}
	b := rollout("1.2")
	hb(true) // it may be installing 1.1: nothing is settled yet
	if u := get(a).Updates[0]; u.Status != api.UpdatePending {
		t.Fatalf("while busy: %s", u.Status)
	}
	if u := hb(false); u == nil || u.Version != "1.2" {
		t.Fatalf("offered %+v", u)
	}
	d := get(a)
	if u := d.Updates[0]; u.Status != api.UpdateCancelled || !strings.Contains(u.Message, "1.2") {
		t.Fatalf("%s %q", u.Status, u.Message)
	}
	if st := d.Deployment.Stats; st.Cancelled != 1 || st.Pending != 0 || st.FailureRate != 0 || d.Progression.Cohort.Cancelled != 1 {
		t.Fatalf("stats %+v cohort %+v", st, d.Progression.Cohort)
	}
	// The newer rollout is stopped before the device took it: its offer is
	// settled too, and the older one, still running, applies again.
	call(t, ts, admin, "POST", "/api/v1/deployments/"+b+"/abort", nil, nil)
	if u := get(b).Updates[0]; u.Status != api.UpdateCancelled || !strings.Contains(u.Message, "stopped") {
		t.Fatalf("%s %q", u.Status, u.Message)
	}
	if u := hb(false); u == nil || u.Version != "1.1" {
		t.Fatalf("offered %+v", u)
	}
	if u := get(a).Updates[0]; u.Status != api.UpdatePending {
		t.Fatalf("offered again: %s", u.Status)
	}
	// A device that had begun installing a stopped rollout's update says how
	// it ended, and that is what counts.
	version = "1.2"
	var u api.DeviceUpdate
	if c := call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/updates", api.UpdateReport{DeploymentID: b, Status: api.UpdateSucceeded}, &u); c != 200 || u.Status != api.UpdateSucceeded {
		t.Fatalf("late success: %d %s", c, u.Status)
	}
	hb(false)
	if u := get(a).Updates[0]; u.Status != api.UpdateCancelled || !strings.Contains(u.Message, "already runs a newer version") {
		t.Fatalf("%s %q", u.Status, u.Message)
	}
}
