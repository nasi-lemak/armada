package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func doctorByTitle(checks []DoctorCheck) map[string]DoctorCheck {
	out := map[string]DoctorCheck{}
	for _, c := range checks {
		out[c.Title] = c
	}
	return out
}

func expectDoctor(t *testing.T, got map[string]DoctorCheck, title, status, text string) {
	t.Helper()
	c, ok := got[title]
	if !ok {
		t.Errorf("%s: missing (have %v)", title, got)
		return
	}
	if c.Status != status || !strings.Contains(c.Detail, text) {
		t.Errorf("%s: %s %q, want %s containing %q", title, c.Status, c.Detail, status, text)
	}
}

func TestDoctor(t *testing.T) {
	h := newHarness(t)
	state := t.TempDir()
	os.Chmod(state, 0o700)
	cfg := &Config{EnrollmentToken: h.token(), StateDir: state, ManagedConfig: map[string]ManagedConfigTarget{
		"kiosk": {Dir: filepath.Join(t.TempDir(), "kiosk")}, "nowhere": {Dir: "/proc/armada-doctor/x"}},
		Packages: map[string]PackageConfig{"myapp": {InstallCommand: []string{"/bin/sh", "-c", "true"}, HealthCommand: []string{"no-such-health-check"}}}}
	a := newTestAgent(t, h, cfg)
	doctor := func() map[string]DoctorCheck {
		c := *cfg
		return doctorByTitle(Doctor(context.Background(), &c, filepath.Join(t.TempDir(), "agent.json")))
	}

	got := doctor()
	expectDoctor(t, got, "Config file", DoctorInfo, "No config file")
	expectDoctor(t, got, "Enrollment", DoctorInfo, "enrolls with its token")
	expectDoctor(t, got, "Server", DoctorOK, "Reached in")
	expectDoctor(t, got, "Clock", DoctorOK, "Within a minute")
	expectDoctor(t, got, "State directory", DoctorOK, "writable and private")
	expectDoctor(t, got, "Managed config kiosk", DoctorOK, "is writable")
	expectDoctor(t, got, "Managed config nowhere", DoctorFail, "Can't write to /proc/armada-doctor")
	expectDoctor(t, got, "Package myapp", DoctorFail, "Can't find no-such-health-check")
	if _, ok := got["Device key"]; ok {
		t.Error("checked a key before enrolling")
	}

	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	got = doctor()
	id := a.state.get().DeviceID
	expectDoctor(t, got, "Enrollment", DoctorOK, "Enrolled as "+id)
	expectDoctor(t, got, "Device key", DoctorOK, "as "+a.cfg.Name)

	// Others can read the key.
	os.Chmod(state, 0o755)
	expectDoctor(t, doctor(), "State directory", DoctorWarn, "readable by other users (mode 755)")
	os.Chmod(state, 0o700)

	// A damaged state file: recoverable from the backup, or not.
	primary := filepath.Join(state, "state.json")
	good, _ := os.ReadFile(primary)
	os.WriteFile(primary, []byte(`{"device_id": "dev_`), 0o600)
	expectDoctor(t, doctor(), "State directory", DoctorWarn, "restores it from state.json.bak")
	bak, _ := os.ReadFile(primary + ".bak")
	os.WriteFile(primary+".bak", []byte("junk"), 0o600)
	expectDoctor(t, doctor(), "State directory", DoctorFail, "state.json and its backup are damaged")
	os.WriteFile(primary, good, 0o600)
	os.WriteFile(primary+".bak", bak, 0o600)

	// Deleted on the server: the key no longer works.
	h.admin("DELETE", "/api/v1/devices/"+id, nil, nil)
	got = doctor()
	expectDoctor(t, got, "Device key", DoctorFail, "doesn't accept this device's key")
	if !strings.Contains(got["Device key"].Fix, "state.json aside") {
		t.Errorf("fix: %q", got["Device key"].Fix)
	}

	// No token and not enrolled.
	c := *cfg
	c.EnrollmentToken, c.StateDir = "", t.TempDir()
	expectDoctor(t, doctorByTitle(Doctor(context.Background(), &c, "x")), "Enrollment", DoctorFail, "no enrollment token")

	// Bad settings stop it early.
	c = Config{ServerURL: "fleet.example.com"}
	got = doctorByTitle(Doctor(context.Background(), &c, "x"))
	expectDoctor(t, got, "Settings", DoctorFail, "server_url must start with http:// or https://")
}

func TestDoctorServerProblems(t *testing.T) {
	// A certificate this device doesn't trust.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	cfg := &Config{ServerURL: tlsSrv.URL, StateDir: t.TempDir(), EnrollmentToken: "t"}
	got := doctorByTitle(Doctor(context.Background(), cfg, "x"))
	expectDoctor(t, got, "Server", DoctorFail, "isn't signed by a CA this device trusts")
	if !strings.Contains(got["Server"].Fix, "ca_cert") {
		t.Errorf("fix: %q", got["Server"].Fix)
	}

	// A clock 10 minutes off; and something that isn't Armada.
	skewed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(http.TimeFormat))
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
		}
	}))
	defer skewed.Close()
	cfg = &Config{ServerURL: skewed.URL, StateDir: t.TempDir(), EnrollmentToken: "t"}
	got = doctorByTitle(Doctor(context.Background(), cfg, "x"))
	expectDoctor(t, got, "Clock", DoctorFail, "about 10 minutes ahead of the server's")

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) }))
	defer portal.Close()
	cfg = &Config{ServerURL: portal.URL, StateDir: t.TempDir(), EnrollmentToken: "t"}
	expectDoctor(t, doctorByTitle(Doctor(context.Background(), cfg, "x")), "Server", DoctorFail, "answered 302 Found")

	cfg = &Config{ServerURL: "http://fleet.example.com", StateDir: t.TempDir(), EnrollmentToken: "t"}
	expectDoctor(t, doctorByTitle(Doctor(context.Background(), cfg, "x")), "Server URL", DoctorWarn, "plain HTTP")
}
