package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// crash is what a failpoint hook panics with to simulate the process dying
// at that point: nothing after it runs, and the test starts a new agent on
// the same state directory.
type crash struct{ point string }

// injectFault makes the failpoint return err (or crash, if err is nil).
func injectFault(t *testing.T, point string, err error) {
	t.Helper()
	h := func(p string) error {
		if p != point {
			return nil
		}
		if err == nil {
			panic(crash{p})
		}
		return err
	}
	faultHook.Store(&h)
	t.Cleanup(func() { faultHook.Store(nil) })
}

func clearFaults() { faultHook.Store(nil) }

// crashed runs fn and reports whether it stopped at a simulated crash.
func crashed(fn func()) (c bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			c = true
		}
	}()
	fn()
	return false
}

// pkgRig is a package managed by shell commands: the "installed version"
// is a file the install and rollback commands write and the version
// command reads.
type pkgRig struct {
	t       *testing.T
	dir     string
	cfg     *Config
	pkgDir  string
	verFile string
}

func newPkgRig(t *testing.T, reboot bool) *pkgRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	stateRetryDelay = time.Millisecond
	t.Cleanup(func() { stateRetryDelay = time.Second })
	r := &pkgRig{t: t, dir: t.TempDir()}
	r.verFile = filepath.Join(r.dir, "app-version")
	r.pkgDir = filepath.Join(r.dir, "packages", "app")
	os.WriteFile(r.verFile, []byte("1.0"), 0o600)
	pc := PackageConfig{
		VersionCommand:  []string{"/bin/sh", "-c", "cat " + r.verFile},
		InstallCommand:  []string{"/bin/sh", "-c", `printf %s "$ARMADA_VERSION" > ` + r.verFile},
		RollbackCommand: []string{"/bin/sh", "-c", `printf %s "$ARMADA_PREVIOUS_VERSION" > ` + r.verFile},
		HealthCommand:   []string{"/bin/sh", "-c", "true"},
		HealthRetries:   1,
		RebootRequired:  reboot,
	}
	if reboot {
		// An A/B image: installing writes the inactive slot; the reboot
		// switches to it.
		pc.InstallCommand = []string{"/bin/sh", "-c", `printf %s "$ARMADA_VERSION" > ` + r.verFile + ".next"}
	}
	r.cfg = &Config{ServerURL: "http://127.0.0.1:1", EnrollmentToken: "et_x", StateDir: r.dir, AllowExec: true,
		CommandTimeout: Duration{10 * time.Second}, Packages: map[string]PackageConfig{"app": pc}}
	a := r.agent()
	os.MkdirAll(r.pkgDir, 0o700)
	os.WriteFile(filepath.Join(r.pkgDir, "1.0"), []byte("v1"), 0o600)
	if err := a.state.update(func(s *State) {
		s.Installed["app"] = InstalledPackage{Version: "1.0", Artifact: filepath.Join(r.pkgDir, "1.0")}
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

// agent starts an agent on the rig's state directory (a restart).
func (r *pkgRig) agent() *Agent {
	r.t.Helper()
	a, err := New(r.cfg, quietLog())
	if err != nil {
		r.t.Fatalf("agent can't start on the state left behind: %v", err)
	}
	a.Reboot = func(context.Context) error {
		// The bootloader switches to the new image.
		if b, err := os.ReadFile(r.verFile + ".next"); err == nil {
			os.WriteFile(r.verFile, b, 0o600)
		}
		return nil
	}
	return a
}

func (r *pkgRig) download() string {
	p := filepath.Join(r.dir, fmt.Sprintf("download-%d", time.Now().UnixNano()))
	os.WriteFile(p, []byte("v2"), 0o600)
	return p
}

func (r *pkgRig) version() string { b, _ := os.ReadFile(r.verFile); return string(b) }

var update2 = api.UpdateInstruction{DeploymentID: "d1", ReleaseID: "r2", Package: "app", Version: "2.0"}

// invariants hold whatever happened: the state on disk loads, records a
// version that is really installed, keeps the artifact rollback needs, and
// never reports success the record doesn't back.
func (r *pkgRig) invariants(a *Agent) {
	r.t.Helper()
	st := mustLoad(r.t, r.dir).get()
	inst := st.Installed["app"]
	if inst.Version != "1.0" && inst.Version != "2.0" {
		r.t.Fatalf("installed record %+v", inst)
	}
	if inst.Version == "1.0" {
		if _, err := os.Stat(filepath.Join(r.pkgDir, "1.0")); err != nil {
			r.t.Fatal("the artifact rollback needs is gone")
		}
	}
	for _, rep := range st.Outbox {
		if rep.Status == api.UpdateSucceeded && inst.Version != "2.0" {
			r.t.Fatalf("success queued for 2.0 but %s is recorded", inst.Version)
		}
	}
	if st.Installed["app"].Version == "2.0" && r.version() != "2.0" {
		r.t.Fatalf("recorded 2.0 but %q is installed", r.version())
	}
}

// Every failpoint on the way to installing a package: an injected error
// ends in a clear outcome; a crash leaves state a restarted agent can use,
// and offering the update again installs it.
func TestInstallFailpoints(t *testing.T) {
	for _, c := range []struct {
		point string
		// outcome of an injected error
		status, msg string
	}{
		{"stage", api.UpdateFailed, "injected"},
		{"install", api.UpdateRolledBack, "rolled back to 1.0"},
		{"installed", api.UpdateRolledBack, "rolled back to 1.0"},
		{"record", api.UpdateFailed, "could not record"},
	} {
		t.Run(c.point+"/error", func(t *testing.T) {
			r := newPkgRig(t, false)
			a := r.agent()
			injectFault(t, c.point, errors.New("injected"))
			status, msg := a.installPackage(t.Context(), update2, r.download())
			if status != c.status || !strings.Contains(msg, c.msg) {
				t.Fatalf("got %s %q, want %s ~%q", status, msg, c.status, c.msg)
			}
			r.invariants(a)
			if status == api.UpdateRolledBack && r.version() != "1.0" {
				t.Fatalf("rolled back but %q is installed", r.version())
			}
		})
		t.Run(c.point+"/crash", func(t *testing.T) {
			r := newPkgRig(t, false)
			a := r.agent()
			injectFault(t, c.point, nil)
			if !crashed(func() { a.installPackage(t.Context(), update2, r.download()) }) {
				t.Fatal("did not reach the failpoint")
			}
			clearFaults()
			a = r.agent() // restart
			r.invariants(a)
			// The server offers the update again; it installs.
			if status, msg := a.installPackage(t.Context(), update2, r.download()); status != api.UpdateSucceeded {
				t.Fatalf("retry after the crash: %s %q", status, msg)
			}
			r.invariants(a)
			if got := mustLoad(t, r.dir).get().Installed["app"]; got.Version != "2.0" || got.PreviousVersion != "1.0" {
				t.Fatalf("after retry: %+v", got)
			}
		})
	}
	// The rollback itself fails: reported as failed, saying so.
	t.Run("rollback/error", func(t *testing.T) {
		r := newPkgRig(t, false)
		a := r.agent()
		h := func(p string) error {
			if p == "install" || p == "rollback" {
				return errors.New("injected " + p)
			}
			return nil
		}
		faultHook.Store(&h)
		t.Cleanup(clearFaults)
		status, msg := a.installPackage(t.Context(), update2, r.download())
		if status != api.UpdateFailed || !strings.Contains(msg, "rollback also failed") {
			t.Fatalf("got %s %q", status, msg)
		}
		r.invariants(a)
	})
}

// A/B (reboot) updates: a crash before the reboot, or after it before the
// outcome is saved, is settled by the next start.
func TestRebootFailpoints(t *testing.T) {
	t.Run("reboot/error", func(t *testing.T) {
		r := newPkgRig(t, true)
		a := r.agent()
		injectFault(t, "reboot", errors.New("injected"))
		status, msg := a.installPackage(t.Context(), update2, r.download())
		if status != api.UpdateRolledBack || !strings.Contains(msg, "reboot failed") {
			t.Fatalf("got %s %q", status, msg)
		}
		if a.state.get().PendingReboot != nil {
			t.Fatal("pending reboot left behind")
		}
		r.invariants(a)
	})
	t.Run("reboot/crash", func(t *testing.T) {
		// Saved the pending reboot, then died before rebooting: the device
		// comes back on the old image, and says so.
		r := newPkgRig(t, true)
		a := r.agent()
		injectFault(t, "reboot", nil)
		if !crashed(func() { a.installPackage(t.Context(), update2, r.download()) }) {
			t.Fatal("did not reach the failpoint")
		}
		clearFaults()
		a = r.agent()
		a.finishRebootUpdate(t.Context())
		st := mustLoad(t, r.dir).get()
		if st.PendingReboot != nil || len(st.Outbox) == 0 || st.Outbox[len(st.Outbox)-1].Status != api.UpdateRolledBack {
			t.Fatalf("after restart: pending %+v outbox %+v", st.PendingReboot, st.Outbox)
		}
		r.invariants(a)
	})
	t.Run("reboot-finish/crash", func(t *testing.T) {
		// Rebooted into 2.0, then died before saving the outcome: the next
		// start checks again and reports success once.
		r := newPkgRig(t, true)
		a := r.agent()
		if status, _ := a.installPackage(t.Context(), update2, r.download()); status != "" {
			t.Fatalf("install before reboot: %s", status)
		}
		a = r.agent() // after the reboot
		injectFault(t, "reboot-finish", nil)
		if !crashed(func() { a.finishRebootUpdate(t.Context()) }) {
			t.Fatal("did not reach the failpoint")
		}
		clearFaults()
		if mustLoad(t, r.dir).get().PendingReboot == nil {
			t.Fatal("pending reboot lost in the crash")
		}
		a = r.agent()
		a.finishRebootUpdate(t.Context())
		st := mustLoad(t, r.dir).get()
		n := 0
		for _, rep := range st.Outbox {
			if rep.Status == api.UpdateSucceeded {
				n++
			}
		}
		if st.PendingReboot != nil || n != 1 || st.Installed["app"].Version != "2.0" {
			t.Fatalf("after restart: pending %+v, %d successes, installed %+v", st.PendingReboot, n, st.Installed["app"])
		}
		r.invariants(a)
	})
	t.Run("reboot-finish/error", func(t *testing.T) {
		r := newPkgRig(t, true)
		a := r.agent()
		a.installPackage(t.Context(), update2, r.download())
		a = r.agent()
		injectFault(t, "reboot-finish", errors.New("disk full"))
		a.finishRebootUpdate(t.Context())
		if a.state.get().PendingReboot == nil {
			t.Fatal("the pending reboot was dropped though its outcome wasn't saved")
		}
		clearFaults()
		a.finishRebootUpdate(t.Context())
		if st := mustLoad(t, r.dir).get(); st.PendingReboot != nil || st.Installed["app"].Version != "2.0" {
			t.Fatalf("second try: %+v", st)
		}
	})
}

// Agent self-update (supervised): a crash before the supervisor is asked
// to switch leaves the running agent in charge and the update reported.
func TestSelfUpdateFailpoints(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	download := func() string {
		p := filepath.Join(t.TempDir(), "new-agent")
		os.WriteFile(p, []byte("#!/bin/sh\necho armada-agent 9.9.9\n"), 0o755)
		return p
	}
	for _, point := range []string{"selfupdate-staged", "selfupdate-pending"} {
		t.Run(point+"/crash", func(t *testing.T) {
			a, dir := supervisedAgent(t)
			a.Reexec = func(string) error { t.Fatal("restarted into the new agent"); return nil }
			injectFault(t, point, nil)
			if !crashed(func() { a.selfUpdate(t.Context(), apiUpdate("9.9.9"), download()) }) {
				t.Fatal("did not reach the failpoint")
			}
			clearFaults()
			if _, err := os.Stat(activationPath(dir)); !os.IsNotExist(err) {
				t.Fatal("the supervisor was asked to switch")
			}
			// The supervisor restarts the same (old) agent.
			a2, err := New(a.cfg, quietLog())
			if err != nil {
				t.Fatal(err)
			}
			if err := a2.checkSelfUpdateOnStart(); err != nil {
				t.Fatal(err)
			}
			st := a2.state.get()
			if st.SelfUpdate != nil {
				t.Fatal("pending self-update left behind")
			}
			if point == "selfupdate-pending" && (len(st.Outbox) != 1 || st.Outbox[0].Status != api.UpdateRolledBack) {
				t.Fatalf("outbox %+v", st.Outbox)
			}
		})
		t.Run(point+"/error", func(t *testing.T) {
			a, dir := supervisedAgent(t)
			a.Reexec = func(string) error { t.Fatal("restarted into the new agent"); return nil }
			injectFault(t, point, errors.New("injected"))
			if err := a.selfUpdate(t.Context(), apiUpdate("9.9.9"), download()); err == nil {
				t.Fatal("no error")
			}
			if a.state.get().SelfUpdate != nil {
				t.Fatal("pending self-update left behind after an error")
			}
			if _, err := os.Stat(activationPath(dir)); !os.IsNotExist(err) {
				t.Fatal("the supervisor was asked to switch")
			}
		})
	}
}

// A package changed outside Armada: rollback goes to what the device ran,
// and isn't handed the artifact of a different version.
func TestPreviousVersionChangedOutside(t *testing.T) {
	r := newPkgRig(t, false)
	os.WriteFile(r.verFile, []byte("1.5"), 0o600) // installed by hand
	envFile := filepath.Join(r.dir, "rollback-env")
	pc := r.cfg.Packages["app"]
	pc.InstallCommand = []string{"/bin/sh", "-c", "exit 1"}
	pc.RollbackCommand = []string{"/bin/sh", "-c", `printf '%s|%s' "$ARMADA_PREVIOUS_VERSION" "$ARMADA_PREVIOUS_ARTIFACT" > ` + envFile}
	r.cfg.Packages["app"] = pc
	a := r.agent()
	status, msg := a.installPackage(t.Context(), update2, r.download())
	if status != api.UpdateRolledBack || !strings.Contains(msg, "rolled back to 1.5") {
		t.Fatalf("got %s %q", status, msg)
	}
	if b, _ := os.ReadFile(envFile); string(b) != "1.5|" {
		t.Fatalf("rollback saw %q, want version 1.5 and no artifact", b)
	}
}
