package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func mustLoad(t *testing.T, dir string) *stateFile {
	t.Helper()
	sf, err := loadState(dir, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	return sf
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sf := mustLoad(t, dir)
	if err := sf.update(func(s *State) {
		s.DeviceID, s.DeviceKey = "dev_1", "dk_secret"
		s.Installed["app"] = InstalledPackage{Version: "1.0"}
		s.Config = map[string]AppliedConfig{"k": {Hash: "h", FileHashes: map[string]string{"a": "b"}}}
	}); err != nil {
		t.Fatal(err)
	}
	got := mustLoad(t, dir).get()
	if got.DeviceKey != "dk_secret" || got.Installed["app"].Version != "1.0" || got.Config["k"].FileHashes["a"] != "b" || got.Schema != stateSchema {
		t.Fatalf("reloaded %+v", got)
	}
	// get returns a deep copy.
	c := sf.get()
	c.Installed["app"] = InstalledPackage{Version: "9"}
	c.Config["k"].FileHashes["a"] = "changed"
	if s := sf.get(); s.Installed["app"].Version != "1.0" || s.Config["k"].FileHashes["a"] != "b" {
		t.Fatal("get shares maps with the stored state")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.bak")); err != nil {
		t.Fatalf("no known-good copy: %v", err)
	}
}

// A failed write leaves the state as it was, in memory and on disk.
func TestStateUpdateFailureLeavesStateUnchanged(t *testing.T) {
	dir := t.TempDir()
	sf := mustLoad(t, dir)
	if err := sf.update(func(s *State) { s.DeviceKey = "dk_old" }); err != nil {
		t.Fatal(err)
	}
	sf.writeFile = func(string, []byte) error { return errors.New("no space left on device") }
	err := sf.update(func(s *State) {
		s.DeviceKey = "dk_new"
		s.Installed["app"] = InstalledPackage{Version: "2.0"}
		s.Outbox = append(s.Outbox, api.UpdateReport{Status: api.UpdateSucceeded})
	})
	if err == nil || !strings.Contains(err.Error(), "no space") {
		t.Fatalf("update error %v", err)
	}
	if s := sf.get(); s.DeviceKey != "dk_old" || len(s.Installed) != 0 || len(s.Outbox) != 0 {
		t.Fatalf("memory changed by a failed write: %+v", s)
	}
	if s := mustLoad(t, dir).get(); s.DeviceKey != "dk_old" {
		t.Fatalf("disk changed: %+v", s)
	}
}

func TestStateCorruptPrimaryFallsBackToBackup(t *testing.T) {
	dir := t.TempDir()
	sf := mustLoad(t, dir)
	sf.update(func(s *State) { s.DeviceID, s.DeviceKey = "dev_1", "dk_1" })
	primary := filepath.Join(dir, "state.json")
	for name, junk := range map[string]string{"truncated": `{"device_id": "dev_1", "devi`, "empty": "", "not an object": `[1,2]`, "null": "null"} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(primary, []byte(junk), 0o600); err != nil {
				t.Fatal(err)
			}
			got := mustLoad(t, dir).get()
			if got.DeviceKey != "dk_1" {
				t.Fatalf("not restored from backup: %+v", got)
			}
			if b, _ := os.ReadFile(primary); !strings.Contains(string(b), "dk_1") {
				t.Fatal("primary not rewritten from the backup")
			}
			kept, _ := filepath.Glob(primary + ".corrupt-*")
			if len(kept) == 0 {
				t.Fatal("corrupt file not kept for diagnosis")
			}
			for _, k := range kept {
				os.Remove(k)
			}
		})
	}
	// Removing state.json (to enroll again) is respected: the backup is not used.
	os.Remove(primary)
	if got := mustLoad(t, dir).get(); got.DeviceKey != "" {
		t.Fatalf("removed state came back from the backup: %+v", got)
	}
}

func TestStateBothCorruptStartsFreshKeepingIdentity(t *testing.T) {
	dir := t.TempDir()
	primary := filepath.Join(dir, "state.json")
	os.WriteFile(primary, []byte(`{"schema":1,"device_id": "dev_9", "device_key": "dk_9", "signing_public_key": "pk", "installed": {"app": {"vers`), 0o600)
	os.WriteFile(primary+".bak", []byte("\x00\x00garbage"), 0o600)
	got := mustLoad(t, dir).get()
	if got.DeviceID != "dev_9" || got.DeviceKey != "dk_9" || got.SigningPublicKey != "pk" || len(got.Installed) != 0 {
		t.Fatalf("fresh state %+v", got)
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "state.json*.corrupt-*")); len(kept) != 2 {
		t.Fatalf("kept %v, want both damaged files", kept)
	}
	// Nothing to salvage: a truly fresh state (the agent enrolls again).
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, "state.json"), []byte("{{{"), 0o600)
	if got := mustLoad(t, dir2).get(); got.DeviceKey != "" {
		t.Fatalf("invented a key: %+v", got)
	}
}

// An unreadable state file (not corrupt: an I/O or permission problem) is
// an error, not a reason to start over.
func TestStateUnreadableIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "state.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(dir, quietLog()); err == nil {
		t.Fatal("loaded a state that can't be read")
	}
}

// Fields written by a newer agent survive a rolled-back agent's writes.
func TestStateKeepsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"schema": 7, "device_key": "dk", "future_thing": {"a": [1, 2]}}`), 0o600)
	sf := mustLoad(t, dir)
	if err := sf.update(func(s *State) { s.Installed["x"] = InstalledPackage{Version: "1"} }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if !strings.Contains(string(b), `"future_thing"`) || !strings.Contains(string(b), `"schema": 7`) {
		t.Fatalf("lost a newer agent's fields:\n%s", b)
	}
}

func TestWithoutReports(t *testing.T) {
	a := api.UpdateReport{DeploymentID: "a", Status: api.UpdateSucceeded}
	b := api.UpdateReport{DeploymentID: "b", Status: api.UpdateFailed}
	c := api.UpdateReport{DeploymentID: "c", Status: api.UpdateFailed}
	// A report queued while the flush was running (c) stays; one of two
	// identical reports was delivered.
	got := withoutReports([]api.UpdateReport{a, b, a, c}, []api.UpdateReport{a, b})
	if len(got) != 2 || got[0] != a || got[1] != c {
		t.Fatalf("%+v", got)
	}
}

// An install whose success can't be recorded is not reported as a success,
// and the artifact an older record points to is not deleted.
func TestInstallSuccessNeedsDurableRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	stateRetryDelay = time.Millisecond
	t.Cleanup(func() { stateRetryDelay = time.Second })
	dir := t.TempDir()
	cfg := &Config{ServerURL: "http://127.0.0.1:1", EnrollmentToken: "et_x", StateDir: dir, AllowExec: true,
		Packages: map[string]PackageConfig{"app": {InstallCommand: []string{"/bin/sh", "-c", "true"}}}}
	a, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "packages", "app")
	os.MkdirAll(pkgDir, 0o700)
	oldest := filepath.Join(pkgDir, "0.9")
	os.WriteFile(oldest, []byte("v0.9"), 0o600)
	a.state.update(func(s *State) {
		s.Installed["app"] = InstalledPackage{Version: "1.0", Artifact: filepath.Join(pkgDir, "1.0"), PreviousArtifact: oldest}
	})
	dl := filepath.Join(dir, "download")
	os.WriteFile(dl, []byte("v2"), 0o600)

	writes := 0
	a.state.writeFile = func(string, []byte) error { writes++; return errors.New("disk full") }
	status, msg := a.installPackage(context.Background(), api.UpdateInstruction{Package: "app", Version: "2.0"}, dl)
	if status != api.UpdateFailed || !strings.Contains(msg, "could not record") {
		t.Fatalf("got %s %q", status, msg)
	}
	if writes < 3 {
		t.Fatalf("%d write attempts, want retries", writes)
	}
	if _, err := os.Stat(oldest); err != nil {
		t.Fatal("deleted an artifact before the new record was saved")
	}
	if a.state.get().Installed["app"].Version != "1.0" {
		t.Fatal("memory records an install the disk doesn't")
	}

	// With a working disk: recorded, then the oldest artifact goes.
	a.state.writeFile = writeFileDurable
	os.WriteFile(dl, []byte("v2"), 0o600)
	if status, msg := a.installPackage(context.Background(), api.UpdateInstruction{Package: "app", Version: "2.0"}, dl); status != api.UpdateSucceeded {
		t.Fatalf("got %s %q", status, msg)
	}
	if _, err := os.Stat(oldest); !os.IsNotExist(err) {
		t.Fatal("oldest artifact kept")
	}
	if got := mustLoad(t, dir).get().Installed["app"]; got.Version != "2.0" || got.PreviousVersion == "" {
		t.Fatalf("on disk: %+v", got)
	}
}

// Rollback runs even when the install's context is cancelled (the agent
// is stopping).
func TestRollbackSurvivesCancelledContext(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "rolled-back")
	cfg := &Config{ServerURL: "http://127.0.0.1:1", EnrollmentToken: "et_x", StateDir: dir, AllowExec: true,
		Packages: map[string]PackageConfig{"app": {
			InstallCommand:  []string{"/bin/sh", "-c", "exit 3"},
			RollbackCommand: []string{"/bin/sh", "-c", "touch " + marker},
		}}}
	a, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	a.state.update(func(s *State) { s.Installed["app"] = InstalledPackage{Version: "1.0"} })
	dl := filepath.Join(dir, "download")
	os.WriteFile(dl, []byte("v2"), 0o600)
	// Cancelled up front: the install can't run (or exits 3); either way
	// the rollback must still run.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	status, msg := a.installPackage(ctx, api.UpdateInstruction{Package: "app", Version: "2.0"}, dl)
	if status != api.UpdateRolledBack {
		t.Fatalf("got %s %q", status, msg)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("rollback command did not run")
	}
}
