package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// TestExeInstallerLive installs a real Windows program as an exe
// installer: it is kept with an .exe name (Windows runs nothing else), gets
// its silent flag, and exits 3010, which is success needing a restart.
func TestExeInstallerLive(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "setup.go")
	os.WriteFile(src, []byte(`package main

import (
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "/S" {
		os.Exit(1) // a real installer would show a window here
	}
	os.WriteFile(os.Getenv("ARMADA_TEST_MARKER"), []byte(os.Getenv("ARMADA_VERSION")+" "+filepath.Ext(os.Args[0])), 0o644)
	os.Exit(3010)
}
`), 0o644)
	setup := filepath.Join(dir, "setup.exe")
	build := exec.Command("go", "build", "-o", setup, src)
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the test installer: %v\n%s", err, out)
	}
	content, err := os.ReadFile(setup)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "installed")
	t.Setenv("ARMADA_TEST_MARKER", marker)

	h := startHarness(t)
	state := t.TempDir()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: state,
		Packages: map[string]PackageConfig{"app": {Installer: "exe", InstallerArgs: []string{"/S"}}}})
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)

	h.deploy(h.upload("app", "1.0.0", content))
	checkIn(t, a)
	ups := h.deviceUpdates(devs[0].ID)
	if len(ups) != 1 || ups[0].Status != api.UpdateSucceeded || ups[0].Message != "installed 1.0.0; a restart is needed to finish (exit code 3010)" {
		t.Fatalf("update: %+v", ups)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "1.0.0 .exe" {
		t.Errorf("the installer wrote %q (%v)", b, err)
	}
	if _, err := os.Stat(filepath.Join(state, "packages", "app", "1.0.0.exe")); err != nil {
		t.Error(err)
	}
}
