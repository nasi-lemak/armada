package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestInstallerConfig(t *testing.T) {
	base := func(p PackageConfig) *Config {
		return &Config{ServerURL: "https://fleet.example.com", StateDir: t.TempDir(), Packages: map[string]PackageConfig{"app": p}}
	}
	for _, c := range []struct {
		p    PackageConfig
		want string
	}{
		{PackageConfig{}, "install_command (or installer) is required"},
		{PackageConfig{Installer: "msi", InstallCommand: []string{"x"}}, "use install_command or installer, not both"},
		{PackageConfig{Installer: "exe"}, "an exe installer needs installer_args"},
		{PackageConfig{Installer: "msix"}, `installer must be msi or exe, not "msix"`},
	} {
		err := base(c.p).Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v; want %q", c.p, err, c.want)
		}
	}

	cfg := base(PackageConfig{Installer: "msi", InstallerArgs: []string{"ALLUSERS=1"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p := cfg.Packages["app"]
	if !slices.Equal(p.RestartExitCodes, []int{3010, 1641}) || p.artifactExt() != ".msi" {
		t.Errorf("msi defaults: %v %q", p.RestartExitCodes, p.artifactExt())
	}
	if got := p.installArgv(`C:\a\1.0.msi`); !slices.Equal(got, []string{"msiexec.exe", "/i", `C:\a\1.0.msi`, "/qn", "/norestart", "/l*v", `C:\a\1.0.msi.log`, "ALLUSERS=1"}) {
		t.Errorf("msi argv %q", got)
	}
	exe := PackageConfig{Installer: "exe", InstallerArgs: []string{"/S"}}
	if got := exe.installArgv(`C:\a\1.0.exe`); !slices.Equal(got, []string{`C:\a\1.0.exe`, "/S"}) || exe.artifactExt() != ".exe" {
		t.Errorf("exe argv %q", got)
	}
	// Without an installer nothing changes: exit codes other than 0 fail.
	plain := PackageConfig{InstallCommand: []string{"install.sh"}}
	if ok, _ := plain.installOutcome(3010); ok || plain.artifactExt() != "" || !slices.Equal(plain.installArgv("a"), []string{"install.sh"}) {
		t.Error("a plain install_command changed behaviour")
	}
	custom := PackageConfig{SuccessExitCodes: []int{7}, RestartExitCodes: []int{194}}
	if ok, r := custom.installOutcome(7); !ok || r {
		t.Error("success_exit_codes")
	}
	if ok, r := custom.installOutcome(194); !ok || !r {
		t.Error("restart_exit_codes")
	}
	if ok, r := p.installOutcome(3010); !ok || !r {
		t.Error("msi 3010")
	}
	if ok, r := p.installOutcome(1641); !ok || !r {
		t.Error("msi 1641")
	}
	if ok, _ := p.installOutcome(1603); ok {
		t.Error("msi 1603 counted as success")
	}
	if got := p.describeInstallFailure(`C:\a\1.0.msi`, "", 1618, nil); got != `exit status 1618 (another installation is already in progress; try again when it has finished); the msiexec log is C:\a\1.0.msi.log` {
		t.Errorf("1618: %s", got)
	}
	if got := p.describeInstallFailure(`C:\a\1.0.msi`, "", 1234, nil); got != `exit status 1234; the msiexec log is C:\a\1.0.msi.log` {
		t.Errorf("unknown code: %s", got)
	}
	if got := exe.describeInstallFailure(`C:\a\1.0.exe`, "boom", 2, nil); got != "exit status 2: boom" {
		t.Errorf("exe failure: %s", got)
	}
}

// TestMSIInstall runs the real install path with a stand-in msiexec.exe
// on PATH: the artifact keeps a .msi name, msiexec gets the documented
// arguments and a failure points at the log. (Exit codes above 255 can't
// come from a Unix process: TestInstallerConfig covers what they mean, and
// TestExeInstallerLive returns a real 3010 on Windows.)
func TestMSIInstall(t *testing.T) {
	h := newHarness(t)
	bin := t.TempDir()
	argsFile := filepath.Join(bin, "args")
	script := "#!/bin/sh\necho \"$@\" > " + argsFile + "\ncase \"$ARMADA_VERSION\" in 1.1.0) exit 3;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "msiexec.exe"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	state := t.TempDir()
	cfg := &Config{EnrollmentToken: h.token(), StateDir: state,
		Packages: map[string]PackageConfig{"app": {Installer: "msi", InstallerArgs: []string{"ALLUSERS=1"}}}}
	a := newTestAgent(t, h, cfg)
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	dev := devs[0].ID

	h.deploy(h.upload("app", "1.0.0", []byte("msi v1")))
	checkIn(t, a)
	art := filepath.Join(state, "packages", "app", "1.0.0.msi")
	if got, _ := os.ReadFile(argsFile); strings.TrimSpace(string(got)) != "/i "+art+" /qn /norestart /l*v "+art+".log ALLUSERS=1" {
		t.Errorf("msiexec arguments: %s", got)
	}
	if b, err := os.ReadFile(art); err != nil || string(b) != "msi v1" {
		t.Errorf("artifact %s: %q %v", art, b, err)
	}
	ups := h.deviceUpdates(dev)
	if len(ups) != 1 || ups[0].Status != api.UpdateSucceeded || ups[0].Message != "installed 1.0.0" {
		t.Fatalf("1.0.0: %+v", ups[0])
	}

	h.deploy(h.upload("app", "1.1.0", []byte("msi v1.1")))
	checkIn(t, a)
	ups = h.deviceUpdates(dev)
	var u *api.DeviceUpdate
	for _, x := range ups {
		if x.Version == "1.1.0" {
			u = x
		}
	}
	want := "install failed: exit status 3; the msiexec log is " +
		filepath.Join(state, "packages", "app", "1.1.0.msi") + ".log"
	if u == nil || u.Status != api.UpdateFailed || u.Message != want {
		t.Fatalf("1.1.0: %+v\nwant message %q", u, want)
	}
}

// TestPackageExitCodes: success_exit_codes and restart_exit_codes for a
// plain install_command.
func TestPackageExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	h := newHarness(t)
	cfg := &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(),
		Packages: map[string]PackageConfig{"app": {
			InstallCommand:   []string{"/bin/sh", "-c", `case "$ARMADA_VERSION" in 1.0.0) exit 7;; 1.1.0) exit 194;; esac; exit 5`},
			SuccessExitCodes: []int{7}, RestartExitCodes: []int{194}}}}
	a := newTestAgent(t, h, cfg)
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	want := map[string]string{
		"1.0.0": "succeeded installed 1.0.0",
		"1.1.0": "succeeded installed 1.1.0; a restart is needed to finish (exit code 194)",
		"1.2.0": "failed install failed: exit status 5",
	}
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		h.deploy(h.upload("app", v, []byte(v)))
		checkIn(t, a)
	}
	got := map[string]string{}
	for _, u := range h.deviceUpdates(devs[0].ID) {
		got[u.Version] = u.Status + " " + u.Message
	}
	for v, w := range want {
		if got[v] != w {
			t.Errorf("%s: %q, want %q", v, got[v], w)
		}
	}
}
