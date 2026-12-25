package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// fakeOS is a machine with packages, and a package manager that answers
// like the real one. (TestOSUpdateLive uses real ones.)
type fakeOS struct {
	mu        sync.Mutex
	inv       api.SoftwareInventory
	available map[string]string // newest version in the repositories, by name
	holds     string
	auto      string
	fail      map[string]string // command prefix → output of a failure
	commands  []string
	env       []string
	block     chan struct{} // the install waits for it
	installs  chan struct{} // told when an install starts
}

func (f *fakeOS) updater(root string) *osUpdater {
	return &osUpdater{root: root, run: f.run, readOnly: func() bool { return false },
		inventory: func(ctx context.Context, _ string) (*api.SoftwareInventory, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			inv := f.inv
			inv.Packages = slices.Clone(inv.Packages)
			return &inv, nil
		}}
}

func (f *fakeOS) run(ctx context.Context, argv, env []string) (string, int, error) {
	if ctx.Err() != nil {
		return "", -1, ctx.Err()
	}
	line := strings.Join(argv, " ")
	f.mu.Lock()
	f.commands = append(f.commands, line)
	block := f.block
	f.mu.Unlock()
	for prefix, out := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return out, 100, nil
		}
	}
	switch {
	case line == "apt-mark showhold":
		return f.holds, 0, nil
	case strings.HasPrefix(line, "apt-mark showauto"):
		return f.auto, 0, nil
	case strings.Contains(line, " install -- "), strings.Contains(line, " upgrade "):
		f.env = env
		if f.installs != nil {
			f.installs <- struct{}{}
		}
		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				return "", -1, fmt.Errorf("timed out: %w", ctx.Err())
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for i, p := range f.inv.Packages {
			if v := f.available[p.Name]; v != "" && slices.Contains(argv, qualifiedName(f.inv.Format, p)) {
				f.inv.Packages[i].Version = v
			}
		}
		if v := f.available["libnew"]; v != "" {
			f.inv.Packages = append(f.inv.Packages, api.OSPackage{Name: "libnew", Version: v, Arch: "amd64"})
		}
		return "the package manager's own words", 0, nil
	}
	return "", 0, nil
}

func debian() *fakeOS {
	return &fakeOS{inv: api.SoftwareInventory{Format: "dpkg", Packages: []api.OSPackage{
		{Name: "bash", Version: "5.1", Arch: "amd64"}, {Name: "libssl3", Version: "3.0.1", Arch: "amd64"}, {Name: "libssl3", Version: "3.0.1", Arch: "i386"},
		{Name: "tzdata", Version: "2024a", Arch: "all"}}},
		available: map[string]string{"libssl3": "3.0.2", "tzdata": "2024b", "bash": "5.2"}}
}

func TestOSUpdateApt(t *testing.T) {
	f := debian()
	f.auto = "libssl3\nlibssl3:i386\n"
	f.available["libnew"] = "1.0"
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "run"), 0o755)
	os.WriteFile(filepath.Join(root, "run/reboot-required"), nil, 0o644)
	out, err := f.updater(root).update(context.Background(), []string{"libssl3", "tzdata", "gone"})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := []string{
		"dpkg --force-confdef --force-confold --configure -a",
		"apt-mark showhold",
		"apt-get -q -y -o DPkg::Lock::Timeout=600 update",
		"apt-mark showauto libssl3:amd64 libssl3:i386 tzdata",
		"apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --only-upgrade --no-remove install -- libssl3:amd64 libssl3:i386 tzdata",
		"apt-mark auto libssl3 libssl3:i386",
	}
	if !slices.Equal(f.commands, want) {
		t.Errorf("commands:\n%s", strings.Join(f.commands, "\n"))
	}
	if !slices.Contains(f.env, "DEBIAN_FRONTEND=noninteractive") || !slices.Contains(f.env, "NEEDRESTART_MODE=l") {
		t.Errorf("env: %q", f.env)
	}
	for _, s := range []string{"Updated 4 packages:\n  libssl3:amd64 3.0.1 → 3.0.2\n  libssl3:i386 3.0.1 → 3.0.2\n  tzdata 2024a → 2024b\n  libnew:amd64 1.0 (new, needed by an update)",
		"Restart the device to finish", "the package manager's own words"} {
		if !strings.Contains(out, s) {
			t.Errorf("no %q in:\n%s", s, out)
		}
	}
	if strings.Contains(out, "bash") {
		t.Errorf("touched another package:\n%s", out)
	}
}

func TestOSUpdateOutcomes(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(f *fakeOS, u *osUpdater)
		names   []string
		err     string
		out     []string
		never   string // no command may contain it
		ordered string // the last command
	}{
		"held": {change: func(f *fakeOS, _ *osUpdater) { f.holds = "tzdata\n" },
			out: []string{"Updated 2 packages", "Held back on this device (apt-mark hold): tzdata"}, never: "-- tzdata"},
		"all held": {change: func(f *fakeOS, _ *osUpdater) { f.holds = "tzdata\nlibssl3\nlibssl3:i386\n" },
			err: "nothing was updated", out: []string{"Held back"}, never: "install"},
		"nothing newer": {change: func(f *fakeOS, _ *osUpdater) { f.available = map[string]string{"bash": "9"} },
			err: "nothing was updated", out: []string{"no newer version it can take: libssl3, tzdata"}},
		"some newer": {change: func(f *fakeOS, _ *osUpdater) { delete(f.available, "tzdata") },
			out: []string{"Updated 2 packages", "no newer version it can take: tzdata", "Programs already running keep the old version"}},
		"one repository down": {change: func(f *fakeOS, _ *osUpdater) {
			f.fail = map[string]string{"apt-get -q -y -o DPkg::Lock::Timeout=600 update": "E: 404"}
		}, out: []string{"Updated 3 packages", "Not every package list could be refreshed: apt-get failed (exit status 100)", "E: 404"}},
		"install fails": {change: func(f *fakeOS, _ *osUpdater) {
			f.fail = map[string]string{"apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg": "E: broken packages"}
			f.auto = "tzdata"
		}, err: "apt-get failed (exit status 100)", out: []string{"E: broken packages"}, ordered: "apt-mark auto tzdata"},
		"interrupted before": {change: func(f *fakeOS, _ *osUpdater) { f.fail = map[string]string{"dpkg": "dpkg: error"} },
			err: "dpkg failed", out: []string{"dpkg: error"}, never: "apt"},
		"sandbox":   {change: func(_ *fakeOS, u *osUpdater) { u.readOnly = func() bool { return true } }, err: "read-only", never: "p"},
		"not there": {names: []string{"nginx"}, err: "none of the packages named is installed any more", never: "p"},
	} {
		t.Run(name, func(t *testing.T) {
			f := debian()
			u := f.updater(t.TempDir())
			if tc.change != nil {
				tc.change(f, u)
			}
			if tc.names == nil {
				tc.names = []string{"libssl3", "tzdata"}
			}
			out, err := u.update(context.Background(), tc.names)
			if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Errorf("error %v, want %q", err, tc.err)
			}
			for _, s := range tc.out {
				if !strings.Contains(out, s) {
					t.Errorf("no %q in:\n%s", s, out)
				}
			}
			for _, c := range f.commands {
				if tc.never != "" && strings.Contains(c, tc.never) {
					t.Errorf("ran %q", c)
				}
			}
			if tc.ordered != "" && f.commands[len(f.commands)-1] != tc.ordered {
				t.Errorf("last command %q", f.commands[len(f.commands)-1])
			}
		})
	}
}

// TestOSUpdateTimeout: stopped halfway, it still puts the marks back and
// says what had changed.
func TestOSUpdateTimeout(t *testing.T) {
	f := debian()
	f.auto = "tzdata"
	f.block, f.installs = make(chan struct{}), make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-f.installs
		f.mu.Lock()
		f.inv.Packages[3].Version = "2024b"
		f.mu.Unlock()
		cancel()
	}()
	out, err := f.updater(t.TempDir()).update(ctx, []string{"libssl3", "tzdata"})
	if err == nil || !strings.Contains(err.Error(), "timed out") || !strings.Contains(out, "Updated 1 package:\n  tzdata 2024a → 2024b") ||
		!strings.Contains(out, "$ apt-mark auto tzdata") || strings.Contains(err.Error(), "apt-mark") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestOSUpdateApkAndDnf(t *testing.T) {
	f := &fakeOS{inv: api.SoftwareInventory{Format: "apk", Packages: []api.OSPackage{{Name: "musl", Version: "1.2.4-r0", Arch: "x86_64"}}}, available: map[string]string{"musl": "1.2.4-r2"}}
	out, err := f.updater(t.TempDir()).update(context.Background(), []string{"musl"})
	if err != nil || !strings.Contains(out, "musl 1.2.4-r0 → 1.2.4-r2") || !slices.Equal(f.commands, []string{"apk --wait 600 update", "apk --wait 600 upgrade musl"}) {
		t.Errorf("apk: %v %q\n%s", err, f.commands, out)
	}
	// A new kernel is installed next to the old one.
	kernels := []api.OSPackage{{Name: "kernel-core", Version: "5.14-1", Arch: "x86_64"}, {Name: "kernel-core", Version: "5.14-2", Arch: "x86_64"}}
	is, changed := packageChanges(&api.SoftwareInventory{Format: "rpm", Packages: kernels[:1]}, &api.SoftwareInventory{Format: "rpm", Packages: kernels})
	if !slices.Equal(is, []string{"kernel-core.x86_64 5.14-1 → 5.14-2"}) || !changed["kernel-core.x86_64"] {
		t.Errorf("kernels: %q", is)
	}
	f = &fakeOS{inv: api.SoftwareInventory{Format: "rpm", Packages: kernels}, available: map[string]string{"kernel-core": "5.14-3"}}
	if out, err := f.updater(t.TempDir()).update(context.Background(), []string{"kernel-core"}); err != nil {
		t.Errorf("dnf: %v\n%s", err, out)
	}
	if want := "dnf -y --refresh --setopt=install_weak_deps=False upgrade kernel-core.x86_64"; f.commands[0] != want {
		t.Errorf("dnf: %q", f.commands)
	}
}

// TestOSUpdateRunsAlone: it waits for an Armada update, counts as one
// itself, and the device isn't restarted meanwhile.
func TestOSUpdateRunsAlone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	f := debian()
	f.block, f.installs = make(chan struct{}), make(chan struct{}, 1)
	defer func(old func() *osUpdater, p time.Duration) { newOSUpdater, osUpdatePoll = old, p }(newOSUpdater, osUpdatePoll)
	root := t.TempDir()
	newOSUpdater, osUpdatePoll = func() *osUpdater { return f.updater(root) }, 5*time.Millisecond
	h := newHarness(t)
	rebooted := filepath.Join(root, "rebooted")
	a := newTestAgent(t, h, &Config{StateDir: t.TempDir(), AllowOSUpdates: true, RebootCommand: []string{"touch", rebooted}})
	do := func(typ string, args ...string) (r api.ActionResult) {
		a.runAction(context.Background(), api.Action{ID: "act_1", Type: typ, Args: args}, func(x api.ActionResult) { r = x })
		return r
	}

	a.busy = true // installing something else
	res := make(chan api.ActionResult, 1)
	go func() { res <- do(api.ActionOSUpdate, "package=libssl3") }()
	select {
	case <-f.installs:
		t.Fatal("started during another update")
	case <-time.After(100 * time.Millisecond):
	}
	a.mu.Lock()
	a.busy = false
	a.mu.Unlock()
	<-f.installs
	a.mu.Lock()
	if !a.busy || a.status != "installing security updates" {
		t.Errorf("busy %v, status %q", a.busy, a.status)
	}
	a.mu.Unlock()
	for _, typ := range []string{api.ActionReboot, api.ActionRestartAgent} {
		if r := do(typ); r.Status != api.ActionRejected || !strings.Contains(r.Output, "OS packages are being updated") {
			t.Errorf("%s meanwhile: %+v", typ, r)
		}
	}
	close(f.block)
	if r := <-res; r.Status != api.ActionSucceeded || !strings.Contains(r.Output, "libssl3:amd64 3.0.1 → 3.0.2") {
		t.Errorf("result: %+v", r)
	}
	if a.busy || a.updatingOS() || a.status != "" {
		t.Error("still busy afterwards")
	}
	if r := do(api.ActionReboot); r.Status != api.ActionSucceeded || !exists(rebooted) {
		t.Errorf("reboot afterwards: %+v", r)
	}
	// Only what it was told, and only packages.
	for _, args := range [][]string{nil, {"severity=high"}, {"package=-oDir::Etc=/tmp"}, {"package=a b"}, {"libssl3"}} {
		if r := do(api.ActionOSUpdate, args...); r.Status != api.ActionRejected {
			t.Errorf("%q: %+v", args, r)
		}
	}
	a.cfg.AllowOSUpdates = false
	if r := do(api.ActionOSUpdate, "package=libssl3"); r.Status != api.ActionRejected || !strings.Contains(r.Output, "allow_os_updates") {
		t.Errorf("not allowed: %+v", r)
	}
}

func TestRunGently(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	out, _, err := runGently(ctx, []string{"sh", "-c", `trap 'echo tidied up; exit 0' TERM; while :; do sleep 0.05; done`}, nil)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(out, "tidied up") {
		t.Errorf("%q, %v", out, err)
	}
}

func TestDoctorOSUpdates(t *testing.T) {
	no := false
	has := func(names ...string) func(string) (string, error) {
		return func(n string) (string, error) {
			if slices.Contains(names, n) {
				return "/usr/bin/" + n, nil
			}
			return "", exec.ErrNotFound
		}
	}
	for name, tc := range map[string]struct {
		cfg  Config
		os   string
		look func(string) (string, error)
		want string
	}{
		"ok":           {Config{}, "linux", has("dnf"), DoctorOK},
		"no manager":   {Config{}, "linux", has("yum"), DoctorFail},
		"no inventory": {Config{SoftwareInventory: &no}, "linux", has("dnf"), DoctorFail},
		"mac":          {Config{}, "darwin", has("dnf"), DoctorWarn},
	} {
		if c := doctorOSUpdates(&tc.cfg, tc.os, tc.look); c.Status != tc.want {
			t.Errorf("%s: %+v", name, c)
		}
	}
	strict := sandboxProps{"ProtectSystem": "strict", "ReadWritePaths": "/var/lib/armada"}
	failed := func(cfg *Config, p sandboxProps) bool {
		return slices.ContainsFunc(doctorSandbox(cfg, p), func(c DoctorCheck) bool { return c.Title == "OS updates in the sandbox" && c.Status == DoctorFail })
	}
	if !failed(&Config{StateDir: "/var/lib/armada", AllowOSUpdates: true}, strict) || failed(&Config{StateDir: "/var/lib/armada"}, strict) ||
		failed(&Config{StateDir: "/var/lib/armada", AllowOSUpdates: true}, sandboxProps{"NoNewPrivileges": "yes"}) {
		t.Error("sandbox check")
	}
}
