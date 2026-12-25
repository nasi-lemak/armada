package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The os-update action: the server names installed packages with known
// vulnerabilities, and the package manager updates those, and what they
// need, from the repositories the device already uses. Nothing is removed
// to do it, and packages that aren't installed are never added by name.

const (
	// osUpdateTimeout bounds one run, downloads included.
	osUpdateTimeout = time.Hour
	// osUpdateWait is how long a run waits for an Armada update that is
	// being installed.
	osUpdateWait = 30 * time.Minute
	// osUpdateOutput is how much of the package manager's output is kept.
	osUpdateOutput = 12 << 10

	osUpdateRunning = "OS packages are being updated, and stopping that halfway could break the device; try again when it has finished"
)

var osPackageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)

// osUpdatePoll is how often a run looks whether an Armada update is done.
var osUpdatePoll = 2 * time.Second

// rejectedError: the device doesn't do this, whatever happens.
type rejectedError struct{ msg string }

func (e *rejectedError) Error() string { return e.msg }

func osUpdateLimit(cfg *Config) time.Duration {
	return max(osUpdateTimeout, cfg.CommandTimeout.Duration)
}

func (a *Agent) osUpdatesAllowed() bool {
	return a.cfg.AllowOSUpdates && a.software != nil && runtime.GOOS == "linux"
}

func (a *Agent) updatingOS() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.osUpdating
}

// updateOSPackages runs an os-update action. It counts as an update: the
// server offers no other meanwhile, and one being installed goes first.
func (a *Agent) updateOSPackages(ctx context.Context, args []string) (string, error) {
	if !a.osUpdatesAllowed() {
		return "", &rejectedError{"OS package updates are disabled on this device (they need Linux, allow_os_updates and software_inventory)"}
	}
	var names []string
	for _, arg := range args {
		k, v, _ := strings.Cut(arg, "=")
		if k != "package" || !osPackageName.MatchString(v) {
			return "", &rejectedError{fmt.Sprintf("this agent doesn't know the os-update option %q", truncateStr(arg, 100))}
		}
		names = append(names, v)
	}
	if len(names) == 0 {
		return "", &rejectedError{"no packages were named"}
	}
	claim := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.busy {
			return false
		}
		a.busy, a.osUpdating, a.status = true, true, "installing security updates"
		return true
	}
	for deadline := time.Now().Add(osUpdateWait); !claim(); {
		if time.Now().After(deadline) {
			return "", errors.New("not run: another update was still being installed")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(osUpdatePoll):
		}
	}
	defer func() {
		a.mu.Lock()
		a.busy, a.osUpdating, a.status = false, false, ""
		a.mu.Unlock()
		select { // report the new package list now
		case a.wake <- struct{}{}:
		default:
		}
	}()
	cctx, cancel := context.WithTimeout(ctx, osUpdateLimit(a.cfg))
	defer cancel()
	return a.root().osUpdate(cctx, names)
}

func (o *localOps) osUpdate(ctx context.Context, names []string) (string, error) {
	return newOSUpdater().update(ctx, names)
}

// newOSUpdater updates this machine (tests replace it).
var newOSUpdater = func() *osUpdater {
	return &osUpdater{root: "/", run: runGently, readOnly: systemReadOnly, inventory: collectSoftware}
}

// osUpdater does one update; its functions are replaced in tests.
type osUpdater struct {
	root      string
	run       func(ctx context.Context, argv, env []string) (string, int, error)
	readOnly  func() bool
	inventory func(ctx context.Context, root string) (*api.SoftwareInventory, error)

	log  strings.Builder // the commands and what they printed
	held []string        // packages this device keeps at their version
	// stale is why some package list wasn't refreshed. One unreachable
	// repository doesn't stop updates from the others.
	stale error
}

// runGently is runCommand for a package manager: when time is up it is
// asked to stop, and killed only if it hasn't after two minutes.
func runGently(ctx context.Context, argv, env []string) (string, int, error) {
	return runCommandWith(ctx, argv, env, func(cmd *exec.Cmd) {
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 2 * time.Minute
	})
}

// update updates the named packages that are installed, and says what
// changed. The output comes with an error too.
func (u *osUpdater) update(ctx context.Context, names []string) (string, error) {
	if u.readOnly() {
		return "", errors.New("the system is read-only for the agent: its service runs in a sandbox (the hardened profile) that rules out installing packages, or this is an image-based system")
	}
	before, err := u.inventory(ctx, u.root)
	if err != nil {
		return "", fmt.Errorf("read the installed packages: %w", err)
	}
	if before == nil {
		return "", errors.New("no dpkg, apk or rpm database on this device")
	}
	var targets []api.OSPackage
	seen := map[string]bool{}
	for _, p := range before.Packages { // several versions of one can be installed (kernels)
		if id := qualifiedName(before.Format, p); slices.Contains(names, p.Name) && !seen[id] {
			seen[id] = true
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		return "", errors.New("none of the packages named is installed any more")
	}
	switch before.Format {
	case "dpkg":
		err = u.apt(ctx, targets)
	case "apk":
		err = u.apk(ctx, targets)
	case "rpm":
		err = u.dnf(ctx, targets)
	default:
		err = fmt.Errorf("can't update %s packages", before.Format)
	}
	// Whatever happened, say what changed.
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	after, aerr := u.inventory(ictx, u.root)
	if aerr != nil || after == nil {
		return tailText(u.log.String(), osUpdateOutput), errors.Join(err, errors.New("couldn't read the installed packages afterwards"), aerr)
	}
	changes, changed := packageChanges(before, after)
	var out strings.Builder
	if len(changes) > 0 {
		fmt.Fprintf(&out, "Updated %d %s:\n  %s\n", len(changes), pluralWord(len(changes), "package"), strings.Join(changes, "\n  "))
	}
	var left []string
	for _, t := range targets {
		if id := qualifiedName(before.Format, t); !changed[id] && !slices.Contains(u.held, id) {
			left = append(left, t.Name)
		}
	}
	slices.Sort(left)
	left = slices.Compact(left)
	if len(left) > 0 {
		fmt.Fprintf(&out, "Not updated, as the device's repositories have no newer version it can take: %s\n", strings.Join(left, ", "))
	}
	if len(u.held) > 0 {
		fmt.Fprintf(&out, "Held back on this device (apt-mark hold): %s\n", strings.Join(u.held, ", "))
	}
	if u.stale != nil {
		fmt.Fprintf(&out, "Not every package list could be refreshed: %v\n", u.stale)
	}
	if len(changes) > 0 {
		if u.wantsRestart(ictx, before.Format) {
			out.WriteString("Restart the device to finish: something that was updated is only replaced then.\n")
		} else {
			out.WriteString("Programs already running keep the old version until they, or the device, are restarted.\n")
		}
	}
	if u.log.Len() > 0 {
		fmt.Fprintf(&out, "\n%s", tailText(u.log.String(), osUpdateOutput))
	}
	if err == nil && len(changes) == 0 {
		err = errors.New("nothing was updated")
	}
	return strings.TrimSpace(out.String()), err
}

// step runs one command and adds what it printed to the log.
func (u *osUpdater) step(ctx context.Context, env []string, argv ...string) error {
	out, code, err := u.run(ctx, argv, append([]string{"LC_ALL=C"}, env...))
	fmt.Fprintf(&u.log, "$ %s\n%s\n", truncateStr(strings.Join(argv, " "), 300), strings.TrimSpace(out))
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(argv[0]), err)
	}
	if code != 0 {
		return fmt.Errorf("%s failed (exit status %d)", filepath.Base(argv[0]), code)
	}
	return nil
}

func (u *osUpdater) apt(ctx context.Context, targets []api.OSPackage) error {
	// needrestart (Ubuntu) only lists services to restart: it could pick
	// this agent's, as apt runs in it, and stop the update halfway.
	env := []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=l"}
	mark := func(args ...string) ([]string, error) {
		out, code, err := u.run(ctx, append([]string{"apt-mark"}, args...), []string{"LC_ALL=C"})
		if err != nil || code != 0 {
			return nil, errors.New("apt-mark: " + describeRun(out, code, err))
		}
		return strings.Fields(out), nil
	}
	// Finish what an earlier run was interrupted in; apt refuses otherwise.
	// Configuration files that were changed on this device are kept.
	if err := u.step(ctx, env, "dpkg", "--force-confdef", "--force-confold", "--configure", "-a"); err != nil {
		return err
	}
	holds, err := mark("showhold")
	if err != nil {
		return err
	}
	var ids []string
	for _, t := range targets {
		id := qualifiedName("dpkg", t)
		if slices.Contains(holds, t.Name) || slices.Contains(holds, id) {
			u.held = append(u.held, id)
		} else {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	apt := []string{"apt-get", "-q", "-y", "-o", "DPkg::Lock::Timeout=600"}
	if u.stale = u.step(ctx, env, append(slices.Clone(apt), "update")...); ctx.Err() != nil {
		return u.stale
	}
	// "install" marks what it is given as chosen by hand. Put back the ones
	// that are only there for others, or autoremove would keep them.
	auto, err := mark(append([]string{"showauto"}, ids...)...)
	if err != nil {
		return err
	}
	err = u.step(ctx, env, append(append(apt, "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
		"--only-upgrade", "--no-remove", "install", "--"), ids...)...)
	if len(auto) > 0 {
		mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		err = errors.Join(err, u.step(mctx, nil, append([]string{"apt-mark", "auto"}, auto...)...))
	}
	return err
}

func (u *osUpdater) apk(ctx context.Context, targets []api.OSPackage) error {
	if u.stale = u.step(ctx, nil, "apk", "--wait", "600", "update"); ctx.Err() != nil {
		return u.stale
	}
	args := []string{"apk", "--wait", "600", "upgrade"}
	for _, t := range targets {
		args = append(args, t.Name)
	}
	return u.step(ctx, nil, args...)
}

func (u *osUpdater) dnf(ctx context.Context, targets []api.OSPackage) error {
	args := []string{"dnf", "-y", "--refresh", "--setopt=install_weak_deps=False", "upgrade"}
	for _, t := range targets {
		args = append(args, qualifiedName("rpm", t))
	}
	return u.step(ctx, nil, args...)
}

// wantsRestart: the distribution says the device should be restarted.
func (u *osUpdater) wantsRestart(ctx context.Context, format string) bool {
	switch format {
	case "dpkg":
		return exists(filepath.Join(u.root, "run/reboot-required"))
	case "rpm":
		if _, err := exec.LookPath("needs-restarting"); err != nil {
			return false
		}
		_, code, err := u.run(ctx, []string{"needs-restarting", "-r"}, nil)
		return err == nil && code == 1
	}
	return false
}

// qualifiedName tells packages for two architectures apart, as the package
// manager writes it.
func qualifiedName(format string, p api.OSPackage) string {
	switch {
	case p.Arch == "" || p.Arch == "all":
		return p.Name
	case format == "dpkg":
		return p.Name + ":" + p.Arch
	case format == "rpm":
		return p.Name + "." + p.Arch
	}
	return p.Name
}

// packageChanges lists what is new in after, and which packages that is.
func packageChanges(before, after *api.SoftwareInventory) (text []string, changed map[string]bool) {
	versions := func(inv *api.SoftwareInventory) (map[string][]string, []string) {
		m, order := map[string][]string{}, []string{}
		for _, p := range inv.Packages {
			id := qualifiedName(inv.Format, p)
			if m[id] == nil {
				order = append(order, id)
			}
			m[id] = append(m[id], p.Version)
		}
		return m, order
	}
	was, _ := versions(before)
	is, order := versions(after)
	changed = map[string]bool{}
	for _, id := range order {
		for _, v := range is[id] {
			if slices.Contains(was[id], v) {
				continue
			}
			changed[id] = true
			if old := was[id]; len(old) > 0 {
				text = append(text, id+" "+old[len(old)-1]+" → "+v)
			} else {
				text = append(text, id+" "+v+" (new, needed by an update)")
			}
		}
	}
	return text, changed
}

// tailText keeps the end of s, from the start of a line.
func tailText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return "…\n" + s
}

func pluralWord(n int, w string) string {
	if n == 1 {
		return w
	}
	return w + "s"
}
