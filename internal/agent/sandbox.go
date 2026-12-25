package agent

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

// The agent's service may run in a systemd sandbox (the hardened profile,
// deploy/armada-agent-hardened.conf) where most of the file system is
// read-only. `armada-agent doctor` runs outside it, from a shell, so its
// own write checks would pass; it reads the service's settings instead and
// works out what the agent can write when it runs as the service.

// sandboxProps are the service's sandbox settings, as `systemctl show`
// prints them.
type sandboxProps map[string]string

const sandboxProperties = "ProtectSystem,ProtectHome,ReadWritePaths,PrivateTmp,NoNewPrivileges,User,CapabilityBoundingSet"

// serviceSandbox reads the agent service's settings (nil if there is no
// such service or no systemd).
var serviceSandbox = func() sandboxProps {
	if runtime.GOOS != "linux" {
		return nil
	}
	out, err := exec.Command("systemctl", "show", "armada-agent", "--property="+sandboxProperties).Output()
	if err != nil {
		return nil
	}
	return parseSandboxProps(string(out))
}

func parseSandboxProps(out string) sandboxProps {
	p := sandboxProps{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			p[k] = v
		}
	}
	return p
}

func (p sandboxProps) yes(k string) bool {
	switch p[k] {
	case "yes", "true", "1", "on":
		return true
	}
	return false
}

// writablePaths are the folders the sandbox leaves writable.
func (p sandboxProps) writablePaths() []string {
	var out []string
	for _, f := range strings.Fields(p["ReadWritePaths"]) {
		f = strings.TrimLeft(f, "-+")
		if f != "" {
			out = append(out, filepath.Clean(f))
		}
	}
	return out
}

func under(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// readOnly reports whether the service can't write path.
func (p sandboxProps) readOnly(path string) bool {
	path = filepath.Clean(path)
	for _, d := range p.writablePaths() {
		if under(path, d) {
			return false
		}
	}
	if p.yes("PrivateTmp") && (under(path, "/tmp") || under(path, "/var/tmp")) {
		return false
	}
	switch p["ProtectHome"] {
	case "yes", "true", "read-only", "tmpfs":
		for _, d := range []string{"/home", "/root", "/run/user"} {
			if under(path, d) {
				return true
			}
		}
	}
	var ro []string
	switch p["ProtectSystem"] {
	case "strict":
		for _, d := range []string{"/dev", "/proc", "/sys"} {
			if under(path, d) {
				return false
			}
		}
		return true
	case "full":
		ro = []string{"/usr", "/boot", "/efi", "/etc"}
	case "yes", "true":
		ro = []string{"/usr", "/boot", "/efi"}
	}
	return slices.ContainsFunc(ro, func(d string) bool { return under(path, d) })
}

// hardened reports whether the service runs with a read-only system.
func (p sandboxProps) hardened() bool {
	return p != nil && p["ProtectSystem"] != "" && p["ProtectSystem"] != "no" && p["ProtectSystem"] != "false"
}

// canChangeUser reports whether the service can start a process as another
// user. With NoNewPrivileges a capability that is gone stays gone, and with
// User= (even root) and a system call filter systemd drops CAP_SETUID.
func (p sandboxProps) canChangeUser() bool {
	if !p.yes("NoNewPrivileges") {
		return true
	}
	caps := strings.Fields(strings.ToLower(p["CapabilityBoundingSet"]))
	return p["User"] == "" && slices.Contains(caps, "cap_setuid") && slices.Contains(caps, "cap_setgid")
}

// doctorSandbox checks that everything the config asks the agent to write
// is writable inside the service's sandbox, and warns about features the
// sandbox gets in the way of.
func doctorSandbox(cfg *Config, p sandboxProps) []DoctorCheck {
	if !p.hardened() && !p.yes("NoNewPrivileges") {
		return nil
	}
	const title = "Service sandbox"
	need := map[string]string{cfg.StateDir: "the state directory"}
	if cfg.RunAs != "" {
		need[cfg.rootDir()] = "the supervisor's folder"
	}
	for _, name := range sortedKeysOf(cfg.ManagedConfig) {
		need[cfg.ManagedConfig[name].Dir] = "managed_config " + name
	}
	for _, name := range sortedKeysOf(cfg.Packages) {
		if d := cfg.Packages[name].Deploy; d != nil {
			need[d.Dir] = "package " + name + " (deploy)"
		}
	}
	for _, name := range sortedKeysOf(cfg.ManagedCerts) {
		mc := cfg.ManagedCerts[name]
		for _, f := range []string{mc.Cert, mc.Key, mc.Chain} {
			if f != "" {
				need[filepath.Dir(f)] = "managed_certs " + name
			}
		}
	}
	var blocked []string
	for _, dir := range sortedKeysOf(need) {
		if p.readOnly(dir) {
			blocked = append(blocked, dir+" ("+need[dir]+")")
		}
	}
	var out []DoctorCheck
	if len(blocked) > 0 {
		var dirs []string
		for _, b := range blocked {
			dirs = append(dirs, strings.SplitN(b, " ", 2)[0])
		}
		out = append(out, DoctorCheck{DoctorFail, title,
			"The agent's service is sandboxed (ProtectSystem=" + p["ProtectSystem"] + ") and can't write to " + strings.Join(blocked, ", ") + ".",
			"Add them in a drop-in, e.g. /etc/systemd/system/armada-agent.service.d/paths.conf:\n  [Service]\n  ReadWritePaths=" +
				strings.Join(dirs, " ") + "\nthen run systemctl daemon-reload and systemctl restart armada-agent."})
	} else if p.hardened() {
		out = append(out, DoctorCheck{DoctorOK, title, "Sandboxed (ProtectSystem=" + p["ProtectSystem"] + "); everything the config manages is writable: " +
			strings.Join(p.writablePaths(), " ") + ".", ""})
	}
	if cfg.RunAs != "" && !p.canChangeUser() {
		out = append(out, DoctorCheck{DoctorFail, "Agent user in the sandbox",
			"The service's sandbox doesn't let the supervisor start the agent as " + cfg.RunAs + " (its unit sets User=, or its CapabilityBoundingSet lacks CAP_SETUID and CAP_SETGID).",
			"Install the agent again with ARMADA_AGENT_PROFILE=hardened: it updates the unit and the drop-in."})
	}
	if cfg.AllowOSUpdates && p.readOnly("/usr") {
		out = append(out, DoctorCheck{DoctorFail, "OS updates in the sandbox",
			"allow_os_updates is set, but the service's sandbox makes the system read-only, so no OS package can be updated.",
			"Use the full profile (install again with ARMADA_AGENT_PROFILE=full), or turn allow_os_updates off."})
	}
	if p.hardened() && len(cfg.Packages) > 0 {
		out = append(out, DoctorCheck{DoctorInfo, "Package installs in the sandbox",
			"Install, rollback and health commands run inside the sandbox too, so they can only write to " +
				strings.Join(p.writablePaths(), " ") + ". A package manager (apt, dnf) needs the full profile.", ""})
	}
	if p.yes("NoNewPrivileges") {
		var sudo []string
		for _, name := range sortedKeysOf(cfg.Packages) {
			pc := cfg.Packages[name]
			for _, c := range [][]string{pc.InstallCommand, pc.HealthCommand, pc.RollbackCommand, pc.VersionCommand, pc.ConfirmCommand} {
				if len(c) > 0 && filepath.Base(c[0]) == "sudo" {
					sudo = append(sudo, "package "+name)
				}
			}
		}
		for _, name := range sortedKeysOf(cfg.ManagedConfig) {
			if c := cfg.ManagedConfig[name].ReloadCommand; len(c) > 0 && filepath.Base(c[0]) == "sudo" {
				sudo = append(sudo, "managed_config "+name)
			}
		}
		if len(sudo) > 0 {
			out = append(out, DoctorCheck{DoctorWarn, "sudo in the sandbox",
				"NoNewPrivileges is set, so sudo refuses to run: " + strings.Join(slices.Compact(sudo), ", ") + ".",
				"The agent already runs as root: drop sudo, or use runuser -u USER -- to run as another user."})
		}
	}
	if p.yes("PrivateTmp") && cfg.AllowScreenshots {
		out = append(out, DoctorCheck{DoctorWarn, "Screenshots in the sandbox",
			"PrivateTmp hides the display's socket (/tmp/.X11-unix), so screenshots will fail.",
			"Use the full profile on devices that need screenshots."})
	}
	return out
}

// explainReadOnly adds a hint to an error writing into a folder the
// agent's sandbox makes read-only.
func explainReadOnly(err error, dir string) error {
	if errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("%w (%s is read-only for the agent: if its service is sandboxed, add it to ReadWritePaths; see armada-agent doctor)", err, dir)
	}
	return err
}
