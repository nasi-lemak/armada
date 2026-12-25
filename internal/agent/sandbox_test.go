package agent

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

const hardenedShow = `ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/armada -/etc/kiosk
PrivateTmp=yes
NoNewPrivileges=yes
`

func TestSandboxReadOnly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd sandboxes exist only on Linux (the agent checks them only there)")
	}
	p := parseSandboxProps(hardenedShow)
	for path, ro := range map[string]bool{
		"/var/lib/armada": false, "/var/lib/armada/agent/slots/a": false, "/etc/kiosk": false, "/etc/kiosk/sub": false,
		"/etc/kiosk2": true, "/etc": true, "/usr/local/bin": true, "/var/lib": true, "/home/pi": true, "/root": true,
		"/tmp/x": false, "/var/tmp": false, "/dev/shm": false, "/sys/class": false,
	} {
		if got := p.readOnly(path); got != ro {
			t.Errorf("strict: readOnly(%s) = %v", path, got)
		}
	}
	full := parseSandboxProps("ProtectSystem=full\nProtectHome=no\nPrivateTmp=no\n")
	for path, ro := range map[string]bool{"/etc/app": true, "/usr/bin": true, "/boot": true, "/opt/app": false, "/var/lib/x": false, "/home/pi": false} {
		if got := full.readOnly(path); got != ro {
			t.Errorf("full: readOnly(%s) = %v", path, got)
		}
	}
	yes := parseSandboxProps("ProtectSystem=yes\nProtectHome=yes\n")
	for path, ro := range map[string]bool{"/etc/app": false, "/usr/bin": true, "/home/pi": true, "/tmp": false} {
		if got := yes.readOnly(path); got != ro {
			t.Errorf("yes: readOnly(%s) = %v", path, got)
		}
	}
	if parseSandboxProps("ProtectSystem=no\nNoNewPrivileges=no\n").hardened() || sandboxProps(nil).hardened() {
		t.Error("an unsandboxed service counted as hardened")
	}
}

func TestDoctorSandbox(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd sandboxes exist only on Linux (the agent checks them only there)")
	}
	cfg := &Config{StateDir: "/var/lib/armada", AllowScreenshots: true,
		ManagedConfig: map[string]ManagedConfigTarget{
			"kiosk": {Dir: "/etc/kiosk", ReloadCommand: []string{"systemctl", "reload", "kiosk"}},
			"app":   {Dir: "/opt/app/conf", ReloadCommand: []string{"/usr/bin/sudo", "systemctl", "reload", "app"}},
		},
		ManagedCerts: map[string]ManagedCert{"mqtt": {Cert: "/etc/mosquitto/certs/server.crt", Key: "/etc/mosquitto/certs/server.key"}},
		Packages:     map[string]PackageConfig{"app": {InstallCommand: []string{"sudo", "dpkg", "-i"}}},
	}
	checks := doctorSandbox(cfg, parseSandboxProps(hardenedShow))
	text := fmt.Sprint(checks)
	byTitle := map[string]DoctorCheck{}
	for _, c := range checks {
		byTitle[c.Title] = c
	}
	sb := byTitle["Service sandbox"]
	if sb.Status != DoctorFail || !strings.Contains(sb.Detail, "/opt/app/conf (managed_config app)") ||
		!strings.Contains(sb.Detail, "/etc/mosquitto/certs (managed_certs mqtt)") || strings.Contains(sb.Detail, "/etc/kiosk ") ||
		!strings.Contains(sb.Fix, "ReadWritePaths=/etc/mosquitto/certs /opt/app/conf") {
		t.Errorf("sandbox check: %+v", sb)
	}
	if c := byTitle["sudo in the sandbox"]; c.Status != DoctorWarn || !strings.Contains(c.Detail, "package app, managed_config app") {
		t.Errorf("sudo check: %+v", c)
	}
	if c := byTitle["Screenshots in the sandbox"]; c.Status != DoctorWarn {
		t.Errorf("screenshot check missing: %s", text)
	}
	if c := byTitle["Package installs in the sandbox"]; c.Status != DoctorInfo {
		t.Errorf("package note missing: %s", text)
	}

	// Everything covered: OK, and nothing about sudo or screenshots.
	cfg = &Config{StateDir: "/var/lib/armada", ManagedConfig: map[string]ManagedConfigTarget{"kiosk": {Dir: "/etc/kiosk"}}}
	checks = doctorSandbox(cfg, parseSandboxProps(hardenedShow))
	if len(checks) != 1 || checks[0].Status != DoctorOK {
		t.Errorf("covered config: %+v", checks)
	}
	// The state directory moved outside the writable paths.
	cfg.StateDir = "/srv/armada"
	if checks = doctorSandbox(cfg, parseSandboxProps(hardenedShow)); checks[0].Status != DoctorFail || !strings.Contains(checks[0].Detail, "/srv/armada (the state directory)") {
		t.Errorf("state dir outside: %+v", checks)
	}
	// No sandbox: nothing to say.
	if checks = doctorSandbox(cfg, nil); len(checks) != 0 {
		t.Errorf("no sandbox: %+v", checks)
	}
	if checks = doctorSandbox(cfg, parseSandboxProps("ProtectSystem=no\n")); len(checks) != 0 {
		t.Errorf("ProtectSystem=no: %+v", checks)
	}
}

func TestExplainReadOnly(t *testing.T) {
	err := explainReadOnly(fmt.Errorf("open x: %w", syscall.EROFS), "/etc/kiosk")
	if !strings.Contains(err.Error(), "/etc/kiosk is read-only for the agent") || !strings.Contains(err.Error(), "ReadWritePaths") {
		t.Errorf("EROFS: %v", err)
	}
	if err := explainReadOnly(syscall.EACCES, "/etc/kiosk"); err != syscall.EACCES {
		t.Errorf("other errors unchanged: %v", err)
	}
}

func TestDoctorSandboxAgentUser(t *testing.T) {
	const caps = "cap_chown cap_setgid cap_setuid cap_kill"
	for _, tc := range []struct {
		name, nnp, user, caps string
		ok                    bool
	}{
		{"current unit", "yes", "", caps, true},
		{"unit with User=root", "yes", "root", caps, false},
		{"older drop-in", "yes", "", "cap_chown cap_kill", false},
		{"no sandbox", "no", "root", caps, true},
	} {
		p := parseSandboxProps("ProtectSystem=strict\nReadWritePaths=/var/lib/armada /var/lib/armada-helper\nNoNewPrivileges=" + tc.nnp + "\nUser=" + tc.user + "\nCapabilityBoundingSet=" + tc.caps)
		for _, runAs := range []string{"", "armada-agent"} {
			failed := false
			for _, c := range doctorSandbox(&Config{StateDir: "/var/lib/armada", RunAs: runAs}, p) {
				failed = failed || c.Status == DoctorFail
			}
			if want := !tc.ok && runAs != ""; failed != want {
				t.Errorf("%s, run_as %q: failed=%v, want %v", tc.name, runAs, failed, want)
			}
		}
	}
}
