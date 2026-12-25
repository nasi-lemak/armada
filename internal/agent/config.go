// Package agent implements the on-device Armada agent: enrollment,
// heartbeats, signed artifact downloads, package updates with health checks
// and rollback, self-update, and remote actions.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/rollout"
)

// Duration is a time.Duration that marshals as a string like "30s".
type Duration struct{ time.Duration }

// UnmarshalJSON accepts "30s" style strings or integer seconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		d.Duration = v
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return errors.New("duration must be a string like \"30s\" or a number of seconds")
	}
	d.Duration = time.Duration(n) * time.Second
	return nil
}

// MarshalJSON writes the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// PackageConfig describes how to install a package on this device.
//
// Commands are argv arrays (no shell) and receive these environment variables:
//
//	ARMADA_PACKAGE, ARMADA_VERSION, ARMADA_ARTIFACT,
//	ARMADA_PREVIOUS_VERSION, ARMADA_PREVIOUS_ARTIFACT
type PackageConfig struct {
	// InstallCommand installs the downloaded artifact. Required unless
	// Installer is set.
	InstallCommand []string `json:"install_command"`
	// Installer installs a Windows installer without an install_command:
	// "msi" runs msiexec /i ARTIFACT /qn /norestart (logging next to the
	// artifact), "exe" runs the artifact itself with InstallerArgs. The
	// artifact is kept with that extension.
	Installer string `json:"installer,omitempty"`
	// InstallerArgs are extra arguments: MSI properties (e.g. ALLUSERS=1)
	// or an exe installer's silent-install flags (required, e.g. /S,
	// /VERYSILENT, /quiet: without them it waits for a click nobody sees).
	InstallerArgs []string `json:"installer_args,omitempty"`
	// SuccessExitCodes are install exit codes, besides 0, that mean it worked.
	SuccessExitCodes []int `json:"success_exit_codes,omitempty"`
	// RestartExitCodes mean it installed and needs a restart to finish
	// (default with an installer: 3010 and 1641, the Windows convention).
	// The update is reported as succeeded with that note; with
	// reboot_required the agent restarts the device as usual.
	RestartExitCodes []int `json:"restart_exit_codes,omitempty"`
	// HealthCommand verifies the new version works; non-zero exit means unhealthy.
	HealthCommand []string `json:"health_command,omitempty"`
	// HealthRetries is how many times to try the health check (default 3).
	HealthRetries int `json:"health_retries,omitempty"`
	// HealthInterval is the wait between health check attempts (default 5s).
	HealthInterval Duration `json:"health_interval,omitempty"`
	// RollbackCommand restores the previous version after a failed install or health check.
	RollbackCommand []string `json:"rollback_command,omitempty"`
	// VersionCommand prints the installed version. If unset, the agent
	// reports the last version it installed.
	VersionCommand []string `json:"version_command,omitempty"`
	// RebootRequired is for updates that take effect on reboot, such as A/B
	// OS images (RAUC, SWUpdate, Mender). After install_command the agent
	// reboots; when it starts again it checks version_command reports the new
	// version, runs health_command, then confirm_command. Booting the old
	// version (the bootloader fell back) is reported as rolled back.
	RebootRequired bool `json:"reboot_required,omitempty"`
	// ConfirmCommand marks a rebooted update good, e.g. ["rauc", "status", "mark-good"].
	ConfirmCommand []string `json:"confirm_command,omitempty"`
	// Deploy installs without scripts: unpack into a release folder, switch
	// a link, restart, check, and switch back on failure (see DeployConfig).
	Deploy *DeployConfig `json:"deploy,omitempty"`
}

var userNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Config is the agent configuration file (JSON).
type Config struct {
	ServerURL       string `json:"server_url"`
	EnrollmentToken string `json:"enrollment_token,omitempty"`
	// Name is the device name shown in the dashboard (default: hostname).
	Name     string `json:"name,omitempty"`
	StateDir string `json:"state_dir"`
	// RunAs is the user the agent runs as (Linux). The supervisor stays
	// root and does the jobs that need it, checked against this config.
	// Empty: the agent runs as the user that started it, usually root.
	RunAs string `json:"run_as,omitempty"`
	// HardwareKey binds this device to a key held by its TPM 2.0 (Linux,
	// Windows): its device key then works only together with it, so a copy
	// of the state directory or the disk can't pass for this device.
	HardwareKey bool `json:"hardware_key,omitempty"`
	// TPMDevice is the TPM to use, if not the system's: a device file, or
	// the socket of a software TPM.
	TPMDevice string `json:"tpm_device,omitempty"`
	// SigningPublicKey pins the server's release-signing key (base64 ed25519).
	// If empty, the key received at enrollment is trusted from then on.
	SigningPublicKey string `json:"signing_public_key,omitempty"`
	// ReleaseRoot pins the release root ("sha256:…", from armadactl trust
	// status). With it, releases must be signed under that root from the
	// start. Without it, the agent takes the root the server first offers.
	ReleaseRoot string `json:"release_root,omitempty"`
	// CACert is an optional PEM bundle for a private CA.
	CACert string `json:"ca_cert,omitempty"`

	// AutoUpdate lets the agent install updates the server offers (default true).
	AutoUpdate *bool `json:"auto_update,omitempty"`
	// MaintenanceWindow restricts installs to local-time windows, e.g. "02:00-05:00"
	// or "01:00-03:00,13:00-14:00". Empty means any time.
	MaintenanceWindow string `json:"maintenance_window,omitempty"`

	// AllowReboot permits the "reboot" action (default true).
	AllowReboot *bool `json:"allow_reboot,omitempty"`
	// AllowExec permits the "exec" action, which runs arbitrary commands (default false).
	AllowExec bool `json:"allow_exec,omitempty"`
	// AllowOSUpdates permits the "os-update" action (Linux, default false):
	// the server names installed OS packages with known vulnerabilities,
	// and the agent has apt, apk or dnf update them from the repositories
	// this device already uses. It needs software_inventory.
	AllowOSUpdates bool `json:"allow_os_updates,omitempty"`
	// AllowScreenshots permits the "screenshot" action (default false):
	// whoever runs this device agrees to remote screenshots by setting it.
	AllowScreenshots bool `json:"allow_screenshots,omitempty"`
	// TunnelTargets are the host:port addresses remote support tunnels may
	// reach from this device, e.g. ["127.0.0.1:22", "127.0.0.1:3389"]
	// (default none: no tunnels). The server must allow tunnels too.
	TunnelTargets []string `json:"tunnel_targets,omitempty"`
	// SoftwareInventory reports the OS packages installed (dpkg, apk or
	// rpm) for vulnerability matching; default true. The list is sent only
	// when it changes.
	SoftwareInventory *bool `json:"software_inventory,omitempty"`
	// ScreenshotCommand, if set, captures the screen and writes a PNG to
	// stdout, e.g. ["sudo","-u","kiosk","env","DISPLAY=:0","import","-window","root","png:-"].
	// Without it the agent tries grim, import, scrot (Linux), screencapture
	// (macOS) or PowerShell (Windows).
	ScreenshotCommand []string `json:"screenshot_command,omitempty"`
	// AllowLogs permits the "logs" action: reading the systemd journal and
	// the files listed in LogFiles (default true).
	AllowLogs *bool `json:"allow_logs,omitempty"`
	// LogFiles names log files the server may ask for, e.g.
	// {"app": "/var/log/myapp/app.log"}. Only these files can be read.
	LogFiles map[string]string `json:"log_files,omitempty"`
	// DisableDelta always downloads updates in full instead of reusing
	// chunks of the installed version.
	DisableDelta bool `json:"disable_delta,omitempty"`
	// DisablePush turns off the long-poll connection that lets the server
	// reach this device instantly. Actions then wait for the next heartbeat.
	DisablePush bool `json:"disable_push,omitempty"`
	// RebootCommand is run for the reboot action (default ["systemctl",
	// "reboot"]; macOS ["shutdown", "-r", "now"]; Windows ["shutdown", "/r", "/t", "0"]).
	RebootCommand []string `json:"reboot_command,omitempty"`
	// CommandTimeout bounds install, health, rollback and exec commands (default 10m).
	CommandTimeout Duration `json:"command_timeout,omitempty"`
	// SelfUpdateHealthTimeout is how long a self-updated agent has to
	// complete a heartbeat before the supervisor goes back to the previous
	// one (default 10m).
	SelfUpdateHealthTimeout Duration `json:"self_update_health_timeout,omitempty"`

	// Packages maps package names to install instructions. The agent always
	// manages its own package ("armada-agent") without configuration.
	Packages map[string]PackageConfig `json:"packages,omitempty"`

	// Health tunes the built-in hardware checks (storage, temperature, power…).
	Health HealthConfig `json:"health,omitempty"`

	// Peripherals makes this agent a gateway for nearby devices (BLE sensors…).
	Peripherals *PeripheralsConfig `json:"peripherals,omitempty"`

	// ManagedConfig names directories the server may write configuration
	// files into (config profiles of kind "files" target these names).
	// Nothing outside these directories can be written.
	ManagedConfig map[string]ManagedConfigTarget `json:"managed_config,omitempty"`
	// ManagedCerts names certificates the server may renew (with a CSR made
	// on the device and the signed certificate sent back).
	ManagedCerts map[string]ManagedCert `json:"managed_certs,omitempty"`
	// ArtifactCache makes this agent a site cache: it keeps release files
	// for the devices near it. Register it on the server too
	// (docs/artifact-caches.md).
	ArtifactCache *ArtifactCacheConfig `json:"artifact_cache,omitempty"`
	// AllowRemoteSettings lets config profiles override maintenance_window
	// and auto_update (default true).
	AllowRemoteSettings *bool `json:"allow_remote_settings,omitempty"`

	// Set in an agent that runs as RunAs: who does its root jobs, and the
	// contents of ca_cert (which RunAs may not be able to read).
	helper *helperClient
	caPEM  []byte
}

// rootDir is where the supervisor's records, package artifacts and the
// release trust that counts are kept: the state directory, or a folder of
// the supervisor's own when the agent runs as another user.
func (c *Config) rootDir() string {
	if c.RunAs != "" {
		return helperDir(c.StateDir)
	}
	return c.StateDir
}

// ManagedConfigTarget is a directory the server manages files in.
type ManagedConfigTarget struct {
	Dir string `json:"dir"`
	// ReloadCommand runs after files change (e.g. systemctl reload myapp).
	// If it fails, the previous files are restored and it runs again.
	ReloadCommand []string `json:"reload_command,omitempty"`
}

// LoadConfig reads a JSON config file. A missing file yields an empty config
// so flags/environment alone can configure the agent.
func LoadConfig(path string) (*Config, error) {
	cfg := &Config{}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			if cfg, err = ParseConfig(b); err != nil {
				return nil, fmt.Errorf("parse %s: %w", path, err)
			}
		}
	}
	return cfg, nil
}

// ParseConfig reads a config file's contents (empty: an empty config). The
// state directory gets its default here, not only in Validate: the
// supervisor uses it before the agent validates the config, and self-updates
// are never tried if the two look in different places.
func ParseConfig(b []byte) (*Config, error) {
	cfg := &Config{}
	if len(b) == 0 {
		cfg.StateDir = DefaultStateDir()
		return cfg, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir()
	}
	return cfg, nil
}

// Validate fills defaults and checks the configuration.
func (c *Config) Validate() error {
	c.ServerURL = strings.TrimRight(c.ServerURL, "/")
	if c.ServerURL == "" {
		return errors.New("server_url is required")
	}
	if !strings.HasPrefix(c.ServerURL, "http://") && !strings.HasPrefix(c.ServerURL, "https://") {
		return errors.New("server_url must start with http:// or https://")
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir()
	}
	if c.RunAs != "" {
		if runtime.GOOS != "linux" {
			return errors.New("run_as works on Linux only")
		}
		if !userNameRe.MatchString(c.RunAs) || c.RunAs == "root" {
			return fmt.Errorf("run_as must name an ordinary user, not %q", c.RunAs)
		}
		if !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) == "/" {
			return errors.New("run_as needs state_dir to be an absolute path other than /")
		}
	}
	if c.HardwareKey && c.TPMDevice == "" && hwkey.SystemDevice == "" {
		return errors.New("hardware_key needs a TPM, on Linux or Windows")
	}
	if ac := c.ArtifactCache; ac != nil {
		if ac.Listen == "" {
			return errors.New("artifact_cache.listen is required, e.g. \":8089\"")
		}
		if (ac.TLSCert == "") != (ac.TLSKey == "") {
			return errors.New("artifact_cache needs both tls_cert and tls_key, or neither")
		}
		if ac.MaxSizeMB < 0 {
			return errors.New("artifact_cache.max_size_mb can't be negative")
		}
	}
	if c.ReleaseRoot != "" && !rootPinRe.MatchString(c.ReleaseRoot) {
		return errors.New(`release_root must look like "sha256:" followed by 64 hex digits (armadactl trust status shows it)`)
	}
	if c.AutoUpdate == nil {
		t := true
		c.AutoUpdate = &t
	}
	if c.AllowReboot == nil {
		t := true
		c.AllowReboot = &t
	}
	if c.AllowLogs == nil {
		t := true
		c.AllowLogs = &t
	}
	if c.AllowRemoteSettings == nil {
		t := true
		c.AllowRemoteSettings = &t
	}
	for name, mc := range c.ManagedConfig {
		if !filepath.IsAbs(mc.Dir) || filepath.Clean(mc.Dir) == "/" {
			return fmt.Errorf("managed_config %q: dir must be an absolute path other than /", name)
		}
	}
	for name, mc := range c.ManagedCerts {
		if !safeName(name) {
			return fmt.Errorf("managed_certs %q: names use letters, digits, - and _", name)
		}
		if err := mc.validate(name); err != nil {
			return err
		}
	}
	if len(c.RebootCommand) == 0 {
		c.RebootCommand = defaultRebootCommand()
	}
	if c.CommandTimeout.Duration <= 0 {
		c.CommandTimeout.Duration = 10 * time.Minute
	}
	if _, err := ParseWindows(c.MaintenanceWindow); err != nil {
		return err
	}
	if c.Peripherals != nil {
		if err := c.Peripherals.Validate(); err != nil {
			return err
		}
	}
	for _, t := range c.TunnelTargets {
		if host, port, err := net.SplitHostPort(t); err != nil || host == "" || port == "" {
			return fmt.Errorf("tunnel_targets: %q must be host:port, e.g. 127.0.0.1:22", t)
		}
	}
	for name, p := range c.Packages {
		switch {
		case p.Deploy != nil:
			if len(p.InstallCommand) > 0 || p.Installer != "" || len(p.RollbackCommand) > 0 || p.RebootRequired {
				return fmt.Errorf("package %q: deploy does the install and rollback itself: leave out install_command, installer, rollback_command and reboot_required", name)
			}
			d := *p.Deploy
			if err := d.validate(name); err != nil {
				return err
			}
			p.Deploy = &d
		case p.Installer == "":
			if len(p.InstallCommand) == 0 {
				return fmt.Errorf("package %q: install_command (or installer) is required", name)
			}
		case p.Installer == "msi" || p.Installer == "exe":
			if len(p.InstallCommand) > 0 {
				return fmt.Errorf("package %q: use install_command or installer, not both", name)
			}
			if p.Installer == "exe" && len(p.InstallerArgs) == 0 {
				return fmt.Errorf("package %q: an exe installer needs installer_args with its silent-install flags (e.g. /S or /VERYSILENT)", name)
			}
			if p.RestartExitCodes == nil {
				p.RestartExitCodes = []int{3010, 1641}
			}
		default:
			return fmt.Errorf("package %q: installer must be msi or exe, not %q", name, p.Installer)
		}
		if p.RebootRequired && len(p.VersionCommand) == 0 {
			return fmt.Errorf("package %q: reboot_required needs version_command, to tell which version booted", name)
		}
		if p.HealthRetries <= 0 {
			p.HealthRetries = 3
		}
		if p.HealthInterval.Duration <= 0 {
			p.HealthInterval.Duration = 5 * time.Second
		}
		c.Packages[name] = p
	}
	return nil
}

// Window is a daily local-time interval in minutes since midnight. End may be
// less than Start for windows that span midnight.
type Window = rollout.Window

// ParseWindows parses "HH:MM-HH:MM[,HH:MM-HH:MM...]".
func ParseWindows(s string) ([]Window, error) { return rollout.ParseWindows(s) }

// InWindow reports whether t falls in any window. No windows means always.
func InWindow(ws []Window, t time.Time) bool { return rollout.InWindow(ws, t) }

// artifactExt is the extension a package's artifacts are kept with:
// msiexec and Windows need .msi and .exe.
func (p PackageConfig) artifactExt() string {
	switch p.Installer {
	case "msi":
		return ".msi"
	case "exe":
		return ".exe"
	}
	return ""
}

// installArgv is the command that installs artifact.
func (p PackageConfig) installArgv(artifact string) []string {
	switch p.Installer {
	case "msi":
		return append([]string{"msiexec.exe", "/i", artifact, "/qn", "/norestart", "/l*v", artifact + ".log"}, p.InstallerArgs...)
	case "exe":
		return append([]string{artifact}, p.InstallerArgs...)
	}
	return p.InstallCommand
}

// installOutcome classifies a non-zero install exit code.
func (p PackageConfig) installOutcome(code int) (ok, restart bool) {
	if slices.Contains(p.RestartExitCodes, code) {
		return true, true
	}
	return slices.Contains(p.SuccessExitCodes, code), false
}

// msiExitCodes explains msiexec's common failures.
var msiExitCodes = map[int]string{
	1602: "the installation was cancelled",
	1603: "fatal error during installation",
	1618: "another installation is already in progress; try again when it has finished",
	1619: "the installation package could not be opened",
	1620: "the installation package could not be opened (not a valid package)",
	1625: "installation is forbidden by system policy",
	1633: "this package is not supported on this platform",
	1638: "another version of this product is already installed",
	1639: "invalid command line argument",
}

// describeInstallFailure is describeRun with what an installer's exit code means.
func (p PackageConfig) describeInstallFailure(artifact, out string, code int, err error) string {
	s := describeRun(out, code, err)
	if err == nil && p.Installer == "msi" {
		if m, ok := msiExitCodes[code]; ok {
			s += " (" + m + ")"
		}
		s += "; the msiexec log is " + artifact + ".log"
	}
	return s
}

// ArtifactCacheConfig sets up a site cache.
type ArtifactCacheConfig struct {
	// Listen is the address devices reach it on, e.g. ":8089".
	Listen string `json:"listen"`
	// Dir holds the files (default: <state_dir>/cache).
	Dir string `json:"dir,omitempty"`
	// MaxSizeMB bounds the files kept (default 20480); the least recently
	// used go first.
	MaxSizeMB int64 `json:"max_size_mb,omitempty"`
	// TLSCert and TLSKey serve HTTPS (devices must trust the certificate:
	// a public CA, or their ca_cert).
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
}
