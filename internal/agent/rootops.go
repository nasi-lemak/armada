package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/trust"
)

// rootOps is everything the agent does that needs root (see ADR-7). Two
// types implement it:
//
//   - localOps does it in this process, as the agent always has;
//   - helperClient asks the supervisor to do it, when the agent runs as an
//     ordinary user (run_as). The supervisor checks each request against the
//     config and the release trust it reads itself, then uses localOps.
//
// A request names things in the device's config (a package, a managed
// folder, a log), never a path or a command, except exec, which needs
// allow_exec.
type rootOps interface {
	// offerTrust passes on what the server says about release trust.
	offerTrust(ctx context.Context, b *trust.Bundle, signingKey string) error
	// stage takes a verified download and returns the artifact's place.
	stage(ctx context.Context, u api.UpdateInstruction, downloaded string) (string, error)
	dropArtifact(ctx context.Context, pkg, version, path string)
	// packageVersion is what the version command, or deploy's current
	// link, says ("" if neither).
	packageVersion(ctx context.Context, pkg string) string
	hook(ctx context.Context, r hookRequest) (out string, code int, err error)
	deployInstall(ctx context.Context, r hookRequest) (switched bool, err error)
	deployRollback(ctx context.Context, r hookRequest) error
	deployCleanup(ctx context.Context, r hookRequest)

	stageAgent(ctx context.Context, u api.UpdateInstruction, downloaded string) (slot, exe string, err error)
	activate(ctx context.Context, req activation) error
	confirmBoot(ctx context.Context, version string) error
	slotState(ctx context.Context) (*SlotState, error)

	// hardwareKeyCreate and hardwareKeySign use the TPM.
	hardwareKeyCreate(ctx context.Context) (*hwkey.Key, error)
	hardwareKeySign(ctx context.Context, k *hwkey.Key, msg []byte) ([]byte, error)

	reboot(ctx context.Context) error
	exec(ctx context.Context, argv []string) (out string, code int, err error)
	// osUpdate updates installed OS packages, given by name.
	osUpdate(ctx context.Context, packages []string) (string, error)
	restartService(ctx context.Context, name string) (string, error)
	collectLogs(ctx context.Context, args []string) (string, error)
	screenshot(ctx context.Context) (img []byte, how string, err error)
	// healthCheck runs one of rootChecks.
	healthCheck(ctx context.Context, name string) []api.CheckResult

	applyFiles(ctx context.Context, it api.ConfigItem, prevFiles []string) ([]string, error)
	removeFiles(ctx context.Context, key, target string, files []string) error
	hashFiles(ctx context.Context, target string, names []string) (map[string]managedHash, error)

	certReports(ctx context.Context) ([]api.CertReport, error)
	certCSR(ctx context.Context, spec api.CertCSRSpec) (string, error)
	certInstall(ctx context.Context, spec api.CertInstallSpec) (*api.CertInfo, error)
}

// rootChecks are the built-in health checks that need root: raw disk
// access for SMART, the kernel log, and file systems mounted in folders only
// root can enter.
var rootChecks = []string{"storage", "kernel-io", "mounts", "power", "disk-space"}

// Package hooks, by the name a request uses.
const (
	hookInstall  = "install"
	hookHealth   = "health"
	hookRollback = "rollback"
	hookConfirm  = "confirm"
)

// hookRequest names a package's hook (or deploy step) and the versions it
// is about.
type hookRequest struct {
	Package         string `json:"package"`
	Hook            string `json:"hook,omitempty"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previous_version,omitempty"`
	// Where the artifacts are. Not part of a request to the supervisor,
	// which looks them up in its own record.
	Artifact         string `json:"-"`
	PreviousArtifact string `json:"-"`
}

func (r hookRequest) env() []string {
	return []string{
		"ARMADA_PACKAGE=" + r.Package,
		"ARMADA_VERSION=" + r.Version,
		"ARMADA_ARTIFACT=" + r.Artifact,
		"ARMADA_PREVIOUS_VERSION=" + r.PreviousVersion,
		"ARMADA_PREVIOUS_ARTIFACT=" + r.PreviousArtifact,
	}
}

// root is what does the agent's root jobs.
func (a *Agent) root() rootOps {
	if a.cfg.helper != nil {
		return a.cfg.helper
	}
	return a.local()
}

func (a *Agent) local() *localOps {
	return &localOps{cfg: a.cfg, dir: a.cfg.StateDir, log: a.log, now: a.now, sup: a.sup}
}

// localOps does root jobs in this process.
type localOps struct {
	cfg *Config
	// dir holds what these jobs keep: package artifacts, agent slots and
	// the keys of certificate requests. It is the state directory, or the
	// supervisor's own folder when the agent runs as another user.
	dir string
	log *slog.Logger
	now func() time.Time
	sup *supervision
}

var _ rootOps = (*localOps)(nil)

// offerTrust: the agent keeps the release trust itself.
func (o *localOps) offerTrust(context.Context, *trust.Bundle, string) error { return nil }

// packageDir and artifactName say where a version's artifact is kept.
func (o *localOps) packageDir(pkg string) string {
	return filepath.Join(o.dir, "packages", safeFileName(pkg))
}

func (o *localOps) artifactName(pkg, version string) string {
	return safeFileName(version) + o.cfg.Packages[pkg].artifactExt()
}

func (o *localOps) stage(_ context.Context, u api.UpdateInstruction, downloaded string) (string, error) {
	dir := o.packageDir(u.Package)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	artifact := filepath.Join(dir, o.artifactName(u.Package, u.Version))
	// On disk before it counts: a later rollback installs this file.
	if err := flushFile(downloaded); err != nil {
		return "", err
	}
	if err := disk.Rename(downloaded, artifact); err != nil {
		return "", err
	}
	return artifact, syncDir(dir)
}

func (o *localOps) dropArtifact(_ context.Context, _, _, path string) {
	os.Remove(path)
	os.Remove(path + ".log")
}

func (o *localOps) packageVersion(ctx context.Context, pkg string) string {
	p := o.cfg.Packages[pkg]
	if len(p.VersionCommand) > 0 {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if out, code, err := runCommand(cctx, p.VersionCommand, nil); err == nil && code == 0 {
			return firstLine(out)
		}
		return ""
	}
	if p.Deploy != nil {
		return p.Deploy.currentVersion()
	}
	return ""
}

func (o *localOps) hook(ctx context.Context, r hookRequest) (string, int, error) {
	pc := o.cfg.Packages[r.Package]
	var argv []string
	switch r.Hook {
	case hookInstall:
		argv = pc.installArgv(r.Artifact)
	case hookHealth:
		argv = pc.HealthCommand
	case hookRollback:
		argv = pc.RollbackCommand
	case hookConfirm:
		argv = pc.ConfirmCommand
	default:
		return "", -1, fmt.Errorf("unknown hook %q", r.Hook)
	}
	cctx, cancel := context.WithTimeout(ctx, o.cfg.CommandTimeout.Duration)
	defer cancel()
	return runCommand(cctx, argv, r.env())
}

func (o *localOps) stageAgent(_ context.Context, _ api.UpdateInstruction, downloaded string) (string, string, error) {
	slot := o.sup.targetSlot(o.dir)
	exe := slotExe(o.dir, slot, o.sup.exeName())
	if err := copyExeDurable(downloaded, exe); err != nil {
		return "", "", err
	}
	return slot, exe, nil
}

func (o *localOps) activate(_ context.Context, req activation) error {
	return writeJSONDurable(activationPath(o.dir), req)
}

func (o *localOps) confirmBoot(_ context.Context, version string) error {
	return o.sup.confirm(o.dir, version)
}

func (o *localOps) slotState(context.Context) (*SlotState, error) { return ReadSlotState(o.dir) }

func (o *localOps) reboot(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, code, err := runCommand(cctx, o.cfg.RebootCommand, nil)
	if err != nil || code != 0 {
		return errors.New(describeRun(out, code, err))
	}
	return nil
}

func (o *localOps) exec(ctx context.Context, argv []string) (string, int, error) {
	return runCommand(ctx, argv, nil)
}

func (o *localOps) restartService(ctx context.Context, name string) (string, error) {
	return applyFix(ctx, api.SelfHealingAct{Type: api.FixRestartService, Service: name})
}

func (o *localOps) screenshot(ctx context.Context) ([]byte, string, error) {
	return captureScreen(ctx, o.cfg.ScreenshotCommand)
}

func (o *localOps) healthCheck(ctx context.Context, name string) []api.CheckResult {
	hc := o.cfg.Health
	hc.defaults()
	for _, c := range platformChecks() {
		if c.name == name && slices.Contains(rootChecks, name) {
			return c.run(ctx, &hc)
		}
	}
	return nil
}

// plainFileName: a file in a managed folder is named, never a path.
func plainFileName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

// managedHash is what is in a managed file now.
type managedHash struct {
	SHA256  string `json:"sha256,omitempty"`
	Missing bool   `json:"missing,omitempty"`
	Error   string `json:"error,omitempty"`
}
