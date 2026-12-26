package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/trust"
)

// helper does root jobs for an agent that runs as an ordinary user. It
// assumes that agent may be taken over, and trusts only the config file and
// its own folder (helperDir), which the agent can read parts of but not
// change:
//
//	helper.json   what it has staged and which versions it has seen
//	trust.json    the release trust that counts
//	signing-key   the server's signing key, for servers without a release root
//	agent/        the supervisor's slots
//	packages/     artifacts it has verified
//	certs/        keys of certificate requests that haven't been answered
type helper struct {
	dir      string // helperDir
	stateDir string // the agent's, which it can change at will
	gid      int    // the agent's group: may read artifacts and slots
	launcher string
	log      *slog.Logger
	trust    *trustFile
	now      func() time.Time

	// Changes to packages, and to managed files and certificates, are made
	// one at a time (an agent that was restarted may ask again while the
	// request of the one before is still running).
	pkgMu, fileMu sync.Mutex

	mu  sync.Mutex
	rec helperRecord
}

// helperRecord is helper.json. The folder is in use once it exists.
type helperRecord struct {
	Schema   int                       `json:"schema"`
	RunAs    string                    `json:"run_as"`
	Packages map[string]*packageRecord `json:"packages,omitempty"`
	// Slots says which version was staged in each slot.
	Slots map[string]string `json:"slots,omitempty"`
	// Unknown are requests this version doesn't know, for doctor.
	Unknown []string `json:"unknown_requests,omitempty"`
}

type packageRecord struct {
	// Staged maps each version kept to its artifact in packages/PACKAGE/.
	Staged map[string]string `json:"staged,omitempty"`
	// Candidate is the version staged last: the only one that may be
	// installed. Older ones are there to roll back to.
	Candidate string `json:"candidate,omitempty"`
	// Seen are versions the version command (or deploy link) reported.
	Seen []string `json:"seen,omitempty"`
}

const (
	maxSeenVersions = 10
	maxUnknownNoted = 10
)

// helperDir is the supervisor's own folder, next to the state directory:
// inside it, the agent could replace it.
func helperDir(stateDir string) string { return filepath.Clean(stateDir) + "-helper" }

func helperRecordPath(dir string) string { return filepath.Join(dir, "helper.json") }

func readHelperRecord(dir string) (*helperRecord, error) {
	b, err := os.ReadFile(helperRecordPath(dir))
	if err != nil {
		return nil, err
	}
	var rec helperRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", helperRecordPath(dir), err)
	}
	return &rec, nil
}

// update changes the record and saves it.
func (h *helper) update(fn func(*helperRecord)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(h.rec)
	var next helperRecord
	_ = json.Unmarshal(b, &next)
	if next.Packages == nil {
		next.Packages = map[string]*packageRecord{}
	}
	if next.Slots == nil {
		next.Slots = map[string]string{}
	}
	fn(&next)
	if err := writeJSONDurable(helperRecordPath(h.dir), next); err != nil {
		return err
	}
	h.rec = next
	return nil
}

func (r *helperRecord) pkg(name string) *packageRecord {
	p := r.Packages[name]
	if p == nil {
		p = &packageRecord{}
		r.Packages[name] = p
	}
	if p.Staged == nil {
		p.Staged = map[string]string{}
	}
	return p
}

// staged is where a version's verified artifact is ("" if there is none).
func (h *helper) staged(pkg, version string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.rec.Packages[pkg]
	if p == nil || p.Staged[version] == "" {
		return ""
	}
	return filepath.Join(h.dir, "packages", safeFileName(pkg), p.Staged[version])
}

func (h *helper) candidate(pkg string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.rec.Packages[pkg]; p != nil {
		return p.Candidate
	}
	return ""
}

// known: a version this device has had, so it may be named to a hook.
func (h *helper) known(pkg, version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.rec.Packages[pkg]
	return p != nil && (p.Staged[version] != "" || slices.Contains(p.Seen, version))
}

func (h *helper) seen(pkg, version string) {
	if version == "" || h.known(pkg, version) {
		return
	}
	err := h.update(func(r *helperRecord) {
		p := r.pkg(pkg)
		p.Seen = append(p.Seen, version)
		if n := len(p.Seen) - maxSeenVersions; n > 0 {
			p.Seen = p.Seen[n:]
		}
	})
	if err != nil {
		h.log.Warn("could not record a package version", "package", pkg, "err", err)
	}
}

func (h *helper) noteUnknown(op string) {
	op = safeFileName(truncateStr(op, 40))
	h.mu.Lock()
	skip := slices.Contains(h.rec.Unknown, op) || len(h.rec.Unknown) >= maxUnknownNoted
	h.mu.Unlock()
	if !skip {
		_ = h.update(func(r *helperRecord) { r.Unknown = append(r.Unknown, op) })
	}
}

// ---- the server's signing key ----

func (h *helper) signingKeyPath() string { return filepath.Join(h.dir, "signing-key") }

// signingKey is the key releases are checked against while there is no
// release root: the config's, or the first one the agent passed on.
func (h *helper) signingKey(cfg *Config) string {
	if cfg.SigningPublicKey != "" {
		return cfg.SigningPublicKey
	}
	b, _ := os.ReadFile(h.signingKeyPath())
	return strings.TrimSpace(string(b))
}

func (h *helper) offerSigningKey(cfg *Config, key string) error {
	if key == "" {
		return nil
	}
	switch have := h.signingKey(cfg); have {
	case key:
		return nil
	case "":
		if len(key) > 200 {
			return denied("that isn't a signing key")
		}
		return writeFileDurable(h.signingKeyPath(), []byte(key+"\n"))
	default:
		return denied("the server's release-signing key isn't the one this device took first; if the device moved to another server, stop the agent and remove %s", h.signingKeyPath())
	}
}

// ---- files the agent may read ----

// folder makes a folder under dir that the agent's group can read.
func (h *helper) folder(elem ...string) (string, error) {
	p := h.dir
	for _, e := range elem {
		p = filepath.Join(p, e)
		if err := os.Mkdir(p, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		if err := h.share(p, 0o750); err != nil {
			return "", err
		}
	}
	return p, nil
}

func (h *helper) share(path string, mode fs.FileMode) error {
	if err := os.Chown(path, 0, h.gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// take verifies a download the agent hands over and copies it to dst. The
// agent keeps control of its file, so what is checked is the copy.
func (h *helper) take(c *helperConn, r stageRequest, dst string, mode fs.FileMode) error {
	if !plainFileName(r.Download) {
		return denied("bad download name %q", truncateStr(r.Download, 100))
	}
	if err := h.trust.check(r.instruction(), c.ops.cfg.ReleaseRoot, h.signingKey(c.ops.cfg), h.now()); err != nil {
		return &deniedError{err.Error()}
	}
	root, err := os.OpenRoot(h.stateDir) // keeps links from leading out of it
	if err != nil {
		return err
	}
	defer root.Close()
	// Not blocking: it could be a pipe.
	in, err := root.OpenFile(filepath.Join("downloads", r.Download), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil {
		return err
	} else if !fi.Mode().IsRegular() || fi.Size() != r.Size {
		return denied("the download isn't a file of %d bytes", r.Size)
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		out.Close()
		os.Remove(tmp)
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(in, r.Size+1))
	if err != nil {
		return fail(err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); n != r.Size || got != r.SHA256 {
		return fail(denied("the download isn't the signed release (its SHA-256 is %s)", got))
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		return fail(err)
	}
	if err := h.share(tmp, mode); err != nil {
		return fail(err)
	}
	if err := disk.Rename(tmp, dst); err != nil {
		return fail(err)
	}
	return syncDir(filepath.Dir(dst))
}

// hookRequest checks a request about a package and fills in where the
// artifacts are.
func (h *helper) hookRequest(cfg *Config, r hookRequest) (hookRequest, error) {
	if _, ok := cfg.Packages[r.Package]; !ok {
		return r, denied("package %q is not configured on this device", truncateStr(r.Package, 100))
	}
	if r.Artifact = h.staged(r.Package, r.Version); r.Artifact == "" {
		return r, denied("version %q of %s was never verified on this device", truncateStr(r.Version, 100), r.Package)
	}
	if !h.known(r.Package, r.PreviousVersion) {
		r.PreviousVersion = "" // nothing it can go back to
	}
	r.PreviousArtifact = h.staged(r.Package, r.PreviousVersion)
	return r, nil
}

func (h *helper) installable(r hookRequest) error {
	if r.Version != h.candidate(r.Package) {
		return denied("only the newest release staged can be installed, and that isn't %s", r.Version)
	}
	return nil
}

func commandResult(out string, code int, err error) commandResponse {
	r := commandResponse{Output: out, Code: code}
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

// helperHandlers are the requests the supervisor knows.
var helperHandlers map[string]helperHandler

func init() { // (opNames reads it: an initialiser would be a cycle)
	helperHandlers = map[string]helperHandler{
		"hello": handle(func(_ context.Context, c *helperConn, r helloRequest) (helloResponse, error) {
			c.log.Info("agent connected", "agent", truncateStr(r.Version, 60), "slot", c.ops.sup.slot, "run_as", c.ops.cfg.RunAs)
			return helloResponse{Protocol: helperProtocol, Version: Version, Ops: opNames(), Config: c.raw, CACert: c.ca, Serial: hardwareSerial()}, nil
		}),
		"trust": handle(func(_ context.Context, c *helperConn, r trustRequest) (none, error) {
			b := r.Bundle
			if b == nil {
				b = &trust.Bundle{}
			}
			return none{}, errors.Join(c.h.offerSigningKey(c.ops.cfg, r.SigningKey),
				c.h.trust.offer(b, c.ops.cfg.ReleaseRoot, c.h.now(), c.log))
		}),

		// The TPM. The key belongs to the agent, which keeps it: here it is
		// only used, and only to sign in to the server.
		"hardware-key-create": handle(func(ctx context.Context, c *helperConn, _ none) (hardwareKeyResponse, error) {
			if !c.ops.cfg.HardwareKey {
				return hardwareKeyResponse{}, denied("hardware_key isn't set in this device's config")
			}
			k, err := c.ops.hardwareKeyCreate(ctx)
			if errors.Is(err, hwkey.ErrNoTPM) {
				return hardwareKeyResponse{NoTPM: err.Error()}, nil
			}
			return hardwareKeyResponse{Key: k}, err
		}),
		"hardware-key-sign": handle(func(ctx context.Context, c *helperConn, r hardwareSignRequest) (signatureResponse, error) {
			sig, err := c.ops.hardwareKeySign(ctx, r.Key, r.Message)
			if errors.Is(err, hwkey.ErrOtherTPM) {
				return signatureResponse{OtherTPM: true}, nil
			}
			return signatureResponse{Signature: sig}, err
		}),

		// Packages.
		"stage": handle(func(_ context.Context, c *helperConn, r stageRequest) (stageResponse, error) {
			h := c.h
			if _, ok := c.ops.cfg.Packages[r.Package]; !ok {
				return stageResponse{}, denied("package %q is not configured on this device", truncateStr(r.Package, 100))
			}
			h.pkgMu.Lock()
			defer h.pkgMu.Unlock()
			dir, err := h.folder("packages", safeFileName(r.Package))
			if err != nil {
				return stageResponse{}, err
			}
			name := c.ops.artifactName(r.Package, r.Version)
			dst := filepath.Join(dir, name)
			if err := h.take(c, r, dst, 0o640); err != nil {
				return stageResponse{}, err
			}
			c.log.Info("release verified", "package", r.Package, "version", r.Version)
			return stageResponse{Path: dst}, h.update(func(rec *helperRecord) {
				p := rec.pkg(r.Package)
				p.Staged[r.Version], p.Candidate = name, r.Version
			})
		}),
		"drop-artifact": handle(func(ctx context.Context, c *helperConn, r packageRequest) (none, error) {
			h := c.h
			h.pkgMu.Lock()
			defer h.pkgMu.Unlock()
			path := h.staged(r.Package, r.Version)
			if path == "" {
				return none{}, nil
			}
			err := h.update(func(rec *helperRecord) {
				p := rec.pkg(r.Package)
				delete(p.Staged, r.Version)
				if p.Candidate == r.Version {
					p.Candidate = ""
				}
			})
			if err == nil {
				c.ops.dropArtifact(ctx, r.Package, r.Version, path)
			}
			return none{}, err
		}),
		"package-version": handle(func(ctx context.Context, c *helperConn, r packageRequest) (textResponse, error) {
			if _, ok := c.ops.cfg.Packages[r.Package]; !ok {
				return textResponse{}, denied("package %q is not configured on this device", truncateStr(r.Package, 100))
			}
			v := c.ops.packageVersion(ctx, r.Package)
			c.h.seen(r.Package, v)
			return textResponse{v}, nil
		}),
		"hook": handle(func(ctx context.Context, c *helperConn, r hookRequest) (commandResponse, error) {
			r, err := c.h.hookRequest(c.ops.cfg, r)
			if err != nil {
				return commandResponse{}, err
			}
			pc := c.ops.cfg.Packages[r.Package]
			switch r.Hook {
			case hookInstall:
				if pc.Deploy != nil {
					return commandResponse{}, denied("package %s has no install command", r.Package)
				}
				if err := c.h.installable(r); err != nil {
					return commandResponse{}, err
				}
			case hookHealth, hookRollback, hookConfirm:
			default:
				return commandResponse{}, denied("unknown hook %q", truncateStr(r.Hook, 40))
			}
			if r.Hook != hookHealth {
				c.h.pkgMu.Lock()
				defer c.h.pkgMu.Unlock()
				c.log.Info("running a package hook", "package", r.Package, "hook", r.Hook, "version", r.Version, "previous", r.PreviousVersion)
			}
			return commandResult(c.ops.hook(ctx, r)), nil
		}),
		"deploy-install": handle(func(ctx context.Context, c *helperConn, r hookRequest) (switchedResponse, error) {
			r, err := deployRequest(c, r)
			if err == nil {
				err = c.h.installable(r)
			}
			if err != nil {
				return switchedResponse{}, err
			}
			c.h.pkgMu.Lock()
			defer c.h.pkgMu.Unlock()
			c.log.Info("deploying", "package", r.Package, "version", r.Version)
			switched, err := c.ops.deployInstall(ctx, r)
			resp := switchedResponse{Switched: switched}
			if err != nil {
				resp.Error = err.Error()
			}
			return resp, nil
		}),
		"deploy-rollback": handle(func(ctx context.Context, c *helperConn, r hookRequest) (none, error) {
			r, err := deployRequest(c, r)
			if err != nil {
				return none{}, err
			}
			if r.PreviousVersion == "" {
				return none{}, denied("that version never ran on this device")
			}
			c.h.pkgMu.Lock()
			defer c.h.pkgMu.Unlock()
			c.log.Info("rolling back", "package", r.Package, "to", r.PreviousVersion)
			return none{}, c.ops.deployRollback(ctx, r)
		}),
		"deploy-cleanup": handle(func(ctx context.Context, c *helperConn, r hookRequest) (none, error) {
			r, err := deployRequest(c, r)
			if err != nil {
				return none{}, err
			}
			c.h.pkgMu.Lock()
			defer c.h.pkgMu.Unlock()
			c.ops.deployCleanup(ctx, r)
			return none{}, nil
		}),

		// The agent's own updates.
		"stage-agent": handle(func(_ context.Context, c *helperConn, r stageRequest) (stageResponse, error) {
			h := c.h
			if r.Package != api.AgentPackage {
				return stageResponse{}, denied("%q isn't the agent", truncateStr(r.Package, 100))
			}
			h.pkgMu.Lock()
			defer h.pkgMu.Unlock()
			slot := c.ops.sup.targetSlot(h.dir)
			dir, err := h.folder("agent", "slots", slot)
			if err != nil {
				return stageResponse{}, err
			}
			exe := filepath.Join(dir, c.ops.sup.exeName())
			if err := h.take(c, r, exe, 0o750); err != nil {
				return stageResponse{}, err
			}
			c.log.Info("agent release verified", "version", r.Version, "slot", slot)
			return stageResponse{Path: exe, Slot: slot}, h.update(func(rec *helperRecord) { rec.Slots[slot] = r.Version })
		}),
		"activate": handle(func(ctx context.Context, c *helperConn, r activation) (none, error) {
			c.h.mu.Lock()
			have := c.h.rec.Slots[r.Slot]
			c.h.mu.Unlock()
			if have == "" || have != r.Version {
				return none{}, denied("agent %s isn't staged in slot %q", truncateStr(r.Version, 60), truncateStr(r.Slot, 10))
			}
			r.FromVersion, r.DeploymentID, r.ReleaseID = truncateStr(r.FromVersion, 100), truncateStr(r.DeploymentID, 100), truncateStr(r.ReleaseID, 100)
			return none{}, c.ops.activate(ctx, r)
		}),
		"confirm": handle(func(ctx context.Context, c *helperConn, r packageRequest) (none, error) {
			return none{}, c.ops.confirmBoot(ctx, truncateStr(r.Version, 100))
		}),
		"slots": handle(func(ctx context.Context, c *helperConn, _ none) (*SlotState, error) { return c.ops.slotState(ctx) }),

		// The device.
		"reboot": handle(func(ctx context.Context, c *helperConn, _ none) (none, error) {
			allowed := *c.ops.cfg.AllowReboot
			for _, p := range c.ops.cfg.Packages {
				allowed = allowed || p.RebootRequired // to activate an update
			}
			if !allowed {
				return none{}, denied("reboot is disabled on this device (allow_reboot=false)")
			}
			c.log.Info("rebooting")
			return none{}, c.ops.reboot(ctx)
		}),
		"exec": handle(func(ctx context.Context, c *helperConn, r commandRequest) (commandResponse, error) {
			if !c.ops.cfg.AllowExec {
				return commandResponse{}, denied("exec is disabled on this device (allow_exec=false)")
			}
			ctx, cancel := context.WithTimeout(ctx, c.ops.cfg.CommandTimeout.Duration)
			defer cancel()
			return commandResult(c.ops.exec(ctx, r.Args)), nil
		}),
		"os-update": handle(func(ctx context.Context, c *helperConn, r commandRequest) (commandResponse, error) {
			if !c.ops.cfg.AllowOSUpdates {
				return commandResponse{}, denied("OS package updates are disabled on this device (allow_os_updates=false)")
			}
			// Not while a package's install command may be using apt too.
			c.h.pkgMu.Lock()
			defer c.h.pkgMu.Unlock()
			c.log.Info("updating OS packages", "packages", len(r.Args))
			ctx, cancel := context.WithTimeout(ctx, osUpdateLimit(c.ops.cfg))
			defer cancel()
			out, err := c.ops.osUpdate(ctx, r.Args)
			return commandResult(out, 0, err), nil
		}),
		"restart-service": handle(func(ctx context.Context, c *helperConn, r nameRequest) (commandResponse, error) {
			c.log.Info("restarting a service", "service", fmt.Sprintf("%q", truncateStr(r.Name, 128)))
			out, err := c.ops.restartService(ctx, r.Name)
			return commandResult(out, 0, err), nil
		}),
		"logs": handle(func(ctx context.Context, c *helperConn, r commandRequest) (textResponse, error) {
			if !*c.ops.cfg.AllowLogs {
				return textResponse{}, denied("logs are disabled on this device (allow_logs=false)")
			}
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			out, err := c.ops.collectLogs(ctx, r.Args)
			return textResponse{out}, err
		}),
		"screenshot": handle(func(ctx context.Context, c *helperConn, _ none) (screenshotResponse, error) {
			if !c.ops.cfg.AllowScreenshots {
				return screenshotResponse{}, denied("screenshots are disabled on this device (allow_screenshots=false)")
			}
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			img, how, err := c.ops.screenshot(ctx)
			return screenshotResponse{img, how}, err
		}),
		"health-check": handle(func(ctx context.Context, c *helperConn, r nameRequest) ([]api.CheckResult, error) {
			if !slices.Contains(rootChecks, r.Name) {
				return nil, denied("no root health check named %q", truncateStr(r.Name, 40))
			}
			ctx, cancel := context.WithTimeout(ctx, healthJobTimeout)
			defer cancel()
			return c.ops.healthCheck(ctx, r.Name), nil
		}),

		// Managed files and certificates.
		"apply-files": handle(func(ctx context.Context, c *helperConn, r filesRequest) ([]string, error) {
			if r.Item == nil {
				return nil, denied("no files given")
			}
			c.h.fileMu.Lock()
			defer c.h.fileMu.Unlock()
			c.log.Info("writing managed files", "target", fmt.Sprintf("%q", truncateStr(r.Item.Target, 60)))
			r.Item.Key = api.ConfigFiles + ":" + r.Item.Target // given to the reload command
			return c.ops.applyFiles(ctx, *r.Item, r.PrevNames)
		}),
		"remove-files": handle(func(ctx context.Context, c *helperConn, r filesRequest) (none, error) {
			c.h.fileMu.Lock()
			defer c.h.fileMu.Unlock()
			c.log.Info("removing managed files", "target", fmt.Sprintf("%q", truncateStr(r.Target, 60)))
			return none{}, c.ops.removeFiles(ctx, api.ConfigFiles+":"+r.Target, r.Target, r.Names)
		}),
		"hash-files": handle(func(ctx context.Context, c *helperConn, r filesRequest) (map[string]managedHash, error) {
			return c.ops.hashFiles(ctx, r.Target, r.Names)
		}),
		"cert-reports": handle(func(ctx context.Context, c *helperConn, _ none) ([]api.CertReport, error) {
			return c.ops.certReports(ctx)
		}),
		"cert-csr": handle(func(ctx context.Context, c *helperConn, r api.CertCSRSpec) (textResponse, error) {
			c.h.fileMu.Lock()
			defer c.h.fileMu.Unlock()
			csr, err := c.ops.certCSR(ctx, r)
			return textResponse{csr}, err
		}),
		"cert-install": handle(func(ctx context.Context, c *helperConn, r api.CertInstallSpec) (*api.CertInfo, error) {
			c.h.fileMu.Lock()
			defer c.h.fileMu.Unlock()
			ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			c.log.Info("installing a certificate", "target", fmt.Sprintf("%q", truncateStr(r.Target, 60)))
			return c.ops.certInstall(ctx, r)
		}),
	}
}

func deployRequest(c *helperConn, r hookRequest) (hookRequest, error) {
	r, err := c.h.hookRequest(c.ops.cfg, r)
	if err == nil && c.ops.cfg.Packages[r.Package].Deploy == nil {
		err = denied("package %s isn't deployed this way", r.Package)
	}
	return r, err
}

// IsSplit reports whether the supervisor keeps records apart from the
// agent's, that is, whether the service last started with run_as.
func IsSplit(stateDir string) bool {
	_, err := os.Stat(helperRecordPath(helperDir(filepath.Clean(stateDir))))
	return err == nil
}
