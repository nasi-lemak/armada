package agent

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/disk"
)

// DeployConfig is a structured deployment: the agent unpacks each version
// into DIR/releases/VERSION, points DIR/current at it, restarts the
// service and checks it, and switches back if anything fails. No install,
// health or rollback scripts are needed.
type DeployConfig struct {
	// Dir holds releases/ and the current link (absolute).
	Dir string `json:"dir"`
	// Unpack is how the artifact becomes a release folder: "tar.gz",
	// "tar", "zip", "file" (copied as FileName), or "auto" (the default:
	// by its first bytes; anything not an archive is a file).
	Unpack string `json:"unpack,omitempty"`
	// FileName and FileMode name a single-file artifact in its release
	// folder (default: the package name, 0755).
	FileName string `json:"file_name,omitempty"`
	FileMode string `json:"file_mode,omitempty"`
	// Keep is how many release folders stay (at least 2, default 3): the
	// current one, the one to roll back to, and older ones.
	Keep int `json:"keep,omitempty"`
	// Service is restarted after switching (systemd unit on Linux, launchd
	// label on macOS) and must be active for the health check.
	Service string `json:"service,omitempty"`
	// RestartCommand replaces the service restart.
	RestartCommand []string `json:"restart_command,omitempty"`
	// HealthURL must answer 2xx; HealthTCP (host:port) must accept a
	// connection. Both, the service and health_command (if set) are
	// tried health_retries times, health_interval apart.
	HealthURL string `json:"health_url,omitempty"`
	HealthTCP string `json:"health_tcp,omitempty"`
	// MaxUnpackedMB caps what an archive may unpack to (default 4096).
	MaxUnpackedMB int64 `json:"max_unpacked_mb,omitempty"`
}

const deployMaxEntries = 200_000

func (d *DeployConfig) validate(name string) error {
	if runtime.GOOS == "windows" {
		return fmt.Errorf("package %q: deploy isn't supported on Windows (use installer or install_command)", name)
	}
	if !filepath.IsAbs(d.Dir) || filepath.Clean(d.Dir) == "/" {
		return fmt.Errorf("package %q: deploy.dir must be an absolute folder other than /", name)
	}
	d.Dir = filepath.Clean(d.Dir)
	switch d.Unpack {
	case "":
		d.Unpack = "auto"
	case "auto", "tar.gz", "tar", "zip", "file":
	default:
		return fmt.Errorf("package %q: deploy.unpack must be auto, tar.gz, tar, zip or file, not %q", name, d.Unpack)
	}
	if d.FileName == "" {
		d.FileName = name
	}
	if !filepath.IsLocal(d.FileName) || strings.ContainsAny(d.FileName, `/\`) {
		return fmt.Errorf("package %q: deploy.file_name must be a plain file name", name)
	}
	if d.FileMode == "" {
		d.FileMode = "0755"
	}
	if m, err := strconv.ParseUint(d.FileMode, 8, 32); err != nil || m > 0o777 {
		return fmt.Errorf("package %q: deploy.file_mode must be octal, e.g. 0755", name)
	}
	switch {
	case d.Keep == 0:
		d.Keep = 3
	case d.Keep < 2:
		return fmt.Errorf("package %q: deploy.keep must be at least 2 (the current release and the one to roll back to)", name)
	}
	if d.Service != "" && len(d.RestartCommand) == 0 && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return fmt.Errorf("package %q: deploy.service needs systemd or launchd; use restart_command", name)
	}
	if d.HealthURL != "" && !strings.HasPrefix(d.HealthURL, "http://") && !strings.HasPrefix(d.HealthURL, "https://") {
		return fmt.Errorf("package %q: deploy.health_url must be an http:// or https:// URL", name)
	}
	if d.HealthTCP != "" {
		if _, _, err := net.SplitHostPort(d.HealthTCP); err != nil {
			return fmt.Errorf("package %q: deploy.health_tcp must be host:port", name)
		}
	}
	if d.MaxUnpackedMB <= 0 {
		d.MaxUnpackedMB = 4096
	}
	return nil
}

func (d *DeployConfig) releases() string { return filepath.Join(d.Dir, "releases") }
func (d *DeployConfig) current() string  { return filepath.Join(d.Dir, "current") }

// deployVersionOK: a version names a folder, so it must be a safe name.
func deployVersionOK(v string) bool {
	return v != "" && v != "." && v != ".." && safeFileName(v) == v
}

// currentVersion is the release the current link points at ("" if none).
func (d *DeployConfig) currentVersion() string {
	target, err := os.Readlink(d.current())
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// deployInstall unpacks the artifact as release version and switches to
// it, then restarts the service. The step that failed is in the error;
// switched says whether current was changed (before that, nothing was).
func (o *localOps) deployInstall(ctx context.Context, r hookRequest) (switched bool, err error) {
	d, version, env := o.cfg.Packages[r.Package].Deploy, r.Version, r.env()
	if !deployVersionOK(version) {
		return false, fmt.Errorf("unpack: version %q can't be a folder name (letters, digits, . - _ + only)", version)
	}
	if err := d.checkCurrent(); err != nil {
		return false, fmt.Errorf("switch: %w", err)
	}
	if d.currentVersion() == version {
		// Reinstalling what runs: unpacking over it would change the live
		// folder. Restart and check it instead.
		return true, o.deployRestartStep(ctx, d, version, env)
	}
	if err := d.unpack(r.Artifact, version); err != nil {
		return false, fmt.Errorf("unpack: %w", err)
	}
	if err := fault("deploy-switch"); err != nil {
		return false, fmt.Errorf("switch: %w", err)
	}
	if err := d.switchTo(version); err != nil {
		return false, fmt.Errorf("switch: %w", err)
	}
	return true, o.deployRestartStep(ctx, d, version, env)
}

func (o *localOps) deployRestartStep(ctx context.Context, d *DeployConfig, version string, env []string) error {
	// ARMADA_VERSION stays the update's version (as for hooks); these name
	// the release being started, which on a rollback is the previous one.
	env = append(slices.Clip(env), "ARMADA_RELEASE_VERSION="+version, "ARMADA_RELEASE_DIR="+filepath.Join(d.releases(), version))
	if err := o.deployRestart(ctx, d, env); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	return nil
}

// deployRollback switches back to the previous version (kept in releases/)
// and restarts.
func (o *localOps) deployRollback(ctx context.Context, r hookRequest) error {
	d, version, env := o.cfg.Packages[r.Package].Deploy, r.PreviousVersion, r.env()
	if !deployVersionOK(version) {
		return fmt.Errorf("no release folder for %q", version)
	}
	if fi, err := os.Stat(filepath.Join(d.releases(), version)); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s isn't in %s", version, d.releases())
	}
	if err := d.switchTo(version); err != nil {
		return fmt.Errorf("switch: %w", err)
	}
	return o.deployRestartStep(ctx, d, version, env)
}

// checkCurrent refuses a current that is a real folder or file: switching
// would need to delete it.
func (d *DeployConfig) checkCurrent() error {
	fi, err := os.Lstat(d.current())
	if err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("%s exists and isn't a link; move it into %s first", d.current(), d.releases())
	}
	return nil
}

// switchTo points current at releases/version atomically (a new link
// renamed over the old one).
func (d *DeployConfig) switchTo(version string) error {
	if err := d.checkCurrent(); err != nil {
		return err
	}
	tmp := filepath.Join(d.Dir, ".current-"+randomSuffix())
	if err := os.Symlink(filepath.Join("releases", version), tmp); err != nil {
		return err
	}
	if err := disk.Rename(tmp, d.current()); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(d.Dir)
}

func (o *localOps) deployRestart(ctx context.Context, d *DeployConfig, env []string) error {
	argv := d.RestartCommand
	if len(argv) == 0 && d.Service != "" {
		argv = serviceCommand("restart", d.Service)
	}
	if len(argv) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.cfg.CommandTimeout.Duration)
	defer cancel()
	out, code, err := runCommand(cctx, argv, env)
	if err != nil || code != 0 {
		return errors.New(describeRun(out, code, err))
	}
	return nil
}

// serviceCommand is the service manager's command for op (restart or
// is-active).
func serviceCommand(op, service string) []string {
	if runtime.GOOS == "darwin" {
		if op == "restart" {
			return []string{"launchctl", "kickstart", "-k", "system/" + service}
		}
		return []string{"launchctl", "print", "system/" + service}
	}
	if op == "restart" {
		return []string{"systemctl", "restart", service}
	}
	return []string{"systemctl", "is-active", "--quiet", service}
}

// deployHealth runs the built-in checks once: "" means healthy.
func (a *Agent) deployHealth(ctx context.Context, d *DeployConfig) string {
	timeout := 10 * time.Second
	if d.Service != "" && len(d.RestartCommand) == 0 {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		out, code, err := runCommand(cctx, serviceCommand("is-active", d.Service), nil)
		cancel()
		if err != nil || code != 0 {
			return "service " + d.Service + " isn't running: " + describeRun(out, code, err)
		}
	}
	if d.HealthURL != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		req, _ := http.NewRequestWithContext(cctx, http.MethodGet, d.HealthURL, nil)
		resp, err := healthClient.Do(req)
		if err != nil {
			cancel()
			return "GET " + d.HealthURL + ": " + err.Error()
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		cancel()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Sprintf("GET %s: HTTP %d", d.HealthURL, resp.StatusCode)
		}
	}
	if d.HealthTCP != "" {
		c, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", d.HealthTCP)
		if err != nil {
			return "connect " + d.HealthTCP + ": " + err.Error()
		}
		c.Close()
	}
	return ""
}

// healthClient doesn't follow redirects: a health endpoint that redirects
// (to a login page, say) isn't healthy.
var healthClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (o *localOps) deployCleanup(_ context.Context, r hookRequest) {
	o.cfg.Packages[r.Package].Deploy.cleanup(r.PreviousVersion)
}

// cleanup removes release folders beyond Keep, never the current one
// or keepAlso (the one to roll back to), oldest first, and leftovers of
// interrupted unpacks.
func (d *DeployConfig) cleanup(keepAlso string) {
	entries, err := os.ReadDir(d.releases())
	if err != nil {
		return
	}
	cur := d.currentVersion()
	type rel struct {
		name string
		mod  time.Time
	}
	var rels []rel
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			if strings.HasPrefix(e.Name(), ".unpack-") || strings.HasPrefix(e.Name(), ".old-") {
				os.RemoveAll(filepath.Join(d.releases(), e.Name()))
			}
			continue
		}
		if !e.IsDir() || e.Name() == cur || e.Name() == keepAlso {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		rels = append(rels, rel{e.Name(), fi.ModTime()})
	}
	sort.Slice(rels, func(i, j int) bool { return rels[i].mod.After(rels[j].mod) })
	room := d.Keep - 1 // the current one
	if keepAlso != "" && keepAlso != cur {
		room--
	}
	for i, r := range rels {
		if i >= max(room, 0) {
			os.RemoveAll(filepath.Join(d.releases(), r.name))
		}
	}
}

// unpack makes releases/version from the artifact: into a temporary
// folder first, renamed into place when complete.
func (d *DeployConfig) unpack(artifact, version string) error {
	if err := os.MkdirAll(d.releases(), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(d.releases(), ".unpack-"+randomSuffix())
	if err := os.Mkdir(tmp, 0o755); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	kind := d.Unpack
	if kind == "auto" {
		var err error
		if kind, err = sniffArchive(artifact); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return err
	}
	defer root.Close()
	lim := &unpackLimit{left: d.MaxUnpackedMB << 20, entries: deployMaxEntries}
	switch kind {
	case "tar.gz", "tar":
		err = unpackTar(root, artifact, kind == "tar.gz", lim)
	case "zip":
		err = unpackZip(root, artifact, lim)
	default:
		mode, _ := strconv.ParseUint(d.FileMode, 8, 32)
		err = copyIntoRoot(root, d.FileName, artifact, fs.FileMode(mode), lim)
	}
	if err != nil {
		return err
	}
	// On disk before current points at it: a power cut right after the
	// switch must not leave a release of empty files running.
	if err := flushTree(tmp); err != nil {
		return err
	}
	if err := fault("deploy-flushed"); err != nil {
		return err
	}
	dest := filepath.Join(d.releases(), version)
	// The same version again (an earlier attempt, or a reinstall): the
	// old folder goes aside first, so dest is never half there.
	if _, err := os.Lstat(dest); err == nil {
		old := filepath.Join(d.releases(), ".old-"+randomSuffix())
		if err := disk.Rename(dest, old); err != nil {
			return err
		}
		defer os.RemoveAll(old)
	}
	if err := disk.Rename(tmp, dest); err != nil {
		return err
	}
	ok = true
	return syncDir(d.releases())
}

// sniffArchive tells an archive by its first bytes.
func sniffArchive(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return "tar.gz", nil
	case len(head) >= 4 && string(head[:4]) == "PK\x03\x04":
		return "zip", nil
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar", nil
	}
	return "file", nil
}

type unpackLimit struct {
	left    int64
	entries int
}

func (l *unpackLimit) entry() error {
	l.entries--
	if l.entries < 0 {
		return fmt.Errorf("more than %d entries", deployMaxEntries)
	}
	return nil
}

// cleanEntry checks an archive path: relative, inside the folder.
func cleanEntry(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	clean := path.Clean(name)
	if clean == "." {
		return "", nil
	}
	if strings.Contains(name, `\`) || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", fmt.Errorf("%q points outside the release folder", name)
	}
	return filepath.FromSlash(clean), nil
}

// checkLink allows a symbolic link only to a relative place inside the
// release folder.
func checkLink(name, target string) error {
	if target == "" || filepath.IsAbs(target) || strings.Contains(target, `\`) ||
		!filepath.IsLocal(filepath.Join(filepath.Dir(name), filepath.FromSlash(target))) {
		return fmt.Errorf("link %q -> %q points outside the release folder", name, target)
	}
	return nil
}

func unpackTar(root *os.Root, artifact string, gz bool, lim *unpackLimit) error {
	f, err := os.Open(artifact)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReader(f)
	if gz {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := lim.entry(); err != nil {
			return err
		}
		name, err := cleanEntry(h.Name)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, dirMode(h.FileInfo().Mode())); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := writeEntry(root, name, tr, h.FileInfo().Mode().Perm(), lim); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := checkLink(name, h.Linkname); err != nil {
				return err
			}
			if err := mkParent(root, name); err != nil {
				return err
			}
			if err := root.Symlink(h.Linkname, name); err != nil {
				return err
			}
		case tar.TypeXGlobalHeader:
		default:
			return fmt.Errorf("%q: only files, folders and links are unpacked (tar type %q)", h.Name, string(h.Typeflag))
		}
	}
}

func unpackZip(root *os.Root, artifact string, lim *unpackLimit) error {
	zr, err := zip.OpenReader(artifact)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if err := lim.entry(); err != nil {
			return err
		}
		name, err := cleanEntry(zf.Name)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			if err := root.MkdirAll(name, dirMode(mode)); err != nil {
				return err
			}
		case mode&fs.ModeSymlink != 0:
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			target, err := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if err != nil {
				return err
			}
			if err := checkLink(name, string(target)); err != nil {
				return err
			}
			if err := mkParent(root, name); err != nil {
				return err
			}
			if err := root.Symlink(string(target), name); err != nil {
				return err
			}
		case mode.IsRegular():
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			perm := mode.Perm()
			if perm == 0 {
				perm = 0o644 // archives made on Windows carry no permissions
			}
			err = writeEntry(root, name, rc, perm, lim)
			rc.Close()
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("%q: only files, folders and links are unpacked", zf.Name)
		}
	}
	return nil
}

func dirMode(m fs.FileMode) fs.FileMode {
	if p := m.Perm(); p != 0 {
		return p | 0o700
	}
	return 0o755
}

func mkParent(root *os.Root, name string) error {
	if dir := filepath.Dir(name); dir != "." {
		return root.MkdirAll(dir, 0o755)
	}
	return nil
}

// writeEntry writes one file inside root (which refuses paths that leave
// it, also through links unpacked earlier), counting its size.
func writeEntry(root *os.Root, name string, r io.Reader, perm fs.FileMode, lim *unpackLimit) error {
	if err := mkParent(root, name); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm&0o777)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, lim.left+1))
	lim.left -= n
	if err == nil && lim.left < 0 {
		err = errors.New("unpacks to more than deploy.max_unpacked_mb")
	}
	if err == nil {
		err = f.Chmod(perm & 0o777) // not narrowed by the umask
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func copyIntoRoot(root *os.Root, name, artifact string, perm fs.FileMode, lim *unpackLimit) error {
	f, err := os.Open(artifact)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeEntry(root, name, f, perm, lim)
}

func randomSuffix() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// deployFolders lists the release folders (for doctor and tests).
func (d *DeployConfig) deployFolders() []string {
	entries, _ := os.ReadDir(d.releases())
	var out []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out
}
