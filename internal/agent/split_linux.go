package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// split is the supervisor's side of an agent that runs as another user.
type split struct {
	h      *helper
	user   *user.User
	uid    int
	groups []uint32
	load   func() (*Config, []byte, error)
	log    *slog.Logger
	// ctx ends when the supervisor stops, and with it what is still running.
	ctx context.Context

	cfg *Config // as last read
	raw []byte
}

// agentUser looks up run_as.
func agentUser(name string) (u *user.User, uid, gid int, groups []uint32, err error) {
	if u, err = user.Lookup(name); err != nil {
		return nil, 0, 0, nil, fmt.Errorf("run_as: %w (create it, for example: useradd --system --shell /usr/sbin/nologin %s)", err, name)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	if uid == 0 || gid == 0 {
		return nil, 0, 0, nil, fmt.Errorf("run_as: %s is root or in root's group", name)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, 0, 0, nil, fmt.Errorf("run_as: groups of %s: %w", name, err)
	}
	for _, s := range ids {
		if id, err := strconv.ParseUint(s, 10, 32); err == nil && id != 0 {
			groups = append(groups, uint32(id))
		}
	}
	return u, uid, gid, groups, nil
}

func ownerOf(fi fs.FileInfo) (uid, gid int, links uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1, 0
	}
	return int(st.Uid), int(st.Gid), uint64(st.Nlink)
}

// rootOnlyPath checks that nobody but root can replace path, by changing
// it or a folder above it.
func rootOnlyPath(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		uid, _, _ := ownerOf(fi)
		if uid != 0 {
			return fmt.Errorf("%s belongs to user %d, not root", p, uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("%s can be changed by other users (mode %o)", p, fi.Mode().Perm())
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// startSplit prepares this device for an agent that runs as cfg.RunAs. The
// first time, it takes over what the agent did as root: the folder is still
// root's then, so its contents can be trusted. Afterwards only its own
// folder is.
func startSplit(ctx context.Context, cfg *Config, launcher string, load func() (*Config, []byte, error), log *slog.Logger) (*split, error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("run_as %s needs the agent to be started as root", cfg.RunAs)
	}
	u, uid, gid, groups, err := agentUser(cfg.RunAs)
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Clean(cfg.StateDir)
	if err := os.MkdirAll(filepath.Dir(stateDir), 0o755); err != nil {
		return nil, err
	}
	if err := rootOnlyPath(filepath.Dir(stateDir)); err != nil {
		return nil, fmt.Errorf("run_as: the folder that holds %s must be root's alone: %w", stateDir, err)
	}
	dir := helperDir(stateDir)
	h := &helper{dir: dir, stateDir: stateDir, gid: gid, launcher: launcher, log: log, now: time.Now}
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, explainReadOnly(err, filepath.Dir(dir))
	}
	if fi, err := os.Lstat(dir); err != nil {
		return nil, err
	} else if owner, _, _ := ownerOf(fi); !fi.IsDir() || owner != 0 {
		return nil, fmt.Errorf("%s must be a folder that belongs to root", dir)
	}
	if err := h.share(dir, 0o750); err != nil {
		return nil, err
	}
	// run_as was removed and came back before EndSplit could finish: what
	// it set aside may be the only copy of the device's identity, and must
	// not be used at some later time.
	if _, err := os.Stat(filepath.Join(dir, "returning", "ready")); err == nil {
		if err := EndSplit(stateDir, log); err != nil {
			return nil, err
		}
		if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, explainReadOnly(err, filepath.Dir(dir))
		}
		if err := h.share(dir, 0o750); err != nil {
			return nil, err
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, "returning")); err != nil {
		return nil, err
	}

	rec, err := readHelperRecord(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if rec, err = h.takeOver(cfg); err != nil {
			return nil, fmt.Errorf("move the agent's root files to %s: %w", dir, err)
		}
	case err != nil:
		// Nothing in it can be guessed. Releases have to be downloaded
		// (and verified) again; trust.json is a file of its own.
		log.Error("the supervisor's record is unreadable; starting a new one", "err", err)
		rec = &helperRecord{}
	}
	h.rec = *rec
	if err := h.update(func(r *helperRecord) { r.Schema, r.RunAs = 1, cfg.RunAs }); err != nil {
		return nil, err
	}
	h.trust = loadTrustFile(dir)

	if err := giveStateDir(stateDir, uid, gid); err != nil {
		return nil, fmt.Errorf("give %s to %s: %w", stateDir, cfg.RunAs, err)
	}
	for _, sub := range [][]string{{"agent", "slots"}, {"packages"}} {
		if _, err := h.folder(sub...); err != nil {
			return nil, err
		}
	}
	log.Info("the agent runs as an ordinary user; this process does its root jobs", "run_as", cfg.RunAs, "records", dir)
	return &split{h: h, user: u, uid: uid, groups: groups, load: load, log: log, ctx: ctx}, nil
}

// takeOver moves what root must keep out of a state directory the agent
// used as root until now. Each step can be repeated, in case it is
// interrupted: the record is written last.
func (h *helper) takeOver(cfg *Config) (*helperRecord, error) {
	rec := &helperRecord{Packages: map[string]*packageRecord{}, Slots: map[string]string{}}
	fi, err := os.Lstat(h.stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return nil, err
	}
	if uid, _, _ := ownerOf(fi); uid != 0 {
		h.log.Warn("the state directory isn't root's, so nothing in it is taken over: releases must be verified again", "dir", h.stateDir)
		return rec, nil
	}
	if err := copyIfThere(filepath.Join(h.stateDir, "trust.json"), filepath.Join(h.dir, "trust.json")); err != nil {
		return nil, err
	}
	for _, sub := range []string{"packages", "agent", "certs"} {
		if err := moveTree(filepath.Join(h.stateDir, sub), filepath.Join(h.dir, sub)); err != nil {
			return nil, err
		}
	}
	if err := h.shareTree("packages", 0o640); err != nil {
		return nil, err
	}
	if err := h.shareTree(filepath.Join("agent", "slots"), 0o750); err != nil {
		return nil, err
	}
	if err := h.shareTop("agent"); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(h.stateDir, "state.json")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return rec, nil
		}
		return nil, err
	}
	sf, err := loadState(h.stateDir, h.log)
	if err != nil {
		return nil, err
	}
	moved := func(pkg, version, artifact string) string {
		if version == "" {
			return ""
		}
		p := rec.pkg(pkg)
		to := filepath.Join(h.dir, "packages", safeFileName(pkg), filepath.Base(artifact))
		if fi, err := os.Stat(to); artifact == "" || err != nil || !fi.Mode().IsRegular() {
			if !slices.Contains(p.Seen, version) {
				p.Seen = append(p.Seen, version)
			}
			return ""
		}
		p.Staged[version] = filepath.Base(artifact)
		return to
	}
	err = sf.update(func(s *State) {
		for name, in := range s.Installed {
			in.PreviousArtifact = moved(name, in.PreviousVersion, in.PreviousArtifact)
			in.Artifact = moved(name, in.Version, in.Artifact)
			s.Installed[name] = in
		}
		if p := s.PendingReboot; p != nil {
			p.PreviousArtifact = moved(p.Package, p.PreviousVersion, p.PreviousArtifact)
			p.Artifact = moved(p.Package, p.Version, p.Artifact)
		}
		if p := s.SelfUpdate; p != nil && p.Slot != "" {
			rec.Slots[p.Slot] = p.Version
		}
	})
	if err != nil {
		return nil, err
	}
	if key := sf.get().SigningPublicKey; key != "" {
		if err := h.offerSigningKey(cfg, key); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

// shareTop and shareTree let the agent's group read a folder, and
// everything in it.
func (h *helper) shareTop(rel string) error {
	err := h.share(filepath.Join(h.dir, rel), 0o750)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (h *helper) shareTree(rel string, fileMode fs.FileMode) error {
	top := filepath.Join(h.dir, rel)
	err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return h.share(p, 0o750)
		case d.Type().IsRegular():
			return h.share(p, fileMode)
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func copyIfThere(src, dst string) error {
	b, err := os.ReadFile(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeFileDurable(dst, b)
}

// moveTree moves a folder (or file) of root's, copying it if it is on
// another file system. If src is gone it was moved already.
func moveTree(src, dst string) error {
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.RemoveAll(dst); err != nil { // half a copy
		return err
	}
	err := os.Rename(src, dst)
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(p, to, fi.Mode().Perm())
	})
	if err != nil {
		return err
	}
	return os.RemoveAll(src)
}

// giveStateDir makes the state directory the agent's, once. The folder
// itself changes hands last, so an interrupted change starts over. Links
// are never followed, and a file with a second name is refused: that name
// could be anywhere.
func giveStateDir(dir string, uid, gid int) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if u, g, _ := ownerOf(fi); u == uid && g == gid {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		fi, err := root.Lstat(p)
		if err != nil {
			return err
		}
		if _, _, links := ownerOf(fi); !fi.IsDir() && links > 1 {
			return fmt.Errorf("%s has %d hard links", p, links)
		}
		return root.Lchown(p, uid, gid)
	})
	if err != nil {
		return err
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// reload reads the config again, as an agent started as root would.
func (sp *split) reload() error {
	cfg, raw, err := sp.load()
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		return err
	}
	if cfg.RunAs != sp.user.Username || filepath.Clean(cfg.StateDir) != sp.h.stateDir {
		return errors.New("run_as or state_dir changed: restart the armada-agent service")
	}
	sp.cfg, sp.raw = cfg, raw
	return nil
}

// attach makes cmd run as the agent's user, with a connection to serve.
// Call the function it returns once cmd has started (or failed to).
func (sp *split) attach(cmd *exec.Cmd, sup *supervision) (started func(ok bool), err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket pair: %w", err)
	}
	theirs := os.NewFile(uintptr(fds[1]), "agent")
	f := os.NewFile(uintptr(fds[0]), "supervisor")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		theirs.Close()
		return nil, err
	}
	cmd.ExtraFiles = []*os.File{theirs} // descriptor 3
	cmd.Dir = "/"
	cmd.Env = append(cmd.Env, envHelperFD+"=3", "HOME="+sp.h.stateDir, "USER="+sp.user.Username, "LOGNAME="+sp.user.Username)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(sp.uid), Gid: uint32(sp.h.gid), Groups: sp.groups}}

	c := &helperConn{h: sp.h, raw: sp.raw, conn: conn, log: sp.log, running: map[uint64]context.CancelFunc{},
		ops: &localOps{cfg: sp.cfg, dir: sp.h.dir, log: sp.log, now: time.Now, sup: sup}}
	if sp.cfg.CACert != "" {
		if c.ca, err = os.ReadFile(sp.cfg.CACert); err != nil {
			sp.log.Error("could not read ca_cert", "err", err)
		}
	}
	return func(ok bool) {
		theirs.Close()
		if !ok {
			conn.Close()
			return
		}
		go c.serve(sp.ctx)
	}, nil
}

// ---- back to an agent that runs as root ----

// EndSplit undoes startSplit when run_as is no longer set: the supervisor's
// records go back into the state directory. Everything the agent could have
// written there as its own user is dropped, except what is checked here: it
// must not become input to an agent that is root again.
func EndSplit(stateDir string, log *slog.Logger) error {
	if stateDir == "" || os.Geteuid() != 0 {
		return nil
	}
	stateDir = filepath.Clean(stateDir)
	dir := helperDir(stateDir)
	rec, err := readHelperRecord(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // never split
	}
	if err != nil {
		log.Error("the supervisor's record is unreadable; releases must be downloaded again", "err", err)
		rec = &helperRecord{}
	}
	log.Info("run_as is no longer set: the agent runs as root again", "was", rec.RunAs)
	back := filepath.Join(dir, "returning")
	ready, cleared := filepath.Join(back, "ready"), filepath.Join(back, "cleared")
	mark := func(p string) error { return writeFileDurable(p, []byte("1\n")) }

	if _, err := os.Stat(ready); err != nil {
		if err := os.RemoveAll(back); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(back, "files", "actions"), 0o700); err != nil {
			return err
		}
		if err := keepAgentFiles(stateDir, dir, filepath.Join(back, "files"), rec, log); err != nil {
			return err
		}
		if err := mark(ready); err != nil {
			return err
		}
	}
	if _, err := os.Stat(cleared); err != nil {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return err
		}
		// First make it root's, so nothing new appears in it.
		if err := os.Chown(stateDir, 0, 0); err != nil {
			return err
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := os.RemoveAll(filepath.Join(stateDir, e.Name())); err != nil {
				return err
			}
		}
		if err := mark(cleared); err != nil {
			return err
		}
	}
	for _, name := range []string{"state.json", hardwareKeyFile, "backlog.json", "actions"} {
		if err := moveTree(filepath.Join(back, "files", name), filepath.Join(stateDir, name)); err != nil {
			return err
		}
	}
	for _, name := range []string{"trust.json", "packages", "agent", "certs"} {
		if err := moveTree(filepath.Join(dir, name), filepath.Join(stateDir, name)); err != nil {
			return err
		}
	}
	// The record goes first: without it the rest means nothing. The folder
	// itself stays if the service's sandbox mounts it.
	if err := os.Remove(helperRecordPath(dir)); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		log.Info("left behind, and not used any more", "dir", dir, "err", err)
	}
	return nil
}

// readAgentFile reads a file of the agent's without leaving its folder.
func readAgentFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxManagedFile {
		return nil, fmt.Errorf("%s isn't a file, or is too large", name)
	}
	return io.ReadAll(io.LimitReader(f, maxManagedFile))
}

// keepAgentFiles writes what an agent running as root may keep from the
// time it didn't to dst.
func keepAgentFiles(stateDir, helperDir, dst string, rec *helperRecord, log *slog.Logger) error {
	root, err := os.OpenRoot(stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()

	var st State
	b, err := readAgentFile(root, "state.json")
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // not enrolled
		}
		log.Error("could not read the agent's state; the device has to enroll again", "err", err)
		return nil
	}
	// Artifacts come from the record. Versions it doesn't know are dropped:
	// they are given to hooks.
	artifact := func(pkg, version string) (string, bool) {
		p := rec.Packages[pkg]
		if p == nil || version == "" {
			return "", false
		}
		if name := p.Staged[version]; name != "" {
			return filepath.Join(stateDir, "packages", safeFileName(pkg), name), true
		}
		return "", slices.Contains(p.Seen, version)
	}
	keep := State{Schema: stateSchema, DeviceID: st.DeviceID, DeviceKey: st.DeviceKey, SigningPublicKey: st.SigningPublicKey,
		Epoch: st.Epoch, Outbox: st.Outbox, Config: st.Config, Installed: map[string]InstalledPackage{}}
	if key, err := os.ReadFile(filepath.Join(helperDir, "signing-key")); err == nil {
		keep.SigningPublicKey = strings.TrimSpace(string(key))
	}
	for name, in := range st.Installed {
		path, ok := artifact(name, in.Version)
		if !ok {
			continue
		}
		n := InstalledPackage{Version: in.Version, Artifact: path}
		if prev, ok := artifact(name, in.PreviousVersion); ok {
			n.PreviousVersion, n.PreviousArtifact = in.PreviousVersion, prev
		}
		keep.Installed[name] = n
	}
	if p := st.PendingReboot; p != nil {
		if path, ok := artifact(p.Package, p.Version); ok && path != "" {
			prev, known := artifact(p.Package, p.PreviousVersion)
			if !known {
				p.PreviousVersion = ""
			}
			p.Artifact, p.PreviousArtifact = path, prev
			keep.PendingReboot = p
		}
	}
	if p := st.SelfUpdate; p != nil {
		p.BackupPath = "" // would be copied over the installed agent
		keep.SelfUpdate = p
	}
	if b, err = json.MarshalIndent(keep, "", "  "); err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(dst, "state.json"), b); err != nil {
		return err
	}

	// The hardware key: the TPM's wrapped form, of use only to sign in.
	if b, err := readAgentFile(root, hardwareKeyFile); err == nil {
		var k savedHardwareKey
		if err := json.Unmarshal(b, &k); err == nil {
			if b, err = json.MarshalIndent(k, "", "  "); err != nil {
				return err
			}
			if err := writeFileDurable(filepath.Join(dst, hardwareKeyFile), b); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Error("could not read the hardware key; an administrator may have to unbind this device", "err", err)
	}

	// Remote actions: keep the ids, so none runs twice, and the results not
	// yet delivered. One without a result could have been made up, so it is
	// reported as unknown rather than run as root.
	entries, _ := fs.ReadDir(root.FS(), "actions")
	for i, e := range entries {
		if i >= 2000 {
			break
		}
		var a actionEntry
		b, err := readAgentFile(root, filepath.Join("actions", e.Name()))
		if err != nil || json.Unmarshal(b, &a) != nil || a.ID == "" {
			continue
		}
		a.Args = nil
		if a.Result == nil {
			a.Result = &api.ActionResult{Status: api.ActionUnknown, ExitCode: -1,
				Output: "the agent was changed to run as root before this action finished; check the device before running it again"}
		}
		if b, err = json.Marshal(a); err != nil {
			return err
		}
		if err := writeFileDurable(filepath.Join(dst, "actions", safeFileName(a.ID)+".json"), b); err != nil {
			return err
		}
	}
	if b, err := readAgentFile(root, "backlog.json"); err == nil {
		if samples, _ := parseBacklog(b); len(samples) == 0 {
			return nil
		}
		return writeFileDurable(filepath.Join(dst, "backlog.json"), b)
	}
	return nil
}

// ---- doctor ----

// doctorSplit checks the setup of an agent that runs as another user.
func doctorSplit(cfg *Config, add func(status, title, detail, fix string)) {
	const title = "Agent user"
	if os.Geteuid() != 0 {
		add(DoctorWarn, title, "The agent runs as "+cfg.RunAs+" and its supervisor as root: only root can check their folders.", "Run this as root: sudo armada-agent doctor")
		return
	}
	u, uid, gid, groups, err := agentUser(cfg.RunAs)
	if err != nil {
		add(DoctorFail, title, err.Error()+".", "The agent doesn't start without it (it never falls back to root).")
		return
	}
	dir := helperDir(cfg.StateDir)
	if err := rootOnlyPath(filepath.Dir(filepath.Clean(cfg.StateDir))); err != nil {
		add(DoctorFail, title, "The folder that holds the state directory must be root's alone: "+err.Error()+".", "Use the default state_dir (/var/lib/armada).")
		return
	}
	rec, err := readHelperRecord(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		add(DoctorInfo, title, "The agent will run as "+u.Username+" when it next starts; the supervisor will keep its own records in "+dir+".", "")
		return
	case err != nil:
		add(DoctorWarn, title, err.Error()+".", "The supervisor starts a new record when it restarts.")
		return
	}
	if fi, err := os.Stat(cfg.StateDir); err == nil {
		if owner, _, _ := ownerOf(fi); owner != uid {
			add(DoctorFail, title, fmt.Sprintf("%s belongs to user %d, not to %s.", cfg.StateDir, owner, u.Username), "Restart the armada-agent service: it gives the folder to "+u.Username+".")
			return
		}
	}
	if err := rootOnlyPath(dir); err != nil {
		add(DoctorFail, title, "The supervisor's records aren't safe from other users: "+err.Error()+".", "chown -R root "+dir+" && chmod 750 "+dir)
		return
	}
	if len(rec.Unknown) > 0 {
		add(DoctorWarn, title, "The agent updated itself and now needs root jobs that the installed agent (which does them) doesn't know: "+strings.Join(rec.Unknown, ", ")+".",
			"Install the agent again on this device (the installer, or the .deb).")
	} else {
		add(DoctorOK, title, "The agent runs as "+u.Username+"; its supervisor does the root jobs, and keeps verified releases in "+dir+".", "")
	}
	if cfg.ReleaseRoot == "" {
		add(DoctorInfo, "Release root", "Not pinned: the supervisor takes the first root (or signing key) the agent passes on.",
			"Pin release_root in the config (armadactl trust status shows it), so that an agent taken over before that can't choose it.")
	}
	if ac := cfg.ArtifactCache; ac != nil {
		for _, f := range []string{ac.TLSCert, ac.TLSKey} {
			if f != "" && !readableBy(f, uid, gid, groups) {
				add(DoctorFail, "Artifact cache", u.Username+" can't read "+f+".", "Let its group read the file and the folders above it.")
			}
		}
	}
}

// readableBy tries to open a file as another user.
func readableBy(path string, uid, gid int, groups []uint32) bool {
	cmd := exec.Command("test", "-r", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	return cmd.Run() == nil
}
