package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/disk"
)

// The supervisor makes agent self-updates crash-safe. The installed binary
// (the launcher, which the service manager starts) is never replaced by a
// self-update. It runs the agent as a child process from one of two slots:
//
//	<state_dir>/agent/slots/a/armada-agent
//	<state_dir>/agent/slots/b/armada-agent
//
// or, until the first self-update, the launcher binary itself ("base").
//
// A self-update writes the new binary into the slot not in use, checks it
// runs, durably writes an activation request, and exits with ExitRestart.
// The supervisor turns the request into a pending candidate and counts each
// boot of it durably *before* starting it. The candidate confirms it is
// healthy (after its first successful heartbeat) by writing a confirmation
// for its boot; only then does it become the active slot. If it exits
// MaxBoots times without confirming, or doesn't confirm within
// HealthTimeout, the supervisor stops it and goes back to the slot that was
// active, recording why. The agent that comes back reports the rollback.
//
// With run_as (helper.go) all of this is in the supervisor's own folder, and
// the agent asks it to write there. Otherwise
// only the supervisor writes slots.json; the agent writes activate.json
// (then exits) and confirm.json (once per boot).

// ExitRestart is the exit code with which the agent asks its supervisor to
// start it again at once (after a self-update or a restart-agent action).
const ExitRestart = 75

// Environment the supervisor gives the agent.
const (
	EnvSupervised = "ARMADA_SUPERVISED" // "1"
	envBootID     = "ARMADA_BOOT_ID"
	envSlot       = "ARMADA_SLOT"
	envLauncher   = "ARMADA_LAUNCHER"
)

const (
	slotBase = "base"
	slotA    = "a"
	slotB    = "b"
)

// SlotCandidate is a new agent binary waiting to prove itself.
type SlotCandidate struct {
	Slot         string    `json:"slot"`
	Version      string    `json:"version"`
	FromVersion  string    `json:"from_version"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	ReleaseID    string    `json:"release_id,omitempty"`
	RequestedAt  time.Time `json:"requested_at"`
	Boots        int       `json:"boots"`
	FirstBootAt  time.Time `json:"first_boot_at,omitzero"`
}

// SlotResult is how the last candidate ended.
type SlotResult struct {
	Slot        string    `json:"slot"`
	Version     string    `json:"version"`
	FromVersion string    `json:"from_version"`
	Status      string    `json:"status"` // succeeded | rolled_back
	Message     string    `json:"message"`
	At          time.Time `json:"at"`
}

// SlotState is the supervisor's record (slots.json).
type SlotState struct {
	Schema        int    `json:"schema"`
	Active        string `json:"active"` // base | a | b
	ActiveVersion string `json:"active_version,omitempty"`
	// LauncherHash identifies the launcher binary the active slot was
	// chosen under. A different launcher (the package was upgraded or
	// reinstalled) takes over again: an explicit install wins.
	LauncherHash string         `json:"launcher_hash,omitempty"`
	Pending      *SlotCandidate `json:"pending,omitempty"`
	Last         *SlotResult    `json:"last,omitempty"`
}

// activation is the agent's request to try a new binary.
type activation struct {
	Slot         string    `json:"slot"`
	Version      string    `json:"version"`
	FromVersion  string    `json:"from_version"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	ReleaseID    string    `json:"release_id,omitempty"`
	RequestedAt  time.Time `json:"requested_at"`
}

// confirmation is the agent's word that a boot is healthy.
type confirmation struct {
	BootID  string    `json:"boot_id"`
	Slot    string    `json:"slot"`
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

func supervisorDir(stateDir string) string { return filepath.Join(stateDir, "agent") }
func slotsPath(stateDir string) string     { return filepath.Join(supervisorDir(stateDir), "slots.json") }
func activationPath(stateDir string) string {
	return filepath.Join(supervisorDir(stateDir), "activate.json")
}
func confirmPath(stateDir string) string {
	return filepath.Join(supervisorDir(stateDir), "confirm.json")
}
func slotExe(stateDir, slot, name string) string {
	return filepath.Join(supervisorDir(stateDir), "slots", slot, name)
}

// ReadSlotState reads the supervisor's record; nil if there is none.
func ReadSlotState(stateDir string) (*SlotState, error) {
	b, err := os.ReadFile(slotsPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var st SlotState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", slotsPath(stateDir), err)
	}
	return &st, nil
}

func writeJSONDurable(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileDurable(path, b)
}

// Supervisor runs the agent and keeps self-updates safe; see above.
type Supervisor struct {
	StateDir string
	// Launcher is this binary: the base slot, and the name slot binaries get.
	Launcher string
	Args     []string // the agent's command-line arguments
	// RunAs, if set, is the user the agent runs as (Linux). The supervisor
	// then does the agent's root jobs (helper.go) and keeps its records in
	// a folder of its own. LoadConfig reads the config, and the config
	// file's contents; it is called each time the agent starts.
	RunAs      string
	LoadConfig func() (*Config, []byte, error)
	Env        []string // the agent's environment (default os.Environ)
	// Output receives the agent's standard output and error, a whole line
	// per Write. It must be safe to use alongside Log's writer: wrap a
	// shared writer with LockedWriter.
	Output io.Writer
	Log    *slog.Logger
	// MaxBoots: a candidate that exits this many times without confirming
	// is rolled back. HealthTimeout: one that hasn't confirmed this long
	// after its first boot is stopped and rolled back.
	MaxBoots      int
	HealthTimeout time.Duration
	// StopTimeout is how long the agent gets to stop after its standard
	// input is closed, before it is killed.
	StopTimeout time.Duration
	// Poll is how often a running candidate's confirmation is looked for.
	Poll time.Duration
	// Backoff before restarting an agent that exited on its own (doubling
	// from MinBackoff up to MaxBackoff; reset after it ran 5 minutes).
	MinBackoff, MaxBackoff time.Duration

	// SaveRetry is how often a record that couldn't be saved is tried again.
	SaveRetry time.Duration

	unsaved bool
	mu      sync.Mutex // see LockedWriter
	split   *split     // with RunAs
}

func (s *Supervisor) defaults() {
	if s.MaxBoots <= 0 {
		s.MaxBoots = 3
	}
	if s.HealthTimeout <= 0 {
		s.HealthTimeout = 10 * time.Minute
	}
	if s.StopTimeout <= 0 {
		s.StopTimeout = 30 * time.Second
	}
	if s.Poll <= 0 {
		s.Poll = 2 * time.Second
	}
	if s.SaveRetry <= 0 {
		s.SaveRetry = 10 * time.Second
	}
	if s.MinBackoff <= 0 {
		s.MinBackoff = time.Second
	}
	if s.MaxBackoff < s.MinBackoff {
		s.MaxBackoff = max(time.Minute, s.MinBackoff)
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.Output == nil {
		s.Output = os.Stderr
	}
	if s.Env == nil {
		s.Env = os.Environ()
	}
}

// load reads slots.json. A damaged record is set aside and the launcher
// runs: it is always there and was installed on purpose.
func (s *Supervisor) load() *SlotState {
	st, err := ReadSlotState(s.StateDir)
	if err != nil {
		s.Log.Error("supervisor record unreadable; running the installed agent", "err", err)
		_ = disk.Rename(slotsPath(s.StateDir), fmt.Sprintf("%s.corrupt-%d", slotsPath(s.StateDir), time.Now().Unix()))
		st = nil
	}
	if st == nil {
		st = &SlotState{Schema: 1, Active: slotBase}
	}
	return st
}

func (s *Supervisor) save(st *SlotState) error {
	if err := writeJSONDurable(slotsPath(s.StateDir), st); err != nil {
		s.Log.Error("could not save the supervisor record", "err", err)
		s.unsaved = true // runChild tries again
		return err
	}
	s.unsaved = false
	return nil
}

func (s *Supervisor) exeFor(slot string) string {
	if slot == slotBase {
		return s.Launcher
	}
	return slotExe(s.StateDir, slot, filepath.Base(s.Launcher))
}

// finish ends the pending candidate with a result.
func (s *Supervisor) finish(st *SlotState, status, msg string) {
	c := st.Pending
	if status == "succeeded" {
		st.Active, st.ActiveVersion = c.Slot, c.Version
	}
	st.Pending = nil
	st.Last = &SlotResult{Slot: c.Slot, Version: c.Version, FromVersion: c.FromVersion, Status: status, Message: msg, At: time.Now().UTC()}
	if status == "succeeded" {
		s.Log.Info("agent update confirmed", "version", c.Version, "slot", c.Slot)
	} else {
		s.Log.Error("agent update rolled back", "version", c.Version, "slot", c.Slot, "reason", msg)
	}
	_ = s.save(st)
}

// takeActivation turns the agent's activation request into a candidate.
func (s *Supervisor) takeActivation(st *SlotState) {
	b, err := os.ReadFile(activationPath(s.StateDir))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	defer os.Remove(activationPath(s.StateDir))
	var req activation
	reject := func(why string) {
		s.Log.Error("refusing agent update", "version", req.Version, "slot", req.Slot, "reason", why)
		st.Last = &SlotResult{Slot: req.Slot, Version: req.Version, FromVersion: req.FromVersion, Status: "rolled_back",
			Message: "the supervisor refused the update: " + why, At: time.Now().UTC()}
		_ = s.save(st)
	}
	if err != nil || json.Unmarshal(b, &req) != nil {
		reject("the activation request is unreadable")
		return
	}
	switch {
	case req.Slot != slotA && req.Slot != slotB:
		reject(fmt.Sprintf("unknown slot %q", req.Slot))
	case req.Slot == st.Active:
		reject("it would replace the running agent")
	default:
		if _, err := os.Stat(s.exeFor(req.Slot)); err != nil {
			reject("its binary is missing: " + err.Error())
			return
		}
		if st.Pending != nil {
			s.Log.Warn("replacing an unconfirmed agent update", "old", st.Pending.Version, "new", req.Version)
		}
		st.Pending = &SlotCandidate{Slot: req.Slot, Version: req.Version, FromVersion: req.FromVersion,
			DeploymentID: req.DeploymentID, ReleaseID: req.ReleaseID, RequestedAt: req.RequestedAt}
		s.Log.Info("trying new agent", "version", req.Version, "slot", req.Slot)
		_ = s.save(st)
	}
}

// Run supervises the agent until ctx is cancelled.
func (s *Supervisor) Run(ctx context.Context) error {
	s.defaults()
	if s.RunAs != "" {
		cfg, _, err := s.LoadConfig()
		if err != nil {
			return err
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		if s.split, err = startSplit(ctx, cfg, s.Launcher, s.LoadConfig, s.Log); err != nil {
			return err // never the agent as root instead
		}
		s.StateDir = s.split.h.dir
	}
	if err := os.MkdirAll(supervisorDir(s.StateDir), 0o700); err != nil {
		return err
	}
	hash, err := fileHash(s.Launcher)
	if err != nil {
		return fmt.Errorf("read launcher: %w", err)
	}
	st := s.load()
	if st.Active != slotBase && st.LauncherHash != hash {
		s.Log.Info("the installed agent binary changed; running it instead of the self-updated one", "was", st.ActiveVersion)
		st.Active, st.ActiveVersion, st.Pending = slotBase, "", nil
	}
	if st.Active == slotBase {
		st.LauncherHash = hash
	}
	_ = s.save(st)

	backoff := time.Duration(0)
	for ctx.Err() == nil {
		if s.split != nil {
			// Before a candidate's boot is counted: a mistake in the config
			// isn't the new agent's fault.
			if err := s.split.reload(); err != nil {
				backoff = min(max(backoff*2, s.MinBackoff), s.MaxBackoff)
				s.Log.Error("can't start the agent with this config; will try again", "err", err, "retry_in", backoff)
				if !sleepCtx(ctx, backoff) {
					return nil
				}
				continue
			}
		}
		s.takeActivation(st)
		slot := st.Active
		candidate := st.Pending != nil
		if candidate && st.Pending.Boots >= s.MaxBoots {
			s.finish(st, "rolled_back", fmt.Sprintf("agent %s exited %d times without reporting healthy; went back to %s",
				st.Pending.Version, st.Pending.Boots, orBase(st.ActiveVersion, "the installed agent")))
			candidate = false
		}
		if candidate {
			c := st.Pending
			c.Boots++
			if c.FirstBootAt.IsZero() {
				c.FirstBootAt = time.Now().UTC()
			}
			// Count the boot before starting it: a candidate that takes the
			// machine down with it still uses up an attempt.
			// Without a record that isn't so, and it isn't tried at all.
			if err := s.save(st); err != nil {
				c.Boots--
				s.finish(st, "rolled_back", "the supervisor could not record the attempt: "+err.Error())
				candidate = false
			} else {
				slot = c.Slot
			}
		}
		exe := s.exeFor(slot)
		if _, err := os.Stat(exe); err != nil && slot != slotBase {
			s.Log.Error("agent binary missing; running the installed one", "slot", slot, "err", err)
			if candidate {
				s.finish(st, "rolled_back", "its binary disappeared: "+err.Error())
				candidate = false
			} else {
				st.Active, st.ActiveVersion, st.LauncherHash = slotBase, "", hash
				_ = s.save(st)
			}
			slot, exe = slotBase, s.Launcher
		}
		started := time.Now()
		code, err := s.runChild(ctx, exe, slot, st, candidate)
		if ctx.Err() != nil {
			return nil
		}
		ran := time.Since(started)
		if err != nil {
			s.Log.Error("could not start the agent", "exe", exe, "err", err)
		}
		switch {
		case st.Pending != nil && st.Pending.Slot == slot && candidate:
			// The candidate stopped before confirming: try again until
			// MaxBoots, then roll back (top of the loop).
			s.Log.Warn("new agent exited before reporting healthy", "version", st.Pending.Version,
				"exit", code, "boot", st.Pending.Boots, "of", s.MaxBoots)
			backoff = 0
			if !sleepCtx(ctx, s.MinBackoff) {
				return nil
			}
			continue
		case code == ExitRestart:
			backoff = 0
			continue
		}
		// The agent stopped on its own: start it again, backing off if it
		// keeps doing so.
		if ran > 5*time.Minute {
			backoff = 0
		}
		backoff = min(max(backoff*2, s.MinBackoff), s.MaxBackoff)
		s.Log.Warn("agent exited; starting it again", "exit", code, "after", ran.Round(time.Second), "retry_in", backoff)
		if !sleepCtx(ctx, backoff) {
			return nil
		}
	}
	return nil
}

func orBase(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// runChild runs one boot of the agent. For a candidate it watches for its
// confirmation and enforces the health deadline, recording the outcome in
// st. It returns the exit code (-1 if it was stopped or never started).
func (s *Supervisor) runChild(ctx context.Context, exe, slot string, st *SlotState, candidate bool) (int, error) {
	bootID := randomID()
	_ = os.Remove(confirmPath(s.StateDir))
	cmd := exec.Command(exe, s.Args...)
	cmd.Env = append(append([]string{}, s.Env...), EnvSupervised+"=1", envBootID+"="+bootID, envSlot+"="+slot, envLauncher+"="+s.Launcher)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return -1, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return -1, err
	}
	cmd.Stderr = cmd.Stdout
	started := func(bool) {}
	if s.split != nil {
		if started, err = s.split.attach(cmd, &supervision{bootID: bootID, slot: slot, launcher: s.Launcher}); err != nil {
			return -1, err
		}
	}
	err = cmd.Start()
	started(err == nil)
	if s.split != nil && errors.Is(err, os.ErrPermission) {
		return -1, fmt.Errorf("start the agent as %s: %w (if the service has a sandbox, install the agent again to update its unit; sudo armada-agent doctor checks it)", s.RunAs, err)
	}
	if err != nil {
		return -1, err
	}
	copied := make(chan struct{})
	go func() { s.copyLines(out); close(copied) }()
	exited := make(chan error, 1)
	go func() { <-copied; exited <- cmd.Wait() }()

	confirmed := func() bool {
		b, err := os.ReadFile(confirmPath(s.StateDir))
		if err != nil {
			return false
		}
		var c confirmation
		return json.Unmarshal(b, &c) == nil && c.BootID == bootID
	}
	stop := func() {
		stdin.Close() // the agent shuts down when its input closes
		select {
		case <-exited:
		case <-time.After(s.StopTimeout):
			s.Log.Warn("agent did not stop in time; killing it")
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	var deadline <-chan time.Time
	var poll *time.Ticker
	if candidate {
		left := s.HealthTimeout - time.Since(st.Pending.FirstBootAt)
		deadline = time.After(max(left, 0))
		poll = time.NewTicker(s.Poll)
		defer poll.Stop()
	}
	var pollC <-chan time.Time
	if poll != nil {
		pollC = poll.C
	}
	// The agent reports an update's outcome from the record, so one that
	// couldn't be saved (a full disk) is saved later.
	resave := time.NewTicker(s.SaveRetry)
	defer resave.Stop()
	for {
		select {
		case <-resave.C:
			if s.unsaved {
				_ = s.save(st)
			}
		case err := <-exited:
			if candidate && confirmed() {
				s.finish(st, "succeeded", "")
			}
			code := -1
			var ee *exec.ExitError
			if err == nil {
				code = 0
			} else if errors.As(err, &ee) {
				code = ee.ExitCode()
			}
			return code, nil
		case <-ctx.Done():
			stop()
			if candidate && confirmed() {
				s.finish(st, "succeeded", "")
			}
			return -1, nil
		case <-pollC:
			if confirmed() {
				s.finish(st, "succeeded", "")
				candidate, deadline, pollC = false, nil, nil
			}
		case <-deadline:
			if confirmed() {
				s.finish(st, "succeeded", "")
				candidate, deadline, pollC = false, nil, nil
				continue
			}
			stop()
			s.finish(st, "rolled_back", fmt.Sprintf("agent %s did not report healthy within %s; went back to %s",
				st.Pending.Version, s.HealthTimeout, orBase(st.ActiveVersion, "the installed agent")))
			return -1, nil
		}
	}
}

// copyLines writes the agent's output whole lines at a time, so it doesn't
// interleave with the supervisor's own log lines.
func (s *Supervisor) copyLines(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		s.Output.Write(append(sc.Bytes(), '\n'))
	}
	io.Copy(io.Discard, r)
}

// LockedWriter makes w safe for the supervisor's logger and the agent
// output it copies to share.
func (s *Supervisor) LockedWriter(w io.Writer) io.Writer { return lockedWriter{&s.mu, w} }

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil))[:24], nil
}

// ---- the agent's side ----

// supervision is how this agent process was started.
type supervision struct {
	bootID, slot, launcher string
}

func supervisionFromEnv() *supervision {
	if os.Getenv(EnvSupervised) != "1" {
		return nil
	}
	return &supervision{bootID: os.Getenv(envBootID), slot: os.Getenv(envSlot), launcher: os.Getenv(envLauncher)}
}

// targetSlot is where a self-update goes: neither the active slot nor the
// one running now.
func (sv *supervision) targetSlot(stateDir string) string {
	active := slotBase
	if st, err := ReadSlotState(stateDir); err == nil && st != nil {
		active = st.Active
	}
	for _, s := range []string{slotA, slotB} {
		if s != active && s != sv.slot {
			return s
		}
	}
	return slotA
}

func (sv *supervision) exeName() string {
	if sv.launcher != "" {
		return filepath.Base(sv.launcher)
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Base(exe)
	}
	return "armada-agent"
}

// confirm tells the supervisor this boot is healthy.
func (sv *supervision) confirm(stateDir, version string) error {
	return writeJSONDurable(confirmPath(stateDir), confirmation{BootID: sv.bootID, Slot: sv.slot, Version: version, At: time.Now().UTC()})
}

// copyExeDurable copies an executable so it is complete on disk before
// anything refers to it.
func copyExeDurable(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := disk.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(dst))
}
