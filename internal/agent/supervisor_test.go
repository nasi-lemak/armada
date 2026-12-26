package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The supervisor tests run copies of this test binary as the agent. Each
// copy reads what to do from a "behavior" file next to it:
//
//	good     confirm the boot, then run until stdin closes; exit
//	         ExitRestart when the test drops a "restart" file
//	crash    exit 2 at once
//	hang     never confirm; stop when stdin closes
//	stubborn never confirm and ignore stdin (must be killed)
//
// Every boot appends "<slot> <behavior>" to <state>/boots.log.
func TestMain(m *testing.M) {
	// This test binary also plays the programs the agent runs, so the tests
	// need no shell and work the same on every system.
	switch {
	case os.Getenv("ARMADA_FAKE_AGENT") == "1":
		os.Exit(fakeAgent())
	case strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "smartctl":
		os.Exit(fakeSmartctl(os.Args[1:]))
	case len(os.Args) > 1 && os.Args[1] == "fake-plugin":
		os.Exit(fakePlugin(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// fakePlugin acts as a Nagios-style plugin: "fake-plugin N" prints a
// status line and exits N; "fake-plugin sleep D" sleeps for D.
func fakePlugin(args []string) int {
	if len(args) == 2 && args[0] == "sleep" {
		d, _ := time.ParseDuration(args[1])
		time.Sleep(d)
		return 0
	}
	code, _ := strconv.Atoi(args[0])
	fmt.Printf("QUEUE %d | depth=5\n", code)
	return code
}

// fakeSmartctl answers like smartctl --json for three disks.
func fakeSmartctl(args []string) int {
	all := strings.Join(args, " ")
	switch {
	case strings.Contains(all, "--scan-open"):
		fmt.Println(`{"devices":[{"name":"/dev/disk0","type":"nvme"},{"name":"/dev/disk4","type":"sat"},{"name":"/dev/disk9","type":"sat"}]}`)
	case strings.HasSuffix(all, "/dev/disk0"):
		fmt.Println(`{"smartctl":{"exit_status":0},"smart_status":{"passed":true},"nvme_smart_health_information_log":{"available_spare":100,"available_spare_threshold":10,"percentage_used":85}}`)
	case strings.HasSuffix(all, "/dev/disk4"):
		fmt.Println(`{"smartctl":{"exit_status":2}}`)
	case strings.HasSuffix(all, "/dev/disk9"):
		fmt.Println(`{"smartctl":{"exit_status":0},"smart_status":{"passed":false}}`)
	}
	return 0
}

// selfAs copies this test binary into dir under name (plus .exe on
// Windows) and returns its path.
func selfAs(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := copyExeDurable(self, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func fakeAgent() int {
	exe, _ := os.Executable()
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(exe), "behavior"))
	behavior := strings.TrimSpace(string(b))
	state := os.Getenv("ARMADA_FAKE_STATE")
	sv := supervisionFromEnv()
	if sv == nil {
		return 9
	}
	f, _ := os.OpenFile(filepath.Join(state, "boots.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintf(f, "%s %s\n", sv.slot, behavior)
	f.Close()
	fmt.Println("fake agent", sv.slot, behavior) // goes to the supervisor's output
	stdinClosed := make(chan struct{})
	go func() { io.Copy(io.Discard, os.Stdin); close(stdinClosed) }()
	switch behavior {
	case "crash":
		return 2
	case "hang":
		<-stdinClosed
		return 0
	case "stubborn":
		select {}
	}
	if err := sv.confirm(state, behavior); err != nil {
		return 8
	}
	for {
		select {
		case <-stdinClosed:
			return 0
		case <-time.After(20 * time.Millisecond):
		}
		if os.Remove(filepath.Join(state, "restart")) == nil {
			return ExitRestart
		}
	}
}

type supEnv struct {
	t        *testing.T
	state    string
	launcher string
	out      *syncBuffer
	cancel   context.CancelFunc
	done     chan error
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// agentExe is the agent's file name on this system (Windows runs only .exe
// files).
var agentExe = map[bool]string{true: "armada-agent.exe", false: "armada-agent"}[runtime.GOOS == "windows"]

// installFake copies this test binary to path, with a behavior.
func installFake(t *testing.T, path, behavior string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := copyExeDurable(self, path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "behavior"), []byte(behavior), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newSupEnv(t *testing.T, launcherBehavior string) *supEnv {
	e := &supEnv{t: t, state: t.TempDir(), out: &syncBuffer{}}
	e.launcher = filepath.Join(t.TempDir(), agentExe)
	installFake(t, e.launcher, launcherBehavior)
	return e
}

func (e *supEnv) start(mod func(*Supervisor)) {
	e.t.Helper()
	s := &Supervisor{StateDir: e.state, Launcher: e.launcher,
		Env:           append(os.Environ(), "ARMADA_FAKE_AGENT=1", "ARMADA_FAKE_STATE="+e.state),
		Output:        e.out,
		Log:           slog.New(slog.NewTextHandler(e.out, nil)),
		HealthTimeout: 20 * time.Second, StopTimeout: 2 * time.Second, Poll: 20 * time.Millisecond,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond}
	if mod != nil {
		mod(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.done = cancel, make(chan error, 1)
	go func() { e.done <- s.Run(ctx) }()
	e.t.Cleanup(e.stop)
}

func (e *supEnv) stop() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	select {
	case err := <-e.done:
		if err != nil {
			e.t.Errorf("supervisor: %v", err)
		}
	case <-time.After(10 * time.Second):
		e.t.Fatal("supervisor did not stop")
	}
	e.cancel = nil
}

func (e *supEnv) boots() []string {
	b, _ := os.ReadFile(filepath.Join(e.state, "boots.log"))
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(b)), " ", "/"))
}

func (e *supEnv) waitBoots(n int) []string {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if b := e.boots(); len(b) >= n {
			return b
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatalf("waited for %d boots, have %v\noutput:\n%s", n, e.boots(), e.out)
	return nil
}

func (e *supEnv) slots() *SlotState {
	e.t.Helper()
	st, err := ReadSlotState(e.state)
	if err != nil || st == nil {
		e.t.Fatalf("slots.json: %v %v", st, err)
	}
	return st
}

func (e *supEnv) waitSlots(what string, cond func(*SlotState) bool) *SlotState {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := ReadSlotState(e.state); err == nil && st != nil && cond(st) {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, _ := ReadSlotState(e.state)
	e.t.Fatalf("waited for %s; slots: %+v\noutput:\n%s", what, st, e.out)
	return nil
}

// offer stages a candidate in slot and asks the running agent to restart
// into it, as a self-update does.
func (e *supEnv) offer(slot, behavior, version string) {
	e.t.Helper()
	installFake(e.t, slotExe(e.state, slot, agentExe), behavior)
	if err := writeJSONDurable(activationPath(e.state), activation{Slot: slot, Version: version, FromVersion: "1.0.0", RequestedAt: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
	e.restart()
}

func (e *supEnv) restart() {
	if err := os.WriteFile(filepath.Join(e.state, "restart"), nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func TestSupervisorPromotesHealthyCandidate(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(func(s *Supervisor) {
		// Share one writer between the log and the agent's output, as
		// armada-agent does.
		s.Output = s.LockedWriter(e.out)
		s.Log = slog.New(slog.NewTextHandler(s.Output, nil))
	})
	e.waitBoots(1)
	e.offer(slotA, "good", "2.0.0")
	st := e.waitSlots("promotion", func(s *SlotState) bool { return s.Active == slotA })
	if st.Pending != nil || st.ActiveVersion != "2.0.0" || st.Last == nil || st.Last.Status != "succeeded" {
		t.Fatalf("after promotion: %+v", st)
	}
	// Restarts stay on the new slot; the next update goes to the other.
	e.restart()
	if b := e.waitBoots(3); b[2] != "a/good" {
		t.Fatalf("boots %v", b)
	}
	e.offer(slotB, "good", "3.0.0")
	e.waitSlots("second promotion", func(s *SlotState) bool { return s.Active == slotB && s.ActiveVersion == "3.0.0" })
	if b := e.boots(); strings.Join(b, " ") != "base/good a/good a/good b/good" {
		t.Errorf("boots %v", b)
	}
	if !strings.Contains(e.out.String(), "fake agent b good") {
		t.Errorf("agent output not passed through:\n%s", e.out)
	}
}

// A candidate that crashes at once is started MaxBoots times, then the
// previous agent comes back.
func TestSupervisorRollsBackCrashingCandidate(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(nil)
	e.waitBoots(1)
	e.offer(slotA, "crash", "2.0.0")
	st := e.waitSlots("rollback", func(s *SlotState) bool { return s.Last != nil && s.Last.Status == "rolled_back" })
	if st.Active != slotBase || st.Pending != nil || !strings.Contains(st.Last.Message, "exited 3 times") {
		t.Fatalf("after rollback: %+v %+v", st, st.Last)
	}
	b := e.waitBoots(5)
	if strings.Join(b, " ") != "base/good a/crash a/crash a/crash base/good" {
		t.Fatalf("boots %v", b)
	}
}

// When an attempt can't be recorded (a full disk), the candidate isn't
// started, and what became of the update is recorded once that works again.
func TestSupervisorRecordCannotBeSaved(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(func(s *Supervisor) { s.SaveRetry = 20 * time.Millisecond })
	e.waitBoots(1)
	block := slotsPath(e.state) + ".tmp" // a folder where the new record is written
	if err := os.Mkdir(block, 0o700); err != nil {
		t.Fatal(err)
	}
	e.offer(slotA, "good", "2.0.0")
	if b := e.waitBoots(2); strings.Join(b, " ") != "base/good base/good" {
		t.Fatalf("boots %v", b)
	}
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	st := e.waitSlots("the outcome", func(s *SlotState) bool { return s.Last != nil })
	if st.Active != slotBase || st.Pending != nil || st.Last.Status != "rolled_back" || !strings.Contains(st.Last.Message, "could not record the attempt") {
		t.Fatalf("recorded: %+v %+v", st, st.Last)
	}
	// The next update goes ahead as usual.
	e.offer(slotA, "good", "2.0.1")
	e.waitSlots("promotion", func(s *SlotState) bool { return s.Active == slotA && s.ActiveVersion == "2.0.1" })
}

// A candidate that runs but never reports healthy is stopped at the health
// deadline; one that ignores the stop is killed.
func TestSupervisorRollsBackUnhealthyCandidate(t *testing.T) {
	for _, behavior := range []string{"hang", "stubborn"} {
		t.Run(behavior, func(t *testing.T) {
			e := newSupEnv(t, "good")
			e.start(func(s *Supervisor) {
				// Long enough for a race-instrumented binary to start.
				s.HealthTimeout = 3 * time.Second
				s.StopTimeout = 300 * time.Millisecond
			})
			e.waitBoots(1)
			e.offer(slotA, behavior, "2.0.0")
			st := e.waitSlots("rollback", func(s *SlotState) bool { return s.Last != nil && s.Last.Status == "rolled_back" })
			if st.Active != slotBase || !strings.Contains(st.Last.Message, "did not report healthy within") {
				t.Fatalf("after rollback: %+v", st.Last)
			}
			if b := e.waitBoots(3); b[2] != "base/good" {
				t.Fatalf("boots %v", b)
			}
		})
	}
}

// Boots are counted before the candidate starts, so a candidate that takes
// the supervisor (or the machine) down still uses up its attempts.
func TestSupervisorCountsBootsAcrossRestarts(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(func(s *Supervisor) { s.HealthTimeout = time.Hour })
	e.waitBoots(1)
	e.offer(slotA, "hang", "2.0.0")
	e.waitBoots(2)
	e.stop() // as if the machine lost power
	if st := e.slots(); st.Pending == nil || st.Pending.Boots != 1 {
		t.Fatalf("boot not recorded before start: %+v", st.Pending)
	}
	e.start(func(s *Supervisor) { s.MaxBoots = 2; s.HealthTimeout = time.Hour })
	e.waitBoots(3)
	e.stop()
	e.start(func(s *Supervisor) { s.MaxBoots = 2; s.HealthTimeout = time.Hour })
	e.waitBoots(4)
	if b := e.boots(); strings.Join(b, " ") != "base/good a/hang a/hang base/good" {
		t.Fatalf("boots %v", b)
	}
	if st := e.slots(); st.Active != slotBase || st.Last == nil || st.Last.Status != "rolled_back" {
		t.Fatalf("after restarts: %+v", st)
	}
}

// Requests that would replace the running agent, or point at nothing, are
// refused and the current agent keeps running.
func TestSupervisorRefusesBadActivation(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(nil)
	e.waitBoots(1)
	// Slot b has no binary.
	writeJSONDurable(activationPath(e.state), activation{Slot: slotB, Version: "2.0.0"})
	e.restart()
	st := e.waitSlots("refusal", func(s *SlotState) bool { return s.Last != nil })
	if st.Last.Status != "rolled_back" || !strings.Contains(st.Last.Message, "binary is missing") || st.Active != slotBase {
		t.Fatalf("missing binary: %+v", st.Last)
	}
	writeJSONDurable(activationPath(e.state), activation{Slot: "../../etc", Version: "2.0.0"})
	e.restart()
	e.waitSlots("refusal", func(s *SlotState) bool { return strings.Contains(s.Last.Message, "unknown slot") })
	if b := e.waitBoots(3); strings.Join(b, " ") != "base/good base/good base/good" {
		t.Fatalf("boots %v", b)
	}
	if _, err := os.Stat(activationPath(e.state)); !os.IsNotExist(err) {
		t.Error("refused request left behind")
	}
}

// An agent installed again by hand (package upgrade, installer) wins over
// the self-updated slot.
func TestSupervisorPrefersReinstalledLauncher(t *testing.T) {
	e := newSupEnv(t, "good")
	e.start(nil)
	e.waitBoots(1)
	e.offer(slotA, "good", "2.0.0")
	e.waitSlots("promotion", func(s *SlotState) bool { return s.Active == slotA })
	e.stop()
	// A different launcher binary: append a byte so its hash changes.
	f, _ := os.OpenFile(e.launcher, os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte{0})
	f.Close()
	e.start(nil)
	if b := e.waitBoots(3); b[2] != "base/good" {
		t.Fatalf("boots %v", b)
	}
	if st := e.slots(); st.Active != slotBase {
		t.Fatalf("active %s", st.Active)
	}
}

func TestSupervisorDamagedRecord(t *testing.T) {
	e := newSupEnv(t, "good")
	os.MkdirAll(supervisorDir(e.state), 0o700)
	os.WriteFile(slotsPath(e.state), []byte("{not json"), 0o600)
	e.start(nil)
	if b := e.waitBoots(1); b[0] != "base/good" {
		t.Fatalf("boots %v", b)
	}
	m, _ := filepath.Glob(slotsPath(e.state) + ".corrupt-*")
	if len(m) != 1 {
		t.Errorf("damaged record not kept aside: %v", m)
	}
}

// ---- the agent's side ----

func apiUpdate(v string) api.UpdateInstruction {
	return api.UpdateInstruction{DeploymentID: "d1", ReleaseID: "r1", Package: "armada-agent", Version: v}
}

func supervisedAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	t.Setenv(EnvSupervised, "1")
	t.Setenv(envBootID, "boot-1")
	t.Setenv(envSlot, slotBase)
	t.Setenv(envLauncher, filepath.Join(t.TempDir(), agentExe))
	dir := t.TempDir()
	a, err := New(&Config{ServerURL: "http://127.0.0.1:1", StateDir: dir}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if a.sup == nil {
		t.Fatal("agent doesn't know it's supervised")
	}
	return a, dir
}

// The pending record and the activation request are on disk before the
// agent exits to be restarted into the new binary.
func TestSelfUpdateToSlot(t *testing.T) {
	a, dir := supervisedAgent(t)
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	// A downloaded "agent" that reports its version (the update deletes
	// the download once staged).
	download := func() string {
		p := filepath.Join(t.TempDir(), "new-agent")
		os.WriteFile(p, []byte("#!/bin/sh\necho armada-agent 9.9.9\n"), 0o755)
		return p
	}
	var reexecSaw *activation
	var pendingSaw *PendingSelfUpdate
	a.Reexec = func(exe string) error {
		b, err := os.ReadFile(activationPath(dir))
		if err != nil {
			t.Fatalf("no activation request before restart: %v", err)
		}
		reexecSaw = &activation{}
		json.Unmarshal(b, reexecSaw)
		pendingSaw = a.state.get().SelfUpdate
		if exe != slotExe(dir, slotA, agentExe) {
			t.Errorf("restart into %s", exe)
		}
		return nil
	}
	if err := a.selfUpdate(t.Context(), apiUpdate("9.9.9"), download()); err != nil {
		t.Fatal(err)
	}
	if reexecSaw == nil || reexecSaw.Slot != slotA || reexecSaw.Version != "9.9.9" || reexecSaw.FromVersion != Version {
		t.Fatalf("activation %+v", reexecSaw)
	}
	if pendingSaw == nil || pendingSaw.Version != "9.9.9" || pendingSaw.Slot != slotA {
		t.Fatalf("pending %+v", pendingSaw)
	}
	if _, err := os.Stat(slotExe(dir, slotA, agentExe)); err != nil {
		t.Fatal("slot binary missing")
	}
	// A binary that doesn't report the right version is refused, and
	// nothing is requested.
	os.Remove(activationPath(dir))
	a.saveState("reset", func(s *State) { s.SelfUpdate = nil })
	if err := a.selfUpdate(t.Context(), apiUpdate("9.9.10"), download()); err == nil || !strings.Contains(err.Error(), "reports version") {
		t.Fatalf("wrong version accepted: %v", err)
	}
	if _, err := os.Stat(activationPath(dir)); !os.IsNotExist(err) {
		t.Error("activation requested for a bad binary")
	}
}

// The agent that comes back after a rollback reports it, with the
// supervisor's reason; a candidate confirms its boot before reporting
// success.
func TestSupervisedUpdateReports(t *testing.T) {
	a, dir := supervisedAgent(t)
	a.saveState("pending", func(s *State) {
		s.SelfUpdate = &PendingSelfUpdate{DeploymentID: "d1", ReleaseID: "r1", Version: "9.9.9", FromVersion: Version, Slot: slotA}
	})
	os.MkdirAll(supervisorDir(dir), 0o700)
	writeJSONDurable(slotsPath(dir), SlotState{Schema: 1, Active: slotBase,
		Last: &SlotResult{Slot: slotA, Version: "9.9.9", Status: "rolled_back", Message: "agent 9.9.9 exited 3 times without reporting healthy"}})
	if err := a.checkSelfUpdateOnStart(); err != nil {
		t.Fatal(err)
	}
	st := a.state.get()
	if st.SelfUpdate != nil || len(st.Outbox) != 1 || st.Outbox[0].Status != "rolled_back" || !strings.Contains(st.Outbox[0].Message, "exited 3 times") {
		t.Fatalf("after rollback: %+v %+v", st.SelfUpdate, st.Outbox)
	}

	// Now we are the candidate.
	a.saveState("pending", func(s *State) {
		s.Outbox = nil
		s.SelfUpdate = &PendingSelfUpdate{DeploymentID: "d1", ReleaseID: "r1", Version: Version, FromVersion: "0.9", Slot: slotA}
	})
	if err := a.checkSelfUpdateOnStart(); err != nil || a.state.get().SelfUpdate == nil {
		t.Fatalf("candidate cleared its own pending record: %v", err)
	}
	// Confirmation can't be written (a folder is in its place, which stops
	// the write on every system and for root too): no success report.
	if err := os.MkdirAll(filepath.Join(confirmPath(dir), "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	a.confirmSelfUpdate()
	if len(a.state.get().Outbox) != 0 {
		t.Fatal("reported success without confirming to the supervisor")
	}
	if err := os.RemoveAll(confirmPath(dir)); err != nil {
		t.Fatal(err)
	}
	a.confirmSelfUpdate()
	b, err := os.ReadFile(confirmPath(dir))
	var c confirmation
	if err != nil || json.Unmarshal(b, &c) != nil || c.BootID != "boot-1" || c.Version != Version {
		t.Fatalf("confirmation %s %v", b, err)
	}
	if o := a.state.get().Outbox; len(o) != 1 || o[0].Status != "succeeded" {
		t.Fatalf("outbox %+v", o)
	}
}

func TestDoctorSelfUpdate(t *testing.T) {
	dir := t.TempDir()
	check := func() DoctorCheck {
		var got DoctorCheck
		doctorSelfUpdate(dir, time.Now(), func(status, title, detail, fix string) {
			got = DoctorCheck{Status: status, Title: title, Detail: detail, Fix: fix}
		})
		return got
	}
	if c := check(); c.Status != DoctorInfo || !strings.Contains(c.Detail, "hasn't run") {
		t.Errorf("no record: %+v", c)
	}
	os.MkdirAll(supervisorDir(dir), 0o700)
	writeJSONDurable(slotsPath(dir), SlotState{Schema: 1, Active: slotA, ActiveVersion: "2.0.0"})
	if c := check(); c.Status != DoctorOK || !strings.Contains(c.Detail, "agent 2.0.0 from slot a") {
		t.Errorf("healthy: %+v", c)
	}
	writeJSONDurable(slotsPath(dir), SlotState{Schema: 1, Active: slotA, ActiveVersion: "2.0.0",
		Last: &SlotResult{Version: "2.1.0", Status: "rolled_back", Message: "agent 2.1.0 exited 3 times", At: time.Now()}})
	if c := check(); c.Status != DoctorWarn || !strings.Contains(c.Detail, "2.1.0 was rolled back") {
		t.Errorf("rolled back: %+v", c)
	}
	os.WriteFile(slotsPath(dir), []byte("{"), 0o600)
	if c := check(); c.Status != DoctorWarn || !strings.Contains(c.Detail, "damaged") {
		t.Errorf("damaged: %+v", c)
	}
}
