package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// Version is the agent's version, set at build time with
// -ldflags "-X github.com/nasi-lemak/armada/internal/agent.Version=1.2.3".
var Version = "dev"

// maxSelfUpdateStarts is how many times a freshly installed agent binary may
// start without completing a heartbeat before the previous binary is restored.
const maxSelfUpdateStarts = 3

// Agent is the on-device fleet agent.
type Agent struct {
	clockOff time.Duration // to add to this device's clock to get the server's; mu
	conn     connTracker   // failed attempts to reach the server, for the next heartbeat
	backlog  *backlog      // readings taken while cut off, uploaded when back
	tries    downloadTries
	// software tracks the OS package inventory (nil when turned off).
	software *softwareTracker
	// cache is the site cache this agent runs (nil if none).
	cache   *siteCache
	cfg     *Config
	log     *slog.Logger
	state   *stateFile
	trust   *trustFile // release trust (trust.json)
	actions *actionJournal
	client  *client
	windows []Window

	// ExePath is the agent binary replaced by self-updates (default: os.Executable).
	ExePath string
	// Reexec restarts the agent from ExePath. Overridable for tests.
	Reexec func(exe string) error
	// Now is the clock used for maintenance windows. Overridable for tests.
	Now func() time.Time
	// Reboot restarts the device (default: the configured reboot_command). Overridable for tests.
	Reboot func(ctx context.Context) error

	// sup is set when a supervisor started this agent (see supervisor.go):
	// self-updates go to a slot and are confirmed to the supervisor.
	sup           *supervision
	bootConfirmed bool // guarded by mu

	mu       sync.Mutex
	epoch    int64 // this run's check-in epoch (0 until the first check-in)
	seq      int64 // heartbeats sent in this epoch
	mustBind bool  // the server only serves devices with a hardware key
	busy     bool
	// osUpdating: busy with OS packages, so not to be restarted.
	osUpdating bool
	status     string
	interval   time.Duration
	wg         sync.WaitGroup
	health     *healthRunner
	gw         *gateway
	wake       chan struct{} // the server asked for a check-in now

	lastDriftCheck time.Time // guarded by configMu
}

// New creates an agent from a validated config.
func New(cfg *Config, log *slog.Logger) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.RunAs != "" && cfg.helper == nil {
		return nil, errors.New("run_as needs the supervisor, started as root (not -once or -no-supervisor)")
	}
	st, err := loadState(cfg.StateDir, log)
	if err != nil {
		return nil, fmt.Errorf("load state: %w", err)
	}
	windows, _ := ParseWindows(cfg.MaintenanceWindow)
	a := &Agent{cfg: cfg, log: log, state: st, trust: loadTrustFile(cfg.StateDir), actions: newActionJournal(cfg.StateDir), windows: windows, Reexec: reexec, Now: time.Now, interval: 30 * time.Second,
		backlog: loadBacklog(filepath.Join(cfg.StateDir, "backlog.json"), log),
		health:  newHealthRunner(cfg.Health), wake: make(chan struct{}, 1)}
	a.health.log = a.log
	if !cfg.Health.Disabled {
		a.health.builtins = append(a.health.builtins, builtinCheck{"agent-storage", 5 * time.Minute, a.checkOwnStorage})
	}
	if cfg.SoftwareInventory == nil || *cfg.SoftwareInventory {
		a.software = &softwareTracker{root: "/"}
	}
	a.health.allowCommands = cfg.AllowExec
	if a.sup = supervisionFromEnv(); a.sup != nil {
		// The supervisor starts the agent again (from the new slot, after a
		// self-update) when it exits with ExitRestart.
		a.Reexec = func(string) error { os.Exit(ExitRestart); return nil }
	}
	if cfg.Peripherals != nil {
		a.gw = newGateway(a, cfg.Peripherals)
	}
	a.Reboot = func(ctx context.Context) error { return a.root().reboot(ctx) }
	if h := cfg.helper; h != nil {
		a.health.useRoot(h)
	}
	a.client, err = newClient(cfg, func() string { return a.state.get().DeviceKey })
	if err != nil {
		return nil, err
	}
	a.client.prover = newProver(cfg, a.client, a.root, a.DeviceID, log)
	if cfg.ArtifactCache != nil {
		a.cache = newSiteCache(*cfg.ArtifactCache, cfg.StateDir, a.client, log)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		a.ExePath = exe
		cleanupOldExes(exe)
	}
	return a, nil
}

// DeviceID returns the enrolled device ID, if any.
func (a *Agent) DeviceID() string { return a.state.get().DeviceID }

// Run enrolls if necessary and then checks in until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.Enroll(ctx); err != nil {
		return err
	}
	a.bindHardwareKey(ctx)
	a.log.Info("agent running", "device_id", a.DeviceID(), "version", Version, "server", a.cfg.ServerURL)
	// Take (or move forward) the release root now rather than at the first
	// update, so a root offered by the server is pinned as early as possible.
	if err := a.refreshTrust(ctx); err != nil {
		a.log.Warn("release trust not refreshed", "err", err)
	}
	if a.cache != nil {
		a.cache.start(ctx, &a.wg)
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.healthLoop(ctx)
	}()
	if !a.cfg.DisablePush {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.pushLoop(ctx)
		}()
	}
	if a.gw != nil {
		a.wg.Add(2)
		go func() {
			defer a.wg.Done()
			a.gw.work(ctx)
		}()
		go func() {
			defer a.wg.Done()
			for ctx.Err() == nil {
				a.gw.scanIfDue(ctx)
				select {
				case <-ctx.Done():
				case <-time.After(15 * time.Second):
				}
			}
		}()
	}
	backoff := time.Second
	for {
		err := a.CheckIn(ctx)
		// Read the interval after checking in: the server may have just changed it.
		wait := jitter(a.currentInterval())
		if err != nil && ctx.Err() == nil {
			a.log.Warn("heartbeat failed", "err", err, "retry_in", backoff)
			if hk := (*hardwareKeyError)(nil); errors.As(err, &hk) || proofWanted(err) == "required" {
				a.log.Error("this device can't check in without the hardware key it is bound to. If its board was replaced or its TPM cleared, " +
					"an administrator can unbind it on its page in the dashboard (armadactl devices reset-hardware-key)")
			} else if serverSaid(err, 401) {
				a.log.Error("server does not recognise this device; it may have been deleted. Remove " +
					filepath.Join(a.cfg.StateDir, "state.json") + " and restart to re-enroll")
			} else if serverSaid(err, 403) {
				// For example: the server thinks a copy of this device's
				// identity is checking in too, and blocks both.
				a.log.Error("server refuses this device", "err", err)
			}
			wait = spread(backoff)
			backoff = min(backoff*2, 5*time.Minute)
		} else {
			backoff = time.Second
			if a.backlog.pending() > 0 {
				wait = 2 * time.Second // more of the backlog to send
			}
		}
		select {
		case <-ctx.Done():
			a.wg.Wait()
			return nil
		case <-time.After(wait):
		case <-a.health.changed:
			// A health status changed: report it now rather than at the next interval.
		case <-a.wake:
			// The server has something for us (an action, a log request).
		}
	}
}

// healthLoop runs due health checks every 15 seconds.
func (a *Agent) healthLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		a.health.runDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunHealthChecks runs all due health checks once (used by -once and tests).
func (a *Agent) RunHealthChecks(ctx context.Context) { a.health.runDue(ctx) }

// spread is the wait before trying again after a failure: between half of d
// and d. When a server comes back, everybody who was waiting for it would
// otherwise arrive together, again and again.
func spread(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Float64()*float64(d/2))
}

func jitter(d time.Duration) time.Duration {
	// ±10% so a fleet that rebooted together doesn't check in in lockstep.
	return d + time.Duration((rand.Float64()*0.2-0.1)*float64(d))
}

func (a *Agent) currentInterval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.interval
}

func (a *Agent) setStatus(s string) {
	a.mu.Lock()
	a.status = s
	a.mu.Unlock()
}

// ---- enrollment ----

// Enroll registers the device with the server if it has not been already, and
// checks whether a self-update from a previous run needs to be rolled back.
func (a *Agent) Enroll(ctx context.Context) error {
	if err := a.enroll(ctx); err != nil {
		return err
	}
	if err := a.checkSelfUpdateOnStart(); err != nil {
		return err
	}
	a.finishRebootUpdate(ctx)
	return nil
}

// newAttempt is a secret naming one enrollment.
func newAttempt() string {
	b := make([]byte, 32)
	if _, err := crand.Read(b); err != nil {
		panic(err) // no randomness: nothing here can be done safely
	}
	return "ea_" + hex.EncodeToString(b)
}

func (a *Agent) enroll(ctx context.Context) error {
	if a.state.get().DeviceKey != "" {
		return nil
	}
	if a.cfg.EnrollmentToken == "" {
		return errors.New("device is not enrolled: set enrollment_token (or ARMADA_ENROLLMENT_TOKEN)")
	}
	// The attempt is saved before the server hears of it. If the reply is
	// lost, or the agent stops before saving it, the same attempt gets the
	// same identity again, rather than a one-use token being spent on a
	// device nobody has the key of.
	if a.state.get().EnrollAttempt == "" {
		if err := a.state.update(func(s *State) { s.EnrollAttempt = newAttempt() }); err != nil {
			return fmt.Errorf("save the enrollment attempt: %w", err)
		}
	}
	backoff := time.Second
	for {
		var resp api.EnrollResponse
		err := a.client.do(ctx, "POST", "/api/v1/agent/enroll", api.EnrollRequest{
			Token: a.cfg.EnrollmentToken, Name: a.cfg.Name, Info: collectInfo(), Attempt: a.state.get().EnrollAttempt,
		}, &resp)
		if err == nil && (resp.DeviceID == "" || resp.DeviceKey == "") {
			err = errNotArmada
		}
		if err == nil {
			if a.cfg.SigningPublicKey != "" && a.cfg.SigningPublicKey != resp.SigningPublicKey {
				return errors.New("server signing key does not match signing_public_key in config; refusing to enroll")
			}
			if err := a.state.update(func(s *State) {
				s.DeviceID, s.DeviceKey, s.SigningPublicKey = resp.DeviceID, resp.DeviceKey, resp.SigningPublicKey
				s.EnrollAttempt = ""
			}); err != nil {
				return err
			}
			if resp.HeartbeatIntervalSeconds > 0 {
				a.interval = time.Duration(resp.HeartbeatIntervalSeconds) * time.Second
			}
			a.log.Info("enrolled", "device_id", resp.DeviceID)
			return nil
		}
		if serverSaid(err, http.StatusUnauthorized) || serverSaid(err, http.StatusForbidden) || refused(err) {
			return fmt.Errorf("enrollment rejected: %w", err)
		}
		a.log.Warn("enrollment failed, retrying", "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(spread(backoff)):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// ---- heartbeat ----

// CheckIn sends one heartbeat and acts on the response. Updates and actions
// run in the background.
func (a *Agent) CheckIn(ctx context.Context) error {
	a.bindHardwareKey(ctx)
	// Deliver queued update results first, so the server never judges an
	// update from the versions in this heartbeat before hearing its outcome
	// (e.g. an image that booted but failed its health check).
	a.flushOutbox(ctx)
	a.flushActionResults(ctx)
	a.mu.Lock()
	busy, status := a.busy, a.status
	a.mu.Unlock()
	req := api.HeartbeatRequest{
		Capabilities: []string{api.CapActionAck},
		Info:         collectInfo(),
		Metrics:      collectMetrics(a.cfg.StateDir),
		Packages:     a.packageVersions(ctx),
		Busy:         busy,
		Status:       status,
		Health:       a.health.snapshot(),
		Config:       a.configReport(),
		Certs:        a.certReports(ctx),
	}
	req.Info.OSUpdates = a.osUpdatesAllowed()
	if a.gw != nil {
		req.Peripherals = a.gw.reports()
	}
	if a.cache != nil {
		req.Cache = a.cache.report()
	}
	req.Connectivity = a.conn.report()
	req.Backlog = a.backlog.batch(api.MaxBacklogPerHeartbeat)
	req.SelfHealing = a.health.takeReports()
	req.Number = a.nextNumber()
	if a.software != nil {
		a.software.attach(ctx, &req, time.Now())
	}
	sent := a.Now()
	req.SentAt = &sent
	var resp api.HeartbeatResponse
	if err := a.client.do(ctx, "POST", "/api/v1/agent/heartbeat", req, &resp); err != nil {
		if proofWanted(err) == "bind" {
			a.mu.Lock()
			a.mustBind = true
			a.mu.Unlock()
		}
		a.health.putBack(req.SelfHealing)
		if a.software != nil && a.software.failed(&req, err) {
			a.log.Warn("the server refused the package inventory as too large; not sending it until it changes", "packages", len(req.Software.Packages))
		}
		if a.conn.failed(err) {
			// Cut off: keep this reading for when the server is back.
			a.backlog.add(api.BacklogSample{At: time.Now().UTC(), Health: req.Health, Metrics: req.Metrics})
		}
		return err
	}
	a.setClock(resp.ServerTime, sent, a.Now())
	a.conn.reached()
	a.backlog.sent(len(req.Backlog))
	if a.software != nil {
		a.software.acknowledge(&req, &resp)
	}
	if resp.HeartbeatIntervalSeconds > 0 {
		a.mu.Lock()
		a.interval = time.Duration(resp.HeartbeatIntervalSeconds) * time.Second
		a.mu.Unlock()
	}
	a.health.setMonitors(resp.Monitors)
	a.health.setSelfHealing(resp.SelfHealing)
	if k := resp.NewDeviceKey; k != "" && k != a.state.get().DeviceKey {
		// Save the new key before using it: once the server sees it, the
		// old one stops working.
		if err := a.state.update(func(s *State) { s.DeviceKey = k }); err != nil {
			a.log.Error("could not save the new device key; keeping the old one", "err", err)
		} else {
			a.log.Info("device key replaced")
			select { // check in with it now, which retires the old key
			case a.wake <- struct{}{}:
			default:
			}
		}
	}
	if a.gw != nil && len(resp.PeripheralUpdates) > 0 {
		a.gw.enqueue(resp.PeripheralUpdates)
	}
	if resp.Config != nil {
		sync := *resp.Config
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.applyConfig(ctx, &sync)
		}()
	}
	a.confirmSelfUpdate()
	a.flushOutbox(ctx) // the self-update confirmation queued just above
	if resp.Update != nil {
		a.maybeStartUpdate(ctx, *resp.Update)
	}
	a.receiveActions(ctx, resp.Actions)
	return nil
}

// Wait blocks until background updates and actions finish.
func (a *Agent) Wait() { a.wg.Wait() }

func (a *Agent) packageVersions(ctx context.Context) map[string]string {
	st := a.state.get()
	out := map[string]string{api.AgentPackage: Version}
	for name, p := range a.cfg.Packages {
		if len(p.VersionCommand) > 0 || p.Deploy != nil {
			if v := a.root().packageVersion(ctx, name); v != "" {
				out[name] = v
				continue
			}
		}
		if v := st.Installed[name].Version; v != "" {
			out[name] = v
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// ---- reporting ----

func (a *Agent) report(ctx context.Context, rep api.UpdateReport) {
	err := a.client.do(ctx, "POST", "/api/v1/agent/updates", rep, nil)
	if err == nil {
		return
	}
	if refused(err) {
		a.log.Warn("update report rejected", "status", rep.Status, "err", err)
		return
	}
	// Not delivered: the server is out of reach, in trouble or refusing this
	// device for now. Keep the outcome and deliver it on a later check-in.
	if api.IsTerminalUpdateStatus(rep.Status) {
		a.saveState("queue update report", func(s *State) { s.Outbox = append(s.Outbox, rep) })
	}
}

// stateRetryDelay spaces the retries of an install's success record.
var stateRetryDelay = time.Second

// saveState is state.update for best-effort records: a failed write is
// logged and the change dropped (memory stays as on disk), to be redone on
// a later pass.
// nextNumber numbers a heartbeat. The epoch is raised and saved before the
// first heartbeat of each run, so a copy of the state started elsewhere
// numbers its heartbeats apart from this one's. If it can't be saved, the
// heartbeat goes unnumbered rather than risk repeating numbers.
func (a *Agent) nextNumber() *api.CheckInNumber {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.epoch == 0 {
		var epoch int64
		if !a.saveState("check-in epoch", func(s *State) { s.Epoch++; epoch = s.Epoch }) {
			return nil
		}
		a.epoch = epoch
	}
	a.seq++
	return &api.CheckInNumber{Epoch: a.epoch, Seq: a.seq}
}

func (a *Agent) saveState(what string, fn func(*State)) bool {
	if err := a.state.update(fn); err != nil {
		a.log.Error("could not save agent state", "change", what, "err", err)
		return false
	}
	return true
}

func (a *Agent) flushOutbox(ctx context.Context) {
	pending := a.state.get().Outbox
	if len(pending) == 0 {
		return
	}
	var sent []api.UpdateReport
	for _, rep := range pending {
		err := a.client.do(ctx, "POST", "/api/v1/agent/updates", rep, nil)
		if err == nil || refused(err) {
			if err != nil {
				a.log.Warn("the server refused a queued update result; dropping it", "deployment", rep.DeploymentID, "status", rep.Status, "err", err)
			}
			sent = append(sent, rep)
		}
	}
	if len(sent) == 0 {
		return
	}
	// Remove what was delivered; reports queued meanwhile stay.
	a.saveState("clear delivered update reports", func(s *State) { s.Outbox = withoutReports(s.Outbox, sent) })
}

// withoutReports removes one occurrence of each of done from q.
func withoutReports(q, done []api.UpdateReport) []api.UpdateReport {
	left := map[api.UpdateReport]int{}
	for _, r := range done {
		left[r]++
	}
	var out []api.UpdateReport
	for _, r := range q {
		if left[r] > 0 {
			left[r]--
			continue
		}
		out = append(out, r)
	}
	return out
}

// ---- updates ----

func (a *Agent) maybeStartUpdate(ctx context.Context, u api.UpdateInstruction) {
	desc := fmt.Sprintf("%s %s", u.Package, u.Version)
	if !a.autoUpdate() {
		a.setStatus("update available: " + desc + " (auto_update disabled)")
		return
	}
	if text, ws := a.maintenanceWindow(); !InWindow(ws, a.trueNow()) {
		a.setStatus("update to " + desc + " deferred until maintenance window " + text)
		return
	}
	if u.Package != api.AgentPackage {
		if _, ok := a.cfg.Packages[u.Package]; !ok {
			a.report(ctx, api.UpdateReport{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Status: api.UpdateFailed,
				Message: "package " + u.Package + " is not configured on this device"})
			return
		}
	}
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return
	}
	a.busy = true
	a.status = "updating " + desc
	a.mu.Unlock()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			a.mu.Lock()
			a.busy = false
			a.status = ""
			a.mu.Unlock()
		}()
		a.applyUpdate(ctx, u)
	}()
}

func (a *Agent) applyUpdate(ctx context.Context, u api.UpdateInstruction) {
	log := a.log.With("package", u.Package, "version", u.Version, "deployment", u.DeploymentID)
	rep := func(status, msg string) {
		if status == api.UpdateFailed || status == api.UpdateRolledBack {
			log.Warn("update "+status, "msg", msg)
		} else {
			log.Info("update "+status, "msg", msg)
		}
		a.report(ctx, api.UpdateReport{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Status: status, Message: msg})
	}
	rep(api.UpdateDownloading, "")
	path, note, err := a.fetchArtifactNote(ctx, u)
	if err != nil {
		if status, msg := a.downloadFailed(ctx, u, err); status != "" {
			rep(status, msg)
		}
		return
	}
	a.tries.done(u)
	rep(api.UpdateInstalling, note)
	if u.Package == api.AgentPackage {
		if err := a.selfUpdate(ctx, u, path); err != nil {
			rep(api.UpdateFailed, err.Error())
		}
		return
	}
	if status, msg := a.installPackage(ctx, u, path); status != "" {
		if ctx.Err() != nil && status == api.UpdateRolledBack {
			// Cut short because this agent is stopping (a restart, the device
			// shutting down), which says nothing about the release: the
			// server offers it again when the agent is back.
			log.Warn("the agent is stopping; the install was undone and will be offered again", "msg", msg)
			return
		}
		if status == api.UpdateSucceeded && len(u.Caches) > 0 && note != "" {
			msg += " (" + note + ")" // where it came from, for the deployment page
		}
		rep(status, msg)
	}
}

// maxDownloadTries is how many times in a row a download may end without
// getting any further before the update counts as failed.
const maxDownloadTries = 10

// downloadTries counts, per update, tries that got no further.
type downloadTries struct {
	mu sync.Mutex
	m  map[string]*downloadTry
}

type downloadTry struct {
	have int64 // bytes of the file held after the last try
	n    int   // tries since that grew
	bad  int   // complete files that weren't the release
}

func (t *downloadTries) done(u api.UpdateInstruction) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, tryKey(u))
}

func tryKey(u api.UpdateInstruction) string {
	if u.Peripheral != nil {
		return u.DeploymentID + "/" + u.Peripheral.DeviceID
	}
	return u.DeploymentID
}

// downloadFailed decides what a failed download means. A bad connection is
// no verdict on the release: the update stays under way, the server offers
// it again at a later check-in, and the download goes on where it stopped.
// It has failed when the server refused it, this device couldn't store it,
// or trying again gets nowhere. The status is "" if there is nothing to say.
func (a *Agent) downloadFailed(ctx context.Context, u api.UpdateInstruction, err error) (status, msg string) {
	if ctx.Err() != nil {
		return "", "" // the agent is stopping
	}
	mismatch := errors.Is(err, errWrongArtifact)
	if !mismatch && !interrupted(err) {
		a.tries.done(u)
		return api.UpdateFailed, err.Error()
	}
	var have int64
	if st, serr := os.Stat(a.partPath(u)); serr == nil {
		have = st.Size()
	}
	t := &a.tries
	t.mu.Lock()
	defer t.mu.Unlock()
	key := tryKey(u)
	try := t.m[key]
	if try == nil {
		if t.m == nil {
			t.m = map[string]*downloadTry{}
		}
		try = &downloadTry{}
		t.m[key] = try
	}
	if have > try.have {
		try.n = 0
	}
	try.have = have
	try.n++
	if mismatch {
		try.bad++
	}
	switch {
	case try.bad >= 2:
		delete(t.m, key)
		return api.UpdateFailed, err.Error() + ", twice"
	case try.n >= maxDownloadTries:
		delete(t.m, key)
		return api.UpdateFailed, fmt.Sprintf("%v (%d tries in a row got no further)", err, try.n)
	}
	msg = "interrupted; going on at a later check-in"
	if u.Size > 0 && have > 0 {
		msg = fmt.Sprintf("interrupted at %d%%; going on at a later check-in", have*100/u.Size)
	}
	return api.UpdateDownloading, msg + ": " + err.Error()
}

// partPath is where a release is downloaded to.
func (a *Agent) partPath(u api.UpdateInstruction) string {
	return filepath.Join(a.cfg.StateDir, "downloads", filepath.Base(u.ReleaseID)+".part")
}

// errWrongArtifact: a complete file that isn't the release.
var errWrongArtifact = errors.New("artifact checksum mismatch")

// fetchArtifact downloads and verifies a release, returning the local path.
func (a *Agent) fetchArtifact(ctx context.Context, u api.UpdateInstruction) (string, error) {
	path, _, err := a.fetchArtifactNote(ctx, u)
	return path, err
}

// fetchArtifactNote is fetchArtifact, also returning a note on how it was
// downloaded (e.g. how much a delta update saved).
func (a *Agent) fetchArtifactNote(ctx context.Context, u api.UpdateInstruction) (string, string, error) {
	if err := a.verifyRelease(ctx, u); err != nil {
		return "", "", err
	}
	dir := filepath.Join(a.cfg.StateDir, "downloads")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	path := a.partPath(u)
	dctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	note, cacheNote := "", ""
	if len(u.Caches) > 0 {
		var ok bool
		if cacheNote, ok = a.fromCaches(dctx, u, path); ok {
			note = cacheNote
		}
	}
	if seed := a.deltaSeed(u); seed != "" && !a.cfg.DisableDelta && note == "" {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) { // not resuming a full download
			n, err := a.client.deltaDownload(dctx, u, seed, path)
			if err == nil {
				if sum, size, _ := fileSHA256(path); size == u.Size && sum == u.SHA256 {
					a.log.Info(n, "package", u.Package, "version", u.Version)
					note = n
				} else {
					a.log.Warn("delta-built artifact does not match; downloading in full", "package", u.Package)
					os.Remove(path)
				}
			} else {
				a.log.Info("delta update not used; downloading in full", "package", u.Package, "reason", err)
			}
		}
	}
	if note == "" {
		if err := roomFor(path, u.Size); err != nil {
			return "", "", err
		}
		if err := a.client.downloadTo(dctx, u.ArtifactPath, path, u.Size); err != nil {
			if disk.Full(err) {
				os.Remove(path) // don't leave the disk full of a file of no use
			}
			return "", "", fmt.Errorf("download: %w", err)
		}
		if cacheNote != "" {
			note = cacheNote + "; downloaded from the server" // why no cache was used
		}
	} else if cacheNote != "" && cacheNote != note {
		note = cacheNote + "; " + note // a cache failed, then a delta update
	}
	sum, size, err := fileSHA256(path)
	if err != nil {
		return "", "", err
	}
	if size != u.Size || sum != u.SHA256 {
		os.Remove(path) // corrupt; start over next time
		return "", "", fmt.Errorf("%w (got %s, %d bytes)", errWrongArtifact, sum, size)
	}
	return path, note, nil
}

// verifyLegacy checks a release against the server's signing key (pinned
// in the configuration or taken at enrollment): devices without a release
// root.
func verifyLegacy(u api.UpdateInstruction, pubB64 string) error {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("no valid release-signing key; refusing to install")
	}
	sig, err := base64.StdEncoding.DecodeString(u.Signature)
	if err != nil || !ed25519.Verify(pub, api.SigningPayload(u.Package, u.Version, u.SHA256), sig) {
		return errors.New("release signature is invalid; refusing to install")
	}
	return nil
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// installPackage runs the configured install and health commands, rolling
// back on failure. It returns the final update status and a message.
func (a *Agent) installPackage(ctx context.Context, u api.UpdateInstruction, downloaded string) (string, string) {
	pc := a.cfg.Packages[u.Package]
	artifact, err := a.root().stage(ctx, u, downloaded)
	if err != nil {
		return api.UpdateFailed, err.Error()
	}
	if err := fault("stage"); err != nil {
		return api.UpdateFailed, err.Error()
	}
	// What to roll back to: the recorded install, unless the device runs
	// something else. If it already runs this very version, an earlier
	// attempt installed it and stopped before recording it (the agent died):
	// the recorded version is still the last one known good. Any other
	// version was changed outside Armada, and there is no artifact of it.
	prev := a.state.get().Installed[u.Package]
	prevVersion, prevArtifact := prev.Version, prev.Artifact
	if v := a.packageVersions(ctx)[u.Package]; v != "" && v != prev.Version && v != u.Version {
		prevVersion, prevArtifact = v, ""
	}
	req := hookRequest{Package: u.Package, Version: u.Version, PreviousVersion: prevVersion, Artifact: artifact, PreviousArtifact: prevArtifact}

	switched := true // whether the device may run something new
	fail := func(why string) (string, string) {
		if pc.Deploy != nil && !switched {
			return api.UpdateFailed, why + "; nothing was changed: " + orUnknown(prevVersion) + " still runs"
		}
		if len(pc.RollbackCommand) == 0 && pc.Deploy == nil {
			return api.UpdateFailed, why
		}
		if prevVersion == "" {
			return api.UpdateFailed, why + "; no previous version to roll back to"
		}
		if err := fault("rollback"); err != nil {
			return api.UpdateFailed, why + "; rollback also failed: " + err.Error()
		}
		// The rollback runs even if the install was interrupted (agent
		// stopping, context cancelled): it gets its own time limit.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.CommandTimeout.Duration)
		defer cancel()
		if pc.Deploy != nil {
			if err := a.root().deployRollback(cctx, req); err != nil {
				return api.UpdateFailed, why + "; rollback also failed: " + err.Error()
			}
			return api.UpdateRolledBack, why + "; rolled back to " + prevVersion
		}
		req.Hook = hookRollback
		out, code, err := a.root().hook(cctx, req)
		if err != nil || code != 0 {
			return api.UpdateFailed, why + "; rollback also failed: " + describeRun(out, code, err)
		}
		return api.UpdateRolledBack, why + "; rolled back to " + orUnknown(prevVersion)
	}

	if err := fault("install"); err != nil {
		return fail("install failed: " + err.Error())
	}
	if pc.Deploy != nil {
		if switched, err = a.root().deployInstall(ctx, req); err != nil {
			return fail("install failed at " + err.Error())
		}
	}
	var out string
	var code int
	if pc.Deploy == nil {
		req.Hook = hookInstall
		out, code, err = a.root().hook(ctx, req)
	}
	var restartNote string
	if err == nil && code != 0 {
		ok, restart := pc.installOutcome(code)
		if !ok {
			return fail("install failed: " + pc.describeInstallFailure(artifact, out, code, err))
		}
		if restart {
			restartNote = fmt.Sprintf("; a restart is needed to finish (exit code %d)", code)
		}
	}
	if err != nil {
		return fail("install failed: " + pc.describeInstallFailure(artifact, out, code, err))
	}
	if err := fault("installed"); err != nil {
		return fail(err.Error())
	}
	if pc.RebootRequired {
		// A/B image updates activate on reboot; the health check and the
		// confirmation run when the agent starts again (finishRebootUpdate).
		if err := a.state.update(func(s *State) {
			s.PendingReboot = &PendingRebootUpdate{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Package: u.Package,
				Version: u.Version, PreviousVersion: prevVersion, Artifact: artifact, PreviousArtifact: prevArtifact, At: time.Now().UTC()}
		}); err != nil {
			return api.UpdateFailed, "could not save update state: " + err.Error()
		}
		a.report(ctx, api.UpdateReport{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Status: api.UpdateInstalling, Message: "rebooting to activate " + u.Version})
		a.log.Info("rebooting to activate update", "package", u.Package, "version", u.Version)
		err := fault("reboot")
		if err == nil {
			err = a.Reboot(ctx)
		}
		if err != nil {
			a.saveState("clear pending reboot", func(s *State) { s.PendingReboot = nil })
			return fail("reboot failed: " + err.Error())
		}
		return "", "" // reported after the reboot
	}
	if ok, last := a.runHealth(ctx, pc, req); !ok {
		return fail(fmt.Sprintf("health check failed after %d attempts: %s", pc.HealthRetries, last))
	}
	// What the installer wrote may still be in memory only. Success means
	// it survives a power cut a second from now.
	a.flushInstalled(ctx, u)
	// Success is reported only once it is recorded: the record is what the
	// next update's rollback relies on.
	var stale, staleVersion string
	record := func(s *State) {
		old := s.Installed[u.Package]
		s.Installed[u.Package] = InstalledPackage{
			Version: u.Version, Artifact: artifact,
			PreviousVersion: prevVersion, PreviousArtifact: prevArtifact,
		}
		// Keep the current and previous artifacts for rollback scripts; drop older ones.
		stale, staleVersion = "", ""
		if old.PreviousArtifact != "" && old.PreviousArtifact != artifact && old.PreviousArtifact != old.Artifact {
			stale, staleVersion = old.PreviousArtifact, old.PreviousVersion
		}
	}
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * stateRetryDelay)
		}
		if err = fault("record"); err != nil {
			continue
		}
		if err = a.state.update(record); err == nil {
			break
		}
	}
	if err != nil {
		a.log.Error("installed but could not record it", "package", u.Package, "version", u.Version, "err", err)
		return api.UpdateFailed, fmt.Sprintf("installed %s but the agent could not record it (%v); "+
			"the next update may not be able to roll back to it: free disk space in the state directory and retry", u.Version, err)
	}
	if stale != "" {
		// Only once the new record no longer needs it.
		a.root().dropArtifact(ctx, u.Package, staleVersion, stale)
	}
	if pc.Deploy != nil {
		a.root().deployCleanup(ctx, req)
		return api.UpdateSucceeded, "installed " + u.Version + " in " + filepath.Join(pc.Deploy.releases(), u.Version)
	}
	return api.UpdateSucceeded, "installed " + u.Version + restartNote
}

// flushTimeout bounds the wait for the disks after an install. A disk that
// takes longer (a network mount that is gone, say) doesn't hold up updates.
const flushTimeout = time.Minute

func (a *Agent) flushInstalled(ctx context.Context, u api.UpdateInstruction) {
	done := make(chan struct{})
	go func() { flushDisks(); close(done) }()
	t := time.NewTimer(flushTimeout)
	defer t.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-t.C:
		a.log.Warn("the disks are still writing after the install; a power cut now could undo part of it", "package", u.Package, "version", u.Version)
	}
}

// runHealth runs a package's health command with retries.
func (a *Agent) runHealth(ctx context.Context, pc PackageConfig, req hookRequest) (bool, string) {
	if len(pc.HealthCommand) == 0 && pc.Deploy == nil {
		return true, ""
	}
	var last string
	for i := 0; i < pc.HealthRetries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return false, "interrupted during health check"
			case <-time.After(pc.HealthInterval.Duration):
			}
		}
		if pc.Deploy != nil {
			if last = a.deployHealth(ctx, pc.Deploy); last != "" {
				continue
			}
			if len(pc.HealthCommand) == 0 {
				return true, ""
			}
		}
		req.Hook = hookHealth
		out, code, err := a.root().hook(ctx, req)
		if err == nil && code == 0 {
			return true, ""
		}
		last = describeRun(out, code, err)
	}
	return false, last
}

// finishRebootUpdate completes an update that needed a reboot: it checks the
// new version booted, runs the health check, then confirms it (e.g. marks
// the A/B slot good). A device that booted the old version, or fails its
// health check, is reported rolled back.
func (a *Agent) finishRebootUpdate(ctx context.Context) {
	p := a.state.get().PendingReboot
	if p == nil {
		return
	}
	pc, ok := a.cfg.Packages[p.Package]
	// The outcome, the installed record and clearing the pending update are
	// one commit. If it can't be saved, the pending record stays and the
	// next start checks again.
	report := func(status, msg string, installed bool) {
		if err := fault("reboot-finish"); err != nil {
			a.log.Error("could not finish reboot update", "err", err)
			return // the pending record stays; the next start checks again
		}
		a.log.Info("reboot update "+status, "package", p.Package, "version", p.Version, "msg", msg)
		a.saveState("finish reboot update", func(s *State) {
			if installed {
				s.Installed[p.Package] = InstalledPackage{Version: p.Version, Artifact: p.Artifact, PreviousVersion: p.PreviousVersion, PreviousArtifact: p.PreviousArtifact}
			}
			s.PendingReboot = nil
			s.Outbox = append(s.Outbox, api.UpdateReport{DeploymentID: p.DeploymentID, ReleaseID: p.ReleaseID, Status: status, Message: msg})
		})
	}
	if !ok {
		report(api.UpdateFailed, "package "+p.Package+" is no longer configured", false)
		return
	}
	cur := a.packageVersions(ctx)[p.Package]
	if cur != p.Version {
		report(api.UpdateRolledBack, fmt.Sprintf("device booted %s instead of %s (the bootloader fell back to the previous image)", orUnknown(cur), p.Version), false)
		return
	}
	req := hookRequest{Package: p.Package, Version: p.Version, PreviousVersion: p.PreviousVersion, Artifact: p.Artifact, PreviousArtifact: p.PreviousArtifact}
	if healthy, last := a.runHealth(ctx, pc, req); !healthy {
		msg := fmt.Sprintf("health check failed after reboot: %s", last)
		if len(pc.RollbackCommand) > 0 {
			req.Hook = hookRollback
			out, code, err := a.root().hook(context.WithoutCancel(ctx), req)
			if err != nil || code != 0 {
				report(api.UpdateFailed, msg+"; rollback failed: "+describeRun(out, code, err), false)
				return
			}
			report(api.UpdateRolledBack, msg+"; rolling back to "+orUnknown(p.PreviousVersion), false)
			return
		}
		report(api.UpdateFailed, msg, false)
		return
	}
	if len(pc.ConfirmCommand) > 0 {
		req.Hook = hookConfirm
		out, code, err := a.root().hook(ctx, req)
		if err != nil || code != 0 {
			report(api.UpdateFailed, "could not confirm the new image (it may be reverted on the next boot): "+describeRun(out, code, err), false)
			return
		}
	}
	report(api.UpdateSucceeded, "booted and confirmed "+p.Version, true)
}

func orUnknown(s string) string {
	if s == "" {
		return "previous version"
	}
	return s
}

func safeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == '+':
			return r
		}
		return '_'
	}, s)
}

// ---- self-update ----

// selfUpdate swaps in a new agent binary and restarts into it. The new
// process confirms the update after its first successful heartbeat; if it
// keeps failing to start, the previous binary is restored.
func (a *Agent) selfUpdate(ctx context.Context, u api.UpdateInstruction, downloaded string) error {
	if a.sup != nil {
		return a.selfUpdateSlot(ctx, u, downloaded)
	}
	exe := a.ExePath
	if exe == "" {
		return errors.New("cannot determine agent executable path")
	}
	newPath := exe + ".new"
	if err := copyFile(downloaded, newPath, 0o755); err != nil {
		return fmt.Errorf("stage new binary: %w", err)
	}
	os.Remove(downloaded)
	// Smoke test: the new binary must run on this platform and report the expected version.
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	out, code, err := runCommand(cctx, []string{newPath, "-version"}, nil)
	cancel()
	if err != nil || code != 0 {
		os.Remove(newPath)
		return fmt.Errorf("new agent binary failed to run: %s", describeRun(out, code, err))
	}
	if !strings.Contains(out, u.Version) {
		os.Remove(newPath)
		return fmt.Errorf("new agent binary reports version %q, expected %q", firstLine(out), u.Version)
	}
	// In this order a power cut at any point leaves an agent that starts:
	// the old one is copied, not moved away, and the record of the update
	// is saved before the switch, so a new agent that doesn't work is
	// always known to be new and undone.
	backup := exe + ".prev"
	if err := copyFile(exe, backup, 0o755); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("back up current binary: %w", err)
	}
	if err := a.state.update(func(s *State) {
		s.SelfUpdate = &PendingSelfUpdate{
			DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Version: u.Version,
			FromVersion: Version, BackupPath: backup, StartedAt: time.Now().UTC(),
		}
	}); err != nil {
		os.Remove(newPath)
		return err
	}
	if err := fault("selfupdate-swap"); err != nil {
		return a.undoSelfUpdate(exe, "", err)
	}
	if err := replaceExe(newPath, exe); err != nil {
		os.Remove(newPath)
		return a.undoSelfUpdate(exe, "", fmt.Errorf("install new binary: %w", err))
	}
	_ = syncDir(filepath.Dir(exe))
	if err := fault("selfupdate-swapped"); err != nil {
		return a.undoSelfUpdate(exe, backup, err)
	}
	a.log.Info("restarting into new agent", "version", u.Version)
	if err := a.Reexec(exe); err != nil {
		return a.undoSelfUpdate(exe, backup, fmt.Errorf("restart into new agent: %w", err))
	}
	return nil
}

// undoSelfUpdate puts the old binary back (backup, if the switch was made)
// and forgets the update; it returns why, and what else went wrong.
func (a *Agent) undoSelfUpdate(exe, backup string, why error) error {
	if backup != "" {
		if err := errors.Join(copyFile(backup, exe+".rollback", 0o755), replaceExe(exe+".rollback", exe)); err != nil {
			// Keep the record: this agent still runs, and the next one to
			// start is the new one, which is undone if it doesn't work.
			return fmt.Errorf("%w; and the old binary couldn't be put back: %v", why, err)
		}
	}
	a.saveState("clear pending self-update", func(s *State) { s.SelfUpdate = nil })
	return why
}

// selfUpdateSlot installs a new agent binary into the slot not in use and
// asks the supervisor to try it. The pending record is saved before the
// request, and the request before the restart, so whatever happens next the
// agent that runs afterwards knows what was attempted.
func (a *Agent) selfUpdateSlot(ctx context.Context, u api.UpdateInstruction, downloaded string) error {
	slot, exe, err := a.root().stageAgent(ctx, u, downloaded)
	if err != nil {
		return fmt.Errorf("stage new binary: %w", err)
	}
	os.Remove(downloaded)
	if err := fault("selfupdate-staged"); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	out, code, err := runCommand(cctx, []string{exe, "-version"}, nil)
	cancel()
	if err != nil || code != 0 {
		return fmt.Errorf("new agent binary failed to run: %s", describeRun(out, code, err))
	}
	if !strings.Contains(out, u.Version) {
		return fmt.Errorf("new agent binary reports version %q, expected %q", firstLine(out), u.Version)
	}
	now := time.Now().UTC()
	if err := a.state.update(func(s *State) {
		s.SelfUpdate = &PendingSelfUpdate{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Version: u.Version,
			FromVersion: Version, Slot: slot, StartedAt: now}
	}); err != nil {
		return err
	}
	if err := fault("selfupdate-pending"); err != nil {
		a.saveState("clear pending self-update", func(s *State) { s.SelfUpdate = nil })
		return err
	}
	if err := a.root().activate(ctx, activation{Slot: slot, Version: u.Version, FromVersion: Version,
		DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, RequestedAt: now}); err != nil {
		a.saveState("clear pending self-update", func(s *State) { s.SelfUpdate = nil })
		return fmt.Errorf("request activation: %w", err)
	}
	a.log.Info("restarting into new agent", "version", u.Version, "slot", slot)
	return a.Reexec(exe)
}

// checkSelfUpdateOnStart runs before the first heartbeat. It detects a
// crash-looping new binary and restores the previous one (without a
// supervisor), or reports what the supervisor did.
func (a *Agent) checkSelfUpdateOnStart() error {
	p := a.state.get().SelfUpdate
	if p == nil {
		return nil
	}
	if a.sup != nil {
		if p.Version == Version {
			return nil // the candidate: confirmed after the first heartbeat
		}
		msg := fmt.Sprintf("agent is running %s after attempting update to %s", Version, p.Version)
		if st, err := a.root().slotState(context.Background()); err == nil && st != nil && st.Last != nil &&
			st.Last.Version == p.Version && st.Last.Status == "rolled_back" {
			msg = st.Last.Message
		}
		a.log.Error("agent update did not take", "version", p.Version, "reason", msg)
		return a.state.update(func(s *State) {
			s.SelfUpdate = nil
			s.Outbox = append(s.Outbox, api.UpdateReport{DeploymentID: p.DeploymentID, ReleaseID: p.ReleaseID, Status: api.UpdateRolledBack, Message: msg})
		})
	}
	if p.Version != Version {
		// We are not the version we tried to install: the swap was undone.
		msg := fmt.Sprintf("agent is running %s after attempting update to %s", Version, p.Version)
		return a.state.update(func(s *State) {
			s.SelfUpdate = nil
			s.Outbox = append(s.Outbox, api.UpdateReport{DeploymentID: p.DeploymentID, ReleaseID: p.ReleaseID, Status: api.UpdateRolledBack, Message: msg})
		})
	}
	p.Starts++
	if p.Starts <= maxSelfUpdateStarts {
		return a.state.update(func(s *State) { s.SelfUpdate = p })
	}
	a.log.Error("new agent failed to become healthy; restoring previous binary", "version", Version, "previous", p.FromVersion)
	if err := copyFile(p.BackupPath, a.ExePath+".rollback", 0o755); err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	if err := replaceExe(a.ExePath+".rollback", a.ExePath); err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	msg := fmt.Sprintf("agent %s did not complete a heartbeat after %d starts; rolled back to %s", Version, maxSelfUpdateStarts, p.FromVersion)
	if err := a.state.update(func(s *State) {
		s.SelfUpdate = nil
		s.Outbox = append(s.Outbox, api.UpdateReport{DeploymentID: p.DeploymentID, ReleaseID: p.ReleaseID, Status: api.UpdateRolledBack, Message: msg})
	}); err != nil {
		return err
	}
	return a.Reexec(a.ExePath)
}

// confirmSelfUpdate marks a pending self-update as successful once the new
// binary has completed a heartbeat.
func (a *Agent) confirmSelfUpdate() {
	if a.sup != nil {
		a.mu.Lock()
		done := a.bootConfirmed
		a.mu.Unlock()
		if !done {
			// Tell the supervisor this boot works, before reporting success:
			// if this write fails, the supervisor rolls back after the
			// health timeout and the report must not say "succeeded".
			if err := a.root().confirmBoot(context.Background(), Version); err != nil {
				a.log.Error("could not confirm this agent to its supervisor; will retry", "err", err)
				return
			}
			a.mu.Lock()
			a.bootConfirmed = true
			a.mu.Unlock()
		}
	}
	p := a.state.get().SelfUpdate
	if p == nil || p.Version != Version {
		return
	}
	a.log.Info("self-update confirmed", "version", Version)
	a.saveState("confirm self-update", func(s *State) {
		s.SelfUpdate = nil
		s.Outbox = append(s.Outbox, api.UpdateReport{DeploymentID: p.DeploymentID, ReleaseID: p.ReleaseID, Status: api.UpdateSucceeded,
			Message: "agent updated from " + p.FromVersion})
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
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
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return disk.Rename(tmp, dst)
}

// ---- actions ----

// runAction runs one action and passes its result to finish. Actions that
// take the device or agent down (reboot, restart) finish first.
func (a *Agent) runAction(ctx context.Context, act api.Action, finish func(api.ActionResult)) {
	result := func(status string, code int, out string) {
		finish(api.ActionResult{Status: status, ExitCode: code, Output: out})
	}
	a.log.Info("running action", "action", act.ID, "type", act.Type)
	switch act.Type {
	case api.ActionReboot:
		if !*a.cfg.AllowReboot {
			result(api.ActionRejected, -1, "reboot is disabled on this device (allow_reboot=false)")
			return
		}
		if a.updatingOS() {
			result(api.ActionRejected, -1, osUpdateRunning)
			return
		}
		result(api.ActionSucceeded, 0, "rebooting")
		if err := a.root().reboot(ctx); err != nil {
			a.log.Error("reboot command failed", "err", err)
		}
	case api.ActionRestartAgent:
		if a.updatingOS() {
			result(api.ActionRejected, -1, osUpdateRunning)
			return
		}
		result(api.ActionSucceeded, 0, "restarting agent")
		if err := a.Reexec(a.ExePath); err != nil {
			a.log.Error("restart failed", "err", err)
		}
	case api.ActionLogs:
		if !*a.cfg.AllowLogs {
			result(api.ActionRejected, -1, "logs are disabled on this device (allow_logs=false)")
			return
		}
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		out, err := a.root().collectLogs(cctx, act.Args)
		if err != nil {
			result(api.ActionFailed, 1, err.Error())
			return
		}
		result(api.ActionSucceeded, 0, out)
	case api.ActionExec:
		if !a.cfg.AllowExec {
			result(api.ActionRejected, -1, "exec is disabled on this device (allow_exec=false)")
			return
		}
		cctx, cancel := context.WithTimeout(ctx, a.cfg.CommandTimeout.Duration)
		defer cancel()
		out, code, err := a.root().exec(cctx, act.Args)
		if err != nil {
			result(api.ActionFailed, code, describeRun(out, code, err))
			return
		}
		status := api.ActionSucceeded
		if code != 0 {
			status = api.ActionFailed
		}
		result(status, code, out)
	case api.ActionScreenshot:
		if !a.cfg.AllowScreenshots {
			result(api.ActionRejected, -1, "screenshots are disabled on this device (allow_screenshots=false in the agent's config)")
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		img, how, err := a.root().screenshot(cctx)
		if err != nil {
			result(api.ActionFailed, 1, "could not capture the screen: "+err.Error())
			return
		}
		if err := a.client.put(cctx, "/api/v1/agent/actions/"+act.ID+"/attachment", http.DetectContentType(img), img); err != nil {
			result(api.ActionFailed, 1, "captured the screen but the upload failed: "+err.Error())
			return
		}
		result(api.ActionSucceeded, 0, fmt.Sprintf("screenshot captured with %s (%d KiB)", how, len(img)/1024))
	case api.ActionNetCheck:
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		report, ok := a.netCheck(cctx)
		if ok {
			result(api.ActionSucceeded, 0, report)
		} else {
			result(api.ActionFailed, 1, report)
		}
	case api.ActionOSUpdate:
		out, err := a.updateOSPackages(ctx, act.Args)
		var rej *rejectedError
		switch {
		case errors.As(err, &rej):
			result(api.ActionRejected, -1, err.Error())
		case err != nil:
			result(api.ActionFailed, 1, strings.TrimSpace(err.Error()+"\n\n"+out))
		default:
			result(api.ActionSucceeded, 0, out)
		}
	case api.ActionTunnel:
		status, out := a.openTunnel(ctx, act.Args)
		code := 0
		if status != api.ActionSucceeded {
			code = 1
		}
		result(status, code, out)
	case api.ActionCertCSR, api.ActionCertInstall:
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		status, out := a.runCertAction(cctx, act)
		code := 0
		if status != api.ActionSucceeded {
			code = 1
		}
		result(status, code, out)
	default:
		result(api.ActionRejected, -1, "unsupported action type "+act.Type)
	}
}

// ---- command execution ----

const maxCommandOutput = 64 * 1024

// tailBuffer keeps the last maxCommandOutput bytes written to it.
type tailBuffer struct{ bytes.Buffer }

func (t *tailBuffer) Write(p []byte) (int, error) {
	n, _ := t.Buffer.Write(p)
	if over := t.Len() - maxCommandOutput; over > 0 {
		t.Next(over)
	}
	return n, nil
}

// runCommand runs argv without a shell, returning combined output and exit code.
// err is non-nil only if the command could not be run or timed out.
func runCommand(ctx context.Context, argv []string, extraEnv []string) (string, int, error) {
	return runCommandWith(ctx, argv, extraEnv, nil)
}

// runCommandWith is runCommand with changes to how the command is stopped.
func runCommandWith(ctx context.Context, argv, extraEnv []string, adjust func(*exec.Cmd)) (string, int, error) {
	if len(argv) == 0 {
		return "", -1, errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), extraEnv...)
	var buf tailBuffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	cmd.WaitDelay = 5 * time.Second
	if adjust != nil {
		adjust(cmd)
	}
	err := cmd.Run()
	out := buf.String()
	if ctx.Err() != nil {
		return out, -1, fmt.Errorf("timed out: %w", ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if err != nil {
		return out, -1, err
	}
	return out, 0, nil
}

func describeRun(out string, code int, err error) string {
	out = strings.TrimSpace(out)
	if len(out) > 1024 {
		out = "…" + out[len(out)-1024:]
	}
	var s string
	if err != nil {
		s = err.Error()
	} else {
		s = fmt.Sprintf("exit status %d", code)
	}
	if out != "" {
		s += ": " + out
	}
	return s
}

// connTracker remembers failed attempts to reach the server, so the next
// successful heartbeat can say how long the device was cut off and why.
type connTracker struct {
	mu       sync.Mutex
	since    time.Time
	attempts int
	lastErr  string
}

// failed records a heartbeat that didn't reach the server, and reports
// whether the server was out of reach. An error of the server's own means
// it wasn't; one from a proxy in between ("bad gateway") means it was.
func (c *connTracker) failed(err error) bool {
	var he *HTTPError
	var hk *hardwareKeyError // the server was asked, and answered
	if errors.As(err, &he) && he.Server || errors.As(err, &hk) || errors.Is(err, context.Canceled) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.attempts == 0 {
		c.since = time.Now()
	}
	c.attempts++
	c.lastErr = err.Error()
	if len(c.lastErr) > 300 {
		c.lastErr = c.lastErr[:300]
	}
	return true
}

func (c *connTracker) report() *api.ConnectivityReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.attempts == 0 {
		return nil
	}
	since := c.since
	return &api.ConnectivityReport{Since: &since, FailedAttempts: c.attempts, LastError: c.lastErr}
}

func (c *connTracker) reached() {
	c.mu.Lock()
	c.attempts, c.lastErr, c.since = 0, "", time.Time{}
	c.mu.Unlock()
}
