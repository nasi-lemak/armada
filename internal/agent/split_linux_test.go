package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey/tpmtest"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/trust"
)

// These tests start the agent as another user, so they need root. CI runs
// them with sudo (scripts/ci.sh go).
const splitUser = "nobody"

func needRoot(t *testing.T) (uid, gid int) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	_, uid, gid, _, err := agentUser(splitUser)
	if err != nil {
		t.Fatal(err)
	}
	return uid, gid
}

// openTempDir is t.TempDir that other users can go through.
func openTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for _, p := range []string{filepath.Dir(d), d} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func buildAgent(t *testing.T, dir, version string) string {
	t.Helper()
	if d := os.Getenv("ARMADA_TEST_AGENTS"); d != "" { // built by scripts/ci.sh
		return filepath.Join(d, "armada-agent-"+version)
	}
	out := filepath.Join(dir, "armada-agent-"+version)
	c := exec.Command("go", "build", "-ldflags", "-X github.com/nasi-lemak/armada/internal/agent.Version="+version, "-o", out, "../../cmd/armada-agent")
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	return out
}

type splitRig struct {
	*harness
	t                    *testing.T
	dir, state, launcher string
	cfg                  map[string]any
	log                  *syncBuffer
	cmd                  *exec.Cmd
}

func (r *splitRig) start() {
	r.t.Helper()
	b, _ := json.Marshal(r.cfg)
	conf := filepath.Join(r.dir, "etc", "agent.json")
	if err := os.WriteFile(conf, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.cmd = exec.Command(r.launcher, "-config", conf)
	r.cmd.Stdout, r.cmd.Stderr = r.log, r.log
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := r.cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
}

func (r *splitRig) stop() {
	if r.cmd == nil {
		return
	}
	r.cmd.Process.Signal(syscall.SIGTERM)
	r.cmd.Wait()
	r.cmd = nil
}

func (r *splitRig) wait(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	r.t.Fatalf("waited for %s\nagent log:\n%s", what, r.log)
}

func (r *splitRig) device() *api.Device {
	var devs []*api.Device
	r.admin("GET", "/api/v1/devices", nil, &devs)
	switch len(devs) {
	case 0:
		return nil
	case 1:
		return devs[0]
	}
	r.t.Fatalf("%d devices: the agent enrolled again", len(devs))
	return nil
}

// release deploys content and returns how it ended.
func (r *splitRig) release(pkg, version string, content []byte) *api.DeviceUpdate {
	r.t.Helper()
	rel := r.upload(pkg, version, content)
	r.deploy(rel)
	var last *api.DeviceUpdate
	r.wait(pkg+" "+version, func() bool {
		for _, u := range r.deviceUpdates(r.device().ID) {
			if u.ReleaseID == rel.ID && api.IsTerminalUpdateStatus(u.Status) {
				last = u
				return true
			}
		}
		return false
	})
	return last
}

func (r *splitRig) action(typ string, args ...string) *api.Action {
	r.t.Helper()
	var a api.Action
	r.admin("POST", "/api/v1/devices/"+r.device().ID+"/actions", api.CreateActionRequest{Type: typ, Args: args}, &a)
	r.wait("action "+typ, func() bool {
		var det struct{ Actions []*api.Action }
		r.admin("GET", "/api/v1/devices/"+r.device().ID, nil, &det)
		for _, x := range det.Actions {
			if x.ID == a.ID {
				a = *x
			}
		}
		return !slices.Contains([]string{"", "queued", "pending", "delivered", "running", "sent"}, a.Status)
	})
	return &a
}

// agentPID is the supervisor's child.
func (r *splitRig) agentPID() string {
	pid := r.cmd.Process.Pid
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	m, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	for _, f := range m {
		if b, _ = os.ReadFile(f); len(bytes.TrimSpace(b)) > 0 {
			return strings.Fields(string(b))[0]
		}
	}
	return ""
}

func (r *splitRig) agentUIDs() string {
	b, _ := os.ReadFile("/proc/" + r.agentPID() + "/status")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Uid:"); ok {
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return ""
}

func ownerUID(t *testing.T, p string) int {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	uid, _, _ := ownerOf(fi)
	return uid
}

// TestSplitEndToEnd takes a device whose agent runs as root to an
// unprivileged agent and back, with the real binary and a real server.
func TestSplitEndToEnd(t *testing.T) {
	uid, _ := needRoot(t)
	t.Parallel()
	dir := openTempDir(t)
	h := startHarness(t, func(c *server.Config) { c.HeartbeatInterval = time.Second })
	r := &splitRig{harness: h, t: t, dir: dir, state: filepath.Join(dir, "armada"), log: &syncBuffer{}}
	t.Cleanup(r.stop)
	r.launcher = filepath.Join(dir, "bin", "armada-agent")
	if err := copyExeDurable(buildAgent(t, dir, "1.0.0"), r.launcher); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Dir(r.launcher), 0o755)
	// What root keeps for itself: the config, the app and its settings.
	app, etc := filepath.Join(dir, "app"), filepath.Join(dir, "app-etc")
	for _, p := range []string{app, etc, filepath.Join(dir, "etc")} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(app+"/app.log", []byte("line from the app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := func(s string) []string { return []string{"/bin/sh", "-c", "cd " + app + " && " + s} }
	// The TPM is one only root can open, like the system's.
	tpm := tpmtest.New(t)
	r.cfg = map[string]any{"server_url": h.ts.URL, "enrollment_token": h.token(), "state_dir": r.state,
		"hardware_key": true, "tpm_device": tpm.Path,
		"log_files":      map[string]string{"app": app + "/app.log"},
		"managed_config": map[string]any{"app": map[string]any{"dir": etc, "reload_command": sh("id -u > reloaded")}},
		"packages": map[string]any{"app": map[string]any{
			"install_command":  sh(`id -u > installed-by && cp "$ARMADA_ARTIFACT" current && echo "$ARMADA_VERSION" > version`),
			"version_command":  []string{"cat", app + "/version"},
			"health_command":   sh("! grep -q broken current"),
			"rollback_command": sh(`cp "$ARMADA_PREVIOUS_ARTIFACT" current && echo "$ARMADA_PREVIOUS_VERSION" > version`),
			"health_retries":   1,
		}}}

	// 1. As it is today: root.
	r.start()
	r.wait("enrollment", func() bool { return r.device() != nil })
	if u := r.release("app", "1.0", []byte("app one")); u.Status != api.UpdateSucceeded {
		t.Fatalf("app 1.0 as root: %s %s", u.Status, u.Message)
	}
	if got := r.agentUIDs(); got != "0 0 0 0" {
		t.Fatalf("agent uids %s before run_as", got)
	}
	bound := r.device().HardwareKey
	if bound == nil {
		t.Fatalf("not bound to its hardware key\n%s", r.log)
	}
	r.stop()

	// 2. The same device with run_as. It proves itself through the
	// supervisor: the agent's user can't open the TPM.
	signed := tpm.Signed()
	r.cfg["run_as"] = splitUser
	r.start()
	helper := helperDir(r.state)
	want := fmt.Sprintf("%d %d %d %d", uid, uid, uid, uid)
	r.wait("the agent to run as "+splitUser, func() bool { return r.agentUIDs() == want })
	if got := ownerUID(t, r.state+"/state.json"); got != uid {
		t.Errorf("state.json belongs to %d", got)
	}
	for _, p := range []string{helper, helper + "/helper.json", helper + "/packages/app/1.0", helper + "/agent/slots.json"} {
		if got := ownerUID(t, p); got != 0 {
			t.Errorf("%s belongs to %d", p, got)
		}
	}
	if _, err := os.Stat(r.state + "/packages"); !os.IsNotExist(err) {
		t.Errorf("artifacts left where the agent can change them: %v", err)
	}
	// A failing update goes back to the artifact installed before the
	// change, now in the supervisor's folder.
	if u := r.release("app", "2.0", []byte("broken")); u.Status != api.UpdateRolledBack {
		t.Fatalf("app 2.0: %s %s\n%s", u.Status, u.Message, r.log)
	}
	if got := readFile(t, app+"/current"); got != "app one" {
		t.Errorf("rolled back to %q", got)
	}
	if u := r.release("app", "3.0", []byte("app three")); u.Status != api.UpdateSucceeded {
		t.Fatalf("app 3.0: %s %s\n%s", u.Status, u.Message, r.log)
	}
	if got := readFile(t, app+"/current") + readFile(t, app+"/installed-by"); got != "app three0" {
		t.Errorf("installed %q", got)
	}
	// Managed files in a folder only root can open.
	r.admin("POST", "/api/v1/config-profiles", map[string]any{"name": "app", "kind": "files", "target": "app", "enabled": true,
		"files": []map[string]string{{"name": "app.conf", "content": "x=1\n"}}}, nil)
	r.wait("the managed file", func() bool { b, _ := os.ReadFile(etc + "/app.conf"); return string(b) == "x=1\n" })
	r.wait("the reload", func() bool { b, _ := os.ReadFile(app + "/reloaded"); return string(b) == "0\n" })
	if a := r.action("logs", "file", "name=app"); a.Status != api.ActionSucceeded || !strings.Contains(a.Output, "line from the app") {
		t.Errorf("logs: %s %q", a.Status, a.Output)
	}
	if a := r.action("exec", "id"); a.Status != api.ActionRejected {
		t.Errorf("exec without allow_exec: %s %q", a.Status, a.Output)
	}
	// The agent updates itself, and is still not root.
	two, err := os.ReadFile(buildAgent(t, dir, "2.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if u := r.release(api.AgentPackage, "2.0.0", two); u.Status != api.UpdateSucceeded {
		t.Fatalf("self-update: %s %s\n%s", u.Status, u.Message, r.log)
	}
	exe, _ := os.Readlink("/proc/" + r.agentPID() + "/exe")
	if exe != helper+"/agent/slots/a/armada-agent" || r.agentUIDs() != want || ownerUID(t, exe) != 0 {
		t.Errorf("after the self-update: %s as %s", exe, r.agentUIDs())
	}
	r.wait("agent 2.0.0 to report", func() bool { return r.device().Info.AgentVersion == "2.0.0" })
	r.wait("the supervisor to settle on it", func() bool { st, _ := ReadSlotState(helper); return st != nil && st.Active == slotA })
	cfg, _ := ParseConfig([]byte(fmt.Sprintf(`{"server_url":%q,"state_dir":%q,"run_as":%q,"hardware_key":true,"tpm_device":%q}`, h.ts.URL, r.state, splitUser, tpm.Path)))
	var out []string
	for _, c := range Doctor(t.Context(), cfg, "x") {
		if c.Status == DoctorFail {
			t.Errorf("doctor: %+v", c)
		}
		out = append(out, c.Title+": "+c.Detail)
	}
	if s := strings.Join(out, "\n"); !strings.Contains(s, "The agent runs as "+splitUser) || !strings.Contains(s, "agent 2.0.0 from slot a") {
		t.Errorf("doctor:\n%s", s)
	}
	r.stop()

	if k := r.device().HardwareKey; tpm.Signed() == signed || k == nil || k.PublicKey != bound.PublicKey || k.Refused != nil {
		t.Errorf("hardware key as %s: %d signatures, %+v", splitUser, tpm.Signed()-signed, k)
	}
	if got := ownerUID(t, r.state+"/"+hardwareKeyFile); got != uid {
		t.Errorf("%s belongs to %d", hardwareKeyFile, got)
	}
	signed = tpm.Signed()

	// 3. And back to root, with something planted meanwhile.
	planted := r.state + "/agent/slots/b/armada-agent"
	os.MkdirAll(filepath.Dir(planted), 0o755)
	os.WriteFile(planted, []byte("#!/bin/sh\ntouch "+dir+"/owned\n"), 0o755)
	writeJSONDurable(r.state+"/agent/slots.json", SlotState{Schema: 1, Active: slotB, ActiveVersion: "9"})
	delete(r.cfg, "run_as")
	b, _ := json.Marshal(r.cfg)
	os.WriteFile(dir+"/once.json", b, 0o600)
	if out, err := exec.Command(r.launcher, "-config", dir+"/once.json", "-once").CombinedOutput(); err == nil || !strings.Contains(string(out), "restart it first") {
		t.Errorf("-once took the state over: %v %s", err, out)
	}
	r.start()
	r.wait("the agent to run as root again", func() bool { return r.agentUIDs() == "0 0 0 0" })
	if _, err := os.Stat(helper); !os.IsNotExist(err) {
		t.Errorf("%s is still there", helper)
	}
	if exe, _ = os.Readlink("/proc/" + r.agentPID() + "/exe"); exe != r.state+"/agent/slots/a/armada-agent" {
		t.Errorf("running %s", exe)
	}
	if u := r.release("app", "4.0", []byte("broken")); u.Status != api.UpdateRolledBack || readFile(t, app+"/current") != "app three" {
		t.Fatalf("app 4.0 as root: %s %s", u.Status, u.Message)
	}
	if k := r.device().HardwareKey; tpm.Signed() == signed || k == nil || k.PublicKey != bound.PublicKey || k.Refused != nil {
		t.Errorf("hardware key as root again: %d signatures, %+v", tpm.Signed()-signed, k)
	}
	if _, err := os.Stat(dir + "/owned"); err == nil {
		t.Error("the planted agent ran as root")
	}
}

// evil is a taken-over agent: it can send the supervisor anything, and
// write anything in the state directory.
type evil struct {
	*helperClient
	h     *helper
	cfg   *Config
	root  string // a folder of root's
	state string
	sign  func(pkg, version string, content []byte, sv int64) stageRequest
}

func newEvil(t *testing.T, mod func(*Config)) *evil {
	uid, gid := needRoot(t)
	dir := openTempDir(t)
	e := &evil{root: filepath.Join(dir, "root"), state: filepath.Join(dir, "armada")}
	os.Mkdir(e.root, 0o700)
	root, ci := genKey(t), genKey(t)
	now := time.Now()
	sign := func(typ string, doc any, k []byte) *trust.Envelope {
		env, err := trust.Sign(typ, doc, k)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	rk, ck := trust.KeyFor(root.Public().(edPub)), trust.KeyFor(ci.Public().(edPub))
	rootEnv := sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{rk}, Threshold: 1}, root)
	delEnv := sign(trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: 1, Expires: now.Add(time.Hour),
		Keys: []trust.Delegation{{Key: ck}}}, root)

	f := false
	e.cfg = &Config{ServerURL: "https://fleet.example.com", StateDir: e.state, RunAs: splitUser, AllowReboot: &f,
		RebootCommand:  []string{"touch", e.root + "/rebooted"},
		CommandTimeout: Duration{20 * time.Second},
		LogFiles:       map[string]string{"app": e.root + "/app.log"},
		ManagedConfig:  map[string]ManagedConfigTarget{"app": {Dir: e.root + "/etc"}},
		Packages: map[string]PackageConfig{"app": {
			InstallCommand:  []string{"/bin/sh", "-c", `cp "$ARMADA_ARTIFACT" ` + e.root + `/installed; echo "$ARMADA_PREVIOUS_VERSION" > ` + e.root + "/previous"},
			RollbackCommand: []string{"/bin/sh", "-c", `echo "$ARMADA_PREVIOUS_VERSION" > ` + e.root + "/rolled-back"},
		}},
	}
	if mod != nil {
		mod(e.cfg)
	}
	if err := e.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.DiscardHandler)
	sp, err := startSplit(ctx, e.cfg, "/usr/local/bin/armada-agent", nil, log)
	if err != nil {
		t.Fatal(err)
	}
	e.h = sp.h
	mine, theirs := net.Pipe()
	c := &helperConn{h: sp.h, raw: []byte("{}"), conn: theirs, log: log, running: map[uint64]context.CancelFunc{},
		ops: &localOps{cfg: e.cfg, dir: sp.h.dir, log: log, now: time.Now, sup: &supervision{slot: slotBase, launcher: "/usr/local/bin/armada-agent"}}}
	go c.serve(ctx)
	if e.helperClient, err = newHelperClient(mine); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mine.Close() })
	if err := e.offerTrust(ctx, &trust.Bundle{Roots: []*trust.Envelope{rootEnv}, Delegations: delEnv}, ""); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(e.state+"/downloads", 0o755)
	os.Chown(e.state+"/downloads", uid, gid)
	e.sign = func(pkg, version string, content []byte, sv int64) stageRequest {
		m := trust.Manifest{Type: trust.TypeRelease, Package: pkg, Version: version, SHA256: sha256hex(content), Size: int64(len(content)), SecurityVersion: sv}
		b, _ := json.Marshal(sign(trust.TypeRelease, m, ci))
		name := pkg + "-" + version
		os.WriteFile(filepath.Join(e.state, "downloads", name), content, 0o644)
		return stageRequest{Package: pkg, Version: version, SHA256: m.SHA256, Size: m.Size, Manifest: b, Download: name}
	}
	return e
}

func (e *evil) ask(t *testing.T, op string, req any) error { return e.call(t.Context(), op, req, nil) }

func (e *evil) refuse(t *testing.T, what, op string, req any, why string) {
	t.Helper()
	if err := e.ask(t, op, req); err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("%s: %v, want an error with %q", what, err, why)
	}
}

func TestSplitRefusesReleases(t *testing.T) {
	e := newEvil(t, nil)
	good := e.sign("app", "1", []byte("one"), 0)

	unsigned := good
	unsigned.Manifest = nil
	e.refuse(t, "unsigned", "stage", unsigned, "no signed manifest")
	other := good
	other.SHA256, other.Size = sha256hex([]byte("evil")), 4
	e.refuse(t, "another file's manifest", "stage", other, "refusing to install")
	mine := genKey(t)
	env, _ := trust.Sign(trust.TypeRelease, trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: "1", SHA256: good.SHA256, Size: good.Size}, mine)
	forged := good
	forged.Manifest, _ = json.Marshal(env)
	e.refuse(t, "a key of its own", "stage", forged, "refusing to install")

	// The signed manifest with other contents.
	dl := filepath.Join(e.state, "downloads", good.Download)
	os.WriteFile(dl, []byte("evl"), 0o644)
	e.refuse(t, "changed contents", "stage", good, "isn't the signed release")
	os.Remove(dl)
	if err := syscall.Mkfifo(dl, 0o644); err != nil {
		t.Fatal(err)
	}
	e.refuse(t, "a pipe", "stage", good, "isn't a file")
	os.Remove(dl)
	secret := filepath.Join(e.root, "secret")
	os.WriteFile(secret, []byte("one"), 0o600)
	os.Symlink(secret, dl)
	e.refuse(t, "a link out of the folder", "stage", good, "escapes")
	os.Remove(dl)
	up := good
	up.Download = "../state.json"
	e.refuse(t, "a path", "stage", up, "bad download name")

	hook := func(h, v, prev string) hookRequest {
		return hookRequest{Package: "app", Hook: h, Version: v, PreviousVersion: prev}
	}
	e.refuse(t, "a version never staged", "hook", hook("install", "1", ""), "never verified")
	e.refuse(t, "a package not configured", "hook", hookRequest{Package: "x", Hook: "install", Version: "1"}, "not configured")

	good = e.sign("app", "1", []byte("one"), 1)
	if err := e.ask(t, "stage", good); err != nil {
		t.Fatal(err)
	}
	// The copy can't be changed through the download.
	os.WriteFile(dl, []byte("evil"), 0o644)
	if err := e.ask(t, "hook", hook("install", "1", "0; rm -rf /")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, e.root+"/installed"); got != "one" {
		t.Errorf("installed %q", got)
	}
	if got := readFile(t, e.root+"/previous"); got != "" {
		t.Errorf("a made-up version reached the hook: %q", got)
	}
	e.refuse(t, "an unknown hook", "hook", hook("evil", "1", ""), "unknown hook")

	if err := e.ask(t, "stage", e.sign("app", "2", []byte("two"), 2)); err != nil {
		t.Fatal(err)
	}
	e.refuse(t, "installing an old release", "hook", hook("install", "1", ""), "only the newest")
	e.refuse(t, "staging below the security version", "stage", e.sign("app", "1", []byte("one"), 1), "refusing to install")
	if err := e.ask(t, "hook", hook("rollback", "2", "1")); err != nil || readFile(t, e.root+"/rolled-back") != "1" {
		t.Errorf("rollback: %v", err)
	}

	// Its own updates.
	e.refuse(t, "another package as the agent", "stage-agent", e.sign("app", "3", []byte("three"), 2), "isn't the agent")
	e.refuse(t, "a slot never staged", "activate", activation{Slot: slotA, Version: "9"}, "isn't staged")
	if err := e.ask(t, "stage-agent", e.sign(api.AgentPackage, "2.0.0", []byte("agent"), 0)); err != nil {
		t.Fatal(err)
	}
	e.refuse(t, "another version than staged", "activate", activation{Slot: slotA, Version: "9"}, "isn't staged")
	if _, err := os.Stat(activationPath(e.h.dir)); err == nil {
		t.Error("an activation was written")
	}
	if err := e.ask(t, "activate", activation{Slot: slotA, Version: "2.0.0"}); err != nil {
		t.Error(err)
	}

	// Release trust doesn't start over.
	k := genKey(t)
	re, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{trust.KeyFor(k.Public().(edPub))}, Threshold: 1}, k)
	_ = e.offerTrust(t.Context(), &trust.Bundle{Roots: []*trust.Envelope{re}}, "")
	forged = e.sign("app", "3", []byte("three"), 2)
	env, _ = trust.Sign(trust.TypeRelease, trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: "3", SHA256: forged.SHA256, Size: forged.Size, SecurityVersion: 2}, k)
	forged.Manifest, _ = json.Marshal(env)
	e.refuse(t, "a second release root", "stage", forged, "refusing to install")
}

func TestSplitRefusesTheRest(t *testing.T) {
	e := newEvil(t, nil)
	os.Mkdir(e.root+"/etc", 0o700)
	os.WriteFile(e.root+"/etc/app.conf", []byte("a"), 0o600)
	os.WriteFile(e.root+"/secret", []byte("a"), 0o600)
	e.refuse(t, "exec", "exec", commandRequest{[]string{"touch", e.root + "/exec"}}, "allow_exec")
	e.refuse(t, "reboot", "reboot", none{}, "allow_reboot")
	e.refuse(t, "screenshot", "screenshot", none{}, "allow_screenshots")
	e.refuse(t, "OS updates", "os-update", commandRequest{[]string{"bash"}}, "allow_os_updates")
	e.refuse(t, "a log not listed", "logs", commandRequest{[]string{"file", "name=" + e.root + "/secret"}}, "no log file named")
	if _, err := e.restartService(t.Context(), "--root=/tmp"); err == nil || !strings.Contains(err.Error(), "refusing service name") {
		t.Errorf("an option as a service: %v", err)
	}
	e.refuse(t, "a hardware key", "hardware-key-create", none{}, "hardware_key isn't set")
	e.refuse(t, "something else signed", "hardware-key-sign", hardwareSignRequest{Message: []byte("a certificate")}, "only signs in")
	e.refuse(t, "no key", "hardware-key-sign", hardwareSignRequest{Message: api.SessionInput("d", "c")}, "no hardware key")
	e.refuse(t, "a check that isn't one", "health-check", nameRequest{"../x"}, "no root health check")
	e.refuse(t, "a folder not managed", "apply-files", filesRequest{Item: &api.ConfigItem{Kind: "files", Target: "etc"}}, "no managed_config")
	bad := api.ConfigItem{Kind: "files", Target: "app", Files: []api.ConfigFile{{Name: "../secret", Content: "x"}}}
	e.refuse(t, "a path to write", "apply-files", filesRequest{Item: &bad}, "invalid file name")
	e.refuse(t, "a path to delete", "remove-files", filesRequest{Target: "app", Names: []string{"../secret"}}, "invalid file name")
	e.refuse(t, "a path to hash", "hash-files", filesRequest{Target: "app", Names: []string{"../secret"}}, "invalid file name")
	ok := api.ConfigItem{Kind: "files", Target: "app", Files: []api.ConfigFile{{Name: "app.conf", Content: "b"}}}
	if _, err := e.applyFiles(t.Context(), ok, []string{"../secret"}); err != nil {
		t.Error(err)
	}
	if readFile(t, e.root+"/secret") != "a" || readFile(t, e.root+"/etc/app.conf") != "b" {
		t.Error("the wrong files changed")
	}
	for _, f := range []string{"exec", "rebooted"} {
		if _, err := os.Stat(filepath.Join(e.root, f)); err == nil {
			t.Errorf("%s happened", f)
		}
	}

	// A request from a newer agent: advice for it, and for doctor.
	e.refuse(t, "a request it doesn't know", "teleport", none{}, "install the agent again")
	rec, err := readHelperRecord(e.h.dir)
	if err != nil || !slices.Equal(rec.Unknown, []string{"teleport"}) {
		t.Errorf("record: %+v %v", rec, err)
	}
	var said string
	doctorSplit(e.cfg, func(status, title, detail, fix string) { said += status + " " + detail + fix })
	if !strings.Contains(said, "warn") || !strings.Contains(said, "teleport") || !strings.Contains(said, "Install the agent again") {
		t.Errorf("doctor: %s", said)
	}

	// Rubbish, and too much of it, ends the connection, not the supervisor.
	if err := e.call(t.Context(), "stage", "not an object", nil); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("malformed: %v", err)
	}
	e.wmu.Lock()
	e.conn.Write([]byte{0xff, 0xff, 0xff, 0xff})
	e.wmu.Unlock()
	if err := e.ask(t, "slots", none{}); err == nil {
		t.Error("still answering after a 4 GB message")
	}
}

func TestSplitStopsCommands(t *testing.T) {
	e := newEvil(t, func(c *Config) { c.AllowExec = true })
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	out, _, err := e.exec(ctx, []string{"/bin/sh", "-c", "echo begun; exec sleep 30"})
	if err == nil || !strings.Contains(err.Error(), "timed out") || strings.TrimSpace(out) != "begun" || time.Since(start) > 5*time.Second {
		t.Errorf("%q %v after %s", out, err, time.Since(start))
	}
	// Requests don't wait for one another, up to a limit.
	busy, stop := context.WithCancel(t.Context())
	defer stop()
	for range maxHelperRequests {
		go func() {
			// The probe below may have the last place for a moment.
			for busy.Err() == nil {
				if _, _, err := e.exec(busy, []string{"sleep", "30"}); err == nil || !strings.Contains(err.Error(), "too many") {
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, _, err := e.exec(t.Context(), []string{"true"}); err != nil {
			if !strings.Contains(err.Error(), "too many") {
				t.Error(err)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("no limit on requests")
		}
	}
}

// TestSplitSigningKeyTakenOnce: without a release root, releases are checked
// against the first server key the supervisor was given.
func TestSplitSigningKeyTakenOnce(t *testing.T) {
	e := newEvil(t, nil)
	e.h.trust = loadTrustFile(t.TempDir()) // as if no root had been offered
	k1, k2 := genKey(t), genKey(t)
	b64 := func(k edKey) string { return base64.StdEncoding.EncodeToString(k.Public().(edPub)) }
	if err := e.offerTrust(t.Context(), &trust.Bundle{}, b64(k1)); err != nil {
		t.Fatal(err)
	}
	if err := e.offerTrust(t.Context(), &trust.Bundle{}, b64(k2)); err == nil || !strings.Contains(err.Error(), "signing-key") {
		t.Errorf("second key: %v", err)
	}
	r := e.sign("app", "1", []byte("one"), 0)
	r.Manifest = nil
	sig := func(k edKey) string {
		return base64.StdEncoding.EncodeToString(edSign(k, api.SigningPayload(r.Package, r.Version, r.SHA256)))
	}
	r.Signature = sig(k2)
	e.refuse(t, "the second key", "stage", r, "signature is invalid")
	r.Signature = sig(k1)
	if err := e.ask(t, "stage", r); err != nil {
		t.Error(err)
	}
}

// TestSplitRefusesUnsafeSetups: it never falls back to root.
func TestSplitRefusesUnsafeSetups(t *testing.T) {
	uid, _ := needRoot(t)
	dir := openTempDir(t)
	log := slog.New(slog.DiscardHandler)
	try := func(state, user, why string) {
		t.Helper()
		_, err := startSplit(t.Context(), &Config{StateDir: state, RunAs: user}, "x", nil, log)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s as %s: %v, want %q", state, user, err, why)
		}
	}
	try(dir+"/a", "no-such-user", "useradd")
	os.Mkdir(dir+"/open", 0o755)
	os.Chmod(dir+"/open", 0o777)
	try(dir+"/open/a", splitUser, "can be changed by other users")
	os.Mkdir(dir+"/theirs", 0o755)
	os.Chown(dir+"/theirs", uid, uid)
	try(dir+"/theirs/a", splitUser, "not root")
	os.Symlink("/etc", dir+"/b-helper")
	try(dir+"/b", splitUser, "must be a folder that belongs to root")
	// A second name for a file could be anywhere.
	os.Mkdir(dir+"/c", 0o700)
	os.WriteFile(dir+"/secret", []byte("x"), 0o600)
	os.Link(dir+"/secret", dir+"/c/x")
	try(dir+"/c", splitUser, "hard links")
	if ownerUID(t, dir+"/secret") != 0 {
		t.Error("a file outside the state directory changed hands")
	}
	for _, bad := range []string{"root", "a b", "-x", ""} {
		c := &Config{ServerURL: "https://x", RunAs: bad}
		if err := c.Validate(); (err == nil) != (bad == "") {
			t.Errorf("run_as %q: %v", bad, err)
		}
	}
	if _, err := New(&Config{ServerURL: "https://x", StateDir: dir + "/d", RunAs: splitUser}, log); err == nil || !strings.Contains(err.Error(), "supervisor") {
		t.Errorf("without a supervisor: %v", err)
	}
}

// TestEndSplitKeepsOnlyWhatItChecked: files the agent wrote as its own
// user don't become input to an agent that is root again.
func TestEndSplitKeepsOnlyWhatItChecked(t *testing.T) {
	e := newEvil(t, nil)
	if err := e.ask(t, "stage", e.sign("app", "1", []byte("one"), 0)); err != nil {
		t.Fatal(err)
	}
	st := State{DeviceID: "dev_1", DeviceKey: "key", Epoch: 7,
		Installed: map[string]InstalledPackage{
			"app": {Version: "1", Artifact: "/etc/shadow", PreviousVersion: "$(evil)", PreviousArtifact: "/tmp/evil"},
			"x":   {Version: "9", Artifact: "/tmp/evil"}},
		SelfUpdate:    &PendingSelfUpdate{Version: "9", BackupPath: "/tmp/evil", Starts: 9},
		PendingReboot: &PendingRebootUpdate{Package: "app", Version: "8", Artifact: "/tmp/evil"}}
	b, _ := json.Marshal(st)
	os.WriteFile(e.state+"/state.json", b, 0o600)
	os.Mkdir(e.state+"/actions", 0o700)
	planted, _ := json.Marshal(actionEntry{ID: "act_1", Type: api.ActionExec, Args: []string{"touch", "/tmp/evil"}})
	os.WriteFile(e.state+"/actions/act_1.json", planted, 0o600)
	os.Symlink("/etc", e.state+"/packages")
	os.WriteFile(e.state+"/trust.json", []byte(`{}`), 0o600)
	os.WriteFile(e.root+"/keep", []byte("x"), 0o600)
	os.Symlink(e.root, e.state+"/link")

	log := slog.New(slog.DiscardHandler)
	back := filepath.Join(e.h.dir, "returning")
	if err := EndSplit(e.state, log); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(back); !os.IsNotExist(err) {
		t.Error("the supervisor's folder is still there")
	}
	sf, err := loadState(e.state, log)
	if err != nil {
		t.Fatal(err)
	}
	s := sf.get()
	if s.DeviceKey != "key" || s.Epoch != 7 {
		t.Errorf("identity lost: %+v", s)
	}
	art := e.state + "/packages/app/1"
	if in := s.Installed["app"]; len(s.Installed) != 1 || in.Artifact != art || in.PreviousVersion != "" || in.PreviousArtifact != "" {
		t.Errorf("installed: %+v", s.Installed)
	}
	if readFile(t, art) != "one" || ownerUID(t, e.state) != 0 {
		t.Error("the verified artifact didn't come back")
	}
	if s.PendingReboot != nil || s.SelfUpdate.BackupPath != "" {
		t.Errorf("planted updates: %+v %+v", s.PendingReboot, s.SelfUpdate)
	}
	var a actionEntry
	json.Unmarshal([]byte(readFile(t, e.state+"/actions/act_1.json")), &a)
	if a.Args != nil || a.Result == nil || a.Result.Status != api.ActionUnknown {
		t.Errorf("planted action: %+v", a)
	}
	if tr, _ := loadTrustFile(e.state).get(); !tr.Active() {
		t.Error("release trust was dropped")
	}
	if readFile(t, e.root+"/keep") != "x" {
		t.Error("a link was followed")
	}
	if _, err := os.Lstat(e.state + "/link"); err == nil {
		t.Error("a planted link stayed")
	}
	if err := EndSplit(e.state, log); err != nil { // nothing left to do
		t.Error(err)
	}
}

// TestEndSplitInterrupted stops EndSplit at each of its marks.
func TestEndSplitInterrupted(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	for _, at := range []string{"prepared", "cleared", "half moved"} {
		t.Run(at, func(t *testing.T) {
			e := newEvil(t, nil)
			if err := e.ask(t, "stage", e.sign("app", "1", []byte("one"), 0)); err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(State{DeviceID: "dev_1", DeviceKey: "key", Installed: map[string]InstalledPackage{"app": {Version: "1"}}})
			os.WriteFile(e.state+"/state.json", b, 0o600)
			back := filepath.Join(e.h.dir, "returning")
			os.MkdirAll(back+"/files/actions", 0o700)
			rec, _ := readHelperRecord(e.h.dir)
			if err := keepAgentFiles(e.state, e.h.dir, back+"/files", rec, log); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(back+"/ready", nil, 0o600)
			if at != "prepared" {
				os.RemoveAll(e.state)
				os.Mkdir(e.state, 0o700)
				os.WriteFile(back+"/cleared", nil, 0o600)
			}
			if at == "half moved" {
				os.Rename(back+"/files/state.json", e.state+"/state.json")
				os.Rename(e.h.dir+"/packages", e.state+"/packages")
			}
			if err := EndSplit(e.state, log); err != nil {
				t.Fatal(err)
			}
			sf, err := loadState(e.state, log)
			if err != nil {
				t.Fatal(err)
			}
			if s := sf.get(); s.DeviceKey != "key" || readFile(t, s.Installed["app"].Artifact) != "one" {
				t.Errorf("%+v", s)
			}
		})
	}
}

// TestSplitMoveTree: the state directory can be on another file system.
func TestSplitMoveTree(t *testing.T) {
	needRoot(t)
	from, err := os.MkdirTemp("/dev/shm", "armada-test-")
	if err != nil {
		t.Skip("no /dev/shm")
	}
	defer os.RemoveAll(from)
	to := t.TempDir()
	os.MkdirAll(from+"/packages/app", 0o755)
	os.WriteFile(from+"/packages/app/1", []byte("one"), 0o640)
	os.WriteFile(from+"/f", []byte("two"), 0o600)
	os.MkdirAll(to+"/packages/half", 0o700) // an interrupted copy
	for range 2 {
		for _, n := range []string{"packages", "f", "missing"} {
			if err := moveTree(filepath.Join(from, n), filepath.Join(to, n)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if readFile(t, to+"/packages/app/1")+readFile(t, to+"/f") != "onetwo" {
		t.Error("contents changed")
	}
	if left, _ := os.ReadDir(from); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := os.Stat(to + "/packages/half"); err == nil {
		t.Error("the interrupted copy is still there")
	}
}

// TestSplitAfterInterruptedEnd: run_as comes back before EndSplit could
// finish. What it had set aside must not turn up again later.
func TestSplitAfterInterruptedEnd(t *testing.T) {
	uid, gid := needRoot(t)
	log := slog.New(slog.DiscardHandler)
	for _, at := range []string{"prepared", "cleared"} {
		t.Run(at, func(t *testing.T) {
			e := newEvil(t, nil)
			if err := e.ask(t, "stage", e.sign("app", "1", []byte("one"), 0)); err != nil {
				t.Fatal(err)
			}
			save := func(epoch int64) {
				b, _ := json.Marshal(State{DeviceID: "dev_1", DeviceKey: "key", Epoch: epoch, Installed: map[string]InstalledPackage{"app": {Version: "1"}}})
				os.WriteFile(e.state+"/state.json", b, 0o600)
				os.Chown(e.state+"/state.json", uid, gid)
			}
			save(7)
			back := filepath.Join(e.h.dir, "returning")
			os.MkdirAll(back+"/files/actions", 0o700)
			rec, _ := readHelperRecord(e.h.dir)
			if err := keepAgentFiles(e.state, e.h.dir, back+"/files", rec, log); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(back+"/ready", nil, 0o600)
			if at == "cleared" {
				os.RemoveAll(e.state)
				os.Mkdir(e.state, 0o700)
				os.WriteFile(back+"/cleared", nil, 0o600)
			}

			sp, err := startSplit(t.Context(), e.cfg, "x", nil, log)
			if err != nil {
				t.Fatal(err)
			}
			b := readFile(t, e.state+"/state.json")
			var st State
			if json.Unmarshal([]byte(b), &st); st.DeviceKey != "key" || st.Epoch != 7 || ownerUID(t, e.state+"/state.json") != uid {
				t.Errorf("identity lost: %s", b)
			}
			if art := sp.h.staged("app", "1"); art == "" || readFile(t, art) != "one" {
				t.Errorf("artifact lost: %q", art)
			}
			save(900) // much later
			if err := EndSplit(e.state, log); err != nil {
				t.Fatal(err)
			}
			sf, err := loadState(e.state, log)
			if err != nil {
				t.Fatal(err)
			}
			if got := sf.get().Epoch; got != 900 {
				t.Errorf("an old state came back: epoch %d", got)
			}
		})
	}
}
