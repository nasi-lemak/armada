// Package platformtest installs the agent on the machine it runs on, the
// way a customer would, and checks it enrolls, restarts and updates itself.
//
//	ARMADA_PLATFORM_TEST=install go test -v -run TestPlatform ./internal/platformtest
//
// "install" uses the real installer and service manager: install.sh with
// systemd on Linux and launchd on macOS, install.ps1 and the Windows
// service on Windows. It needs root/Administrator (sudo without a password
// on Linux and macOS) and changes the machine, so it is meant for
// throwaway CI machines (.github/workflows/platforms.yml).
//
// "direct" runs the agent as a plain process instead, to check the test
// itself anywhere (not Windows, where it needs the service).
//
// ARMADA_PLATFORM_PROFILE=hardened (Linux, install mode) installs the agent
// with the hardened systemd profile and checks the sandbox holds: the agent
// can write its state directory but not the rest of the system.
//
// ARMADA_PLATFORM_AGENT_USER=<name> (Linux, install mode) installs the agent
// to run as that user, checks it does, through a self-update and a rollback,
// and at the end has it run as root again.
//
// ARMADA_PLATFORM_LEGACY_REF=<git commit> builds the first agent (1.0.0)
// from that commit instead, to check that an agent from before the
// supervisor (P0-5) updates into it without re-enrolling.
package platformtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const adminToken = "platform-test-admin-token"

type env struct {
	t      *testing.T
	url    string
	mode   string
	dir    string
	logs   *bytes.Buffer // server log
	device string
	hwkey  string // the public key the device is bound to
}

func TestPlatform(t *testing.T) {
	mode := os.Getenv("ARMADA_PLATFORM_TEST")
	switch mode {
	case "install", "direct":
	case "":
		t.Skip("set ARMADA_PLATFORM_TEST=install (changes this machine) or direct")
	default:
		t.Fatalf("ARMADA_PLATFORM_TEST=%s: use install or direct", mode)
	}
	if mode == "direct" && runtime.GOOS == "windows" {
		t.Skip("direct mode can't self-update on Windows; use install")
	}
	e := &env{t: t, mode: mode, dir: t.TempDir(), logs: &bytes.Buffer{}}
	if e.hardened() && os.Getenv("ARMADA_PLATFORM_LEGACY_REF") != "" {
		// Before the supervisor, an agent replaced its own binary in
		// /usr/local/bin, which the sandbox doesn't allow.
		t.Skip("the hardened profile needs an agent with the supervisor; not tested with a legacy agent")
	}
	server := e.build("armada-server", "")
	legacy := os.Getenv("ARMADA_PLATFORM_LEGACY_REF")
	var v1 string
	if legacy != "" {
		v1 = e.buildLegacy(legacy, "1.0.0")
	} else {
		v1 = e.build("armada-agent", "1.0.0")
	}
	v2 := e.build("armada-agent", "1.0.1")
	e.startServer(server)

	e.upload(v1, "1.0.0")
	var tok struct{ Token string }
	e.call("POST", "/api/v1/tokens", map[string]any{"labels": map[string]string{"test": "platform"}}, &tok, 201)

	// 1. Install and enroll.
	start := time.Now()
	stop := e.install(v1, tok.Token)
	defer stop()
	e.waitFor("the device to enroll and check in with 1.0.0", func() bool {
		var devs []map[string]any
		e.call("GET", "/api/v1/devices", nil, &devs, 200)
		for _, d := range devs {
			if pk, _ := d["packages"].(map[string]any); pk["armada-agent"] == "1.0.0" && d["status"] == "online" {
				e.device = d["id"].(string)
				return true
			}
		}
		return false
	})
	t.Logf("enrolled %s in %s", e.device, time.Since(start).Round(time.Second))
	if runtime.GOOS == "windows" && legacy == "" {
		e.checkWindowsHealth()
	}
	pid := e.servicePID()
	if e.hardened() {
		e.checkSandbox(pid)
	}
	if e.agentUser() != "" {
		e.checkAgentUser(pid, "1.0.0")
	}

	if e.hardwareKey() {
		e.checkHardwareKey(v1)
	}

	// 2. Restart it from the dashboard.
	var act struct{ ID string }
	e.call("POST", "/api/v1/devices/"+e.device+"/actions", map[string]any{"type": "restart-agent"}, &act, 201)
	restarted := time.Now()
	e.waitFor("the restart to finish and the agent to check in again", func() bool {
		var acts []map[string]any
		e.call("GET", "/api/v1/devices/"+e.device+"/actions", nil, &acts, 200)
		done := false
		for _, a := range acts {
			done = done || (a["id"] == act.ID && a["status"] == "succeeded")
		}
		return done && e.seenSince(restarted.Add(time.Second))
	})
	switch {
	case pid == "":
	case legacy != "" && runtime.GOOS == "windows":
		// Before the supervisor the agent exited and the service's recovery
		// settings started it again.
		e.waitFor("the service manager to start the agent again", func() bool { p := e.servicePID(); return p != "" && p != pid })
	default:
		// The service process is the supervisor (or, before it, the agent
		// re-executed itself in place): the service manager sees no restart.
		if p := e.servicePID(); p != pid {
			t.Errorf("service process changed from %s to %q; the agent should restart in place", pid, p)
		}
	}
	t.Logf("restarted (process %s -> %s)", pid, e.servicePID())

	// 3. Update itself.
	rel := e.upload(v2, "1.0.1")
	e.call("POST", "/api/v1/deployments", map[string]any{"name": "agent 1.0.1", "release_id": rel,
		"selector": map[string]any{"device_ids": []string{e.device}}, "strategy": map[string]any{"stages": []int{100}}}, nil, 201)
	e.waitFor("the agent to update itself to 1.0.1", func() bool {
		d := e.getDevice()
		pk, _ := d["packages"].(map[string]any)
		return pk["armada-agent"] == "1.0.1" && d["status"] == "online"
	})
	if bin := installedBinary(); e.mode == "install" && bin != "" && legacy == "" {
		// Self-updates run from a slot; the installed binary (the
		// supervisor) is replaced only by installing again. (A legacy agent
		// replaced it in place, so it is 1.0.1 after the migration.)
		out, err := exec.Command(bin, "-version").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "1.0.0") {
			t.Errorf("%s -version after the update: %s %v (the installed binary should be unchanged)", bin, out, err)
		}
	}
	t.Log("updated to 1.0.1")
	if e.agentUser() != "" {
		e.checkAgentUser(e.servicePID(), "1.0.1")
	}

	// 4. A release that crashes on start: the supervisor goes back to 1.0.1
	// and the device reports the rollback.
	broken := e.build("brokenagent", "1.0.2")
	rel = e.upload(broken, "1.0.2")
	var dep struct{ ID string }
	e.call("POST", "/api/v1/deployments", map[string]any{"name": "agent 1.0.2", "release_id": rel,
		"selector": map[string]any{"device_ids": []string{e.device}}, "strategy": map[string]any{"stages": []int{100}}}, &dep, 201)
	e.waitFor("the broken update to be rolled back", func() bool {
		var det struct {
			Updates []struct{ Status, Message string }
		}
		e.call("GET", "/api/v1/deployments/"+dep.ID, nil, &det, 200)
		for _, u := range det.Updates {
			if u.Status == "rolled_back" {
				t.Logf("rolled back: %s", u.Message)
				return true
			}
		}
		return false
	})
	rolledBack := time.Now()
	e.waitFor("the agent to keep running 1.0.1", func() bool {
		d := e.getDevice()
		pk, _ := d["packages"].(map[string]any)
		return pk["armada-agent"] == "1.0.1" && e.seenSince(rolledBack)
	})
	if e.agentUser() != "" {
		e.checkAgentUser(e.servicePID(), "1.0.1")
		e.backToRoot()
	}
	if e.hardwareKey() {
		if k := e.boundKey(); k != e.hwkey {
			t.Errorf("the device was bound to %s, and after the updates to %s", e.hwkey, k)
		}
		e.checkHardwareKeyDoctor()
	}
	if e.mode == "install" {
		e.uninstall()
	}
}

// checkWindowsHealth waits for the service (LocalSystem) to report the
// Windows checks: the PowerShell probe ran and its output was read.
func (e *env) checkWindowsHealth() {
	wantChecks := []string{"defender", "eventlog disk", "eventlog shutdown", "eventlog crash", "eventlog hardware", `certificates LocalMachine\My`}
	var health []any
	defer func() {
		for _, h := range health {
			c, _ := h.(map[string]any)
			e.t.Logf("health %-32v %-8v %v", c["name"], c["status"], c["message"])
		}
		if health == nil {
			e.t.Log("no checks reported")
		}
	}()
	e.waitFor("the Windows checks (BitLocker, Defender, event log, certificate store)", func() bool {
		health, _ = e.getDevice()["checks"].([]any)
		have := map[string]bool{}
		for _, h := range health {
			c, _ := h.(map[string]any)
			n, _ := c["name"].(string)
			have[n] = true
			if n == "windows" {
				e.t.Fatalf("the Windows checks failed in the service: %v", c["message"])
			}
		}
		for _, n := range wantChecks {
			if !have[n] {
				return false
			}
		}
		return true
	})
}

// ---- building and the server ----

func (e *env) build(cmd, version string) string {
	name := cmd
	if version != "" {
		name += "-" + version
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	out := filepath.Join(e.dir, name)
	ld := "-X main.version=" + version
	if version != "" {
		ld += " -X github.com/nasi-lemak/armada/internal/agent.Version=" + version
	}
	src := "../../cmd/" + cmd
	if cmd == "brokenagent" {
		src = "./testdata/brokenagent"
	}
	c := exec.Command("go", "build", "-ldflags", ld, "-o", out, src)
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		e.t.Fatalf("build %s: %v\n%s", cmd, err, b)
	}
	return out
}

// buildLegacy builds the agent from an older commit.
func (e *env) buildLegacy(ref, version string) string {
	src := filepath.Join(e.dir, "legacy-src")
	if out, err := exec.Command("git", "worktree", "add", "--detach", src, ref).CombinedOutput(); err != nil {
		e.t.Fatalf("git worktree add %s: %v\n%s", ref, err, out)
	}
	e.t.Cleanup(func() { exec.Command("git", "worktree", "remove", "--force", src).Run() })
	name := "armada-agent-legacy-" + version
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	out := filepath.Join(e.dir, name)
	c := exec.Command("go", "build", "-ldflags", "-X github.com/nasi-lemak/armada/internal/agent.Version="+version, "-o", out, "./cmd/armada-agent")
	c.Dir = src
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		e.t.Fatalf("build legacy agent at %s: %v\n%s", ref, err, b)
	}
	return out
}

func (e *env) startServer(bin string, args ...string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	e.url = "http://" + addr
	cmd := exec.Command(bin, append([]string{"-data-dir", filepath.Join(e.dir, "data"), "-admin-token", adminToken, "-listen", addr,
		"-public-url", e.url, "-heartbeat-interval", "3s", "-engine-interval", "1s", "-rollout-approval", "off"}, args...)...)
	cmd.Stdout, cmd.Stderr = e.logs, e.logs
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if e.t.Failed() {
			e.t.Logf("server log:\n%s", e.logs)
		}
	})
	for i := 0; i < 100; i++ {
		if res, err := http.Get(e.url + "/healthz"); err == nil {
			res.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("server did not start:\n%s", e.logs)
}

func (e *env) call(method, path string, in, out any, want int) {
	e.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, body)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if want != 0 && res.StatusCode != want {
		e.t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, b)
	}
	if out != nil {
		json.Unmarshal(b, out)
	}
}

// upload adds an agent release for this platform and returns its ID.
func (e *env) upload(bin, version string) string {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"package": "armada-agent", "version": version, "os": runtime.GOOS, "arch": runtime.GOARCH} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", filepath.Base(bin))
	f, err := os.Open(bin)
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(fw, f)
	f.Close()
	mw.Close()
	req, _ := http.NewRequest("POST", e.url+"/api/v1/releases", &buf)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct{ Release struct{ ID string } }
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 201 || json.Unmarshal(b, &out) != nil {
		e.t.Fatalf("upload agent %s: %d %s", version, res.StatusCode, b)
	}
	return out.Release.ID
}

// getDevice returns the device (GET /devices/{id} wraps it with its
// updates, actions and events).
func (e *env) getDevice() map[string]any {
	var out struct{ Device map[string]any }
	e.call("GET", "/api/v1/devices/"+e.device, nil, &out, 200)
	if out.Device == nil {
		e.t.Fatal("no device in GET /api/v1/devices/" + e.device)
	}
	return out.Device
}

func (e *env) seenSince(t time.Time) bool {
	d := e.getDevice()
	seen, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(d["last_seen_at"]))
	return seen.After(t)
}

func (e *env) waitFor(what string, ok func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(time.Second)
	}
	e.t.Logf("agent log:\n%s", agentLog(e))
	e.t.Fatalf("timed out waiting for %s", what)
}

// ---- installing ----

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// sudo runs a command as root (directly when already root).
func sudo(t *testing.T, args ...string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		return run(t, args[0], args[1:]...)
	}
	return run(t, "sudo", append([]string{"-n"}, args...)...)
}

// install installs the agent and returns a function that stops it.
func (e *env) install(bin, token string) func() {
	t := e.t
	if e.mode == "direct" {
		exe := filepath.Join(e.dir, "agent", filepath.Base(bin))
		os.MkdirAll(filepath.Dir(exe), 0o755)
		b, _ := os.ReadFile(bin)
		os.WriteFile(exe, b, 0o755)
		log := filepath.Join(e.dir, "agent.log")
		cmd := exec.Command(exe, "-server", e.url, "-token", token, "-state-dir", filepath.Join(e.dir, "agent-state"), "-config", "", "-log-file", log)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return func() { cmd.Process.Kill(); cmd.Wait() }
	}
	// Pin the version and checksum, as an installer from armadactl does,
	// so the installers' pinned path runs on each platform too.
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(b))
	hwkey := ""
	if e.hardwareKey() {
		hwkey = "1"
	}
	switch runtime.GOOS {
	case "windows":
		script := fmt.Sprintf("$env:ARMADA_SERVER_URL='%s'; $env:ARMADA_ENROLLMENT_TOKEN='%s'; $env:ARMADA_AGENT_VERSION='1.0.0'; $env:ARMADA_AGENT_SHA256='%s'; $env:ARMADA_HARDWARE_KEY='%s'; irm %s/install.ps1 | iex", e.url, token, sum, hwkey, e.url)
		out := run(t, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script)
		t.Log(out)
		if !strings.Contains(out, "against the pinned SHA-256") {
			t.Fatal("install.ps1 didn't check the pinned checksum")
		}
	default:
		sh := fmt.Sprintf("curl -fsSL %s/install.sh | env ARMADA_SERVER_URL=%s ARMADA_ENROLLMENT_TOKEN=%s ARMADA_AGENT_VERSION=1.0.0 ARMADA_AGENT_SHA256=%s ARMADA_AGENT_PROFILE=%s ARMADA_AGENT_USER=%s ARMADA_HARDWARE_KEY=%s sh",
			e.url, e.url, token, sum, map[bool]string{true: "hardened", false: "full"}[e.hardened()], e.agentUser(), hwkey)
		out := sudo(t, "sh", "-c", sh)
		t.Log(out)
		if !strings.Contains(out, "against the pinned SHA-256") {
			t.Fatal("install.sh didn't check the pinned checksum")
		}
	}
	return func() {}
}

// hardened reports whether the agent is installed with the hardened profile.
func (e *env) hardened() bool {
	p := os.Getenv("ARMADA_PLATFORM_PROFILE")
	if p != "" && p != "hardened" && p != "full" {
		e.t.Fatalf("ARMADA_PLATFORM_PROFILE=%s: use hardened or full", p)
	}
	return p == "hardened" && e.mode == "install" && runtime.GOOS == "linux"
}

// agentUser is the user the agent is installed to run as ("" for root).
func (e *env) agentUser() string {
	if e.mode != "install" || runtime.GOOS != "linux" {
		return ""
	}
	return os.Getenv("ARMADA_PLATFORM_AGENT_USER")
}

// agentProcess is the supervisor's child, which may have changed since.
func (e *env) agentProcess(supervisor string) (pid, user, exe string) {
	pid = strings.TrimSpace(run(e.t, "ps", "--ppid", supervisor, "-o", "pid="))
	if pid == "" || strings.Contains(pid, "\n") {
		e.t.Fatalf("the supervisor (%s) has child processes %q, want one", supervisor, pid)
	}
	user = strings.TrimSpace(run(e.t, "stat", "-c", "%U", "/proc/"+pid))
	exe = strings.TrimSpace(sudo(e.t, "readlink", "/proc/"+pid+"/exe"))
	return pid, user, exe
}

// checkAgentUser checks the agent runs as its own user and can't reach
// what the supervisor keeps from it.
func (e *env) checkAgentUser(supervisor, version string) {
	t := e.t
	pid, user, exe := e.agentProcess(supervisor)
	if user != e.agentUser() {
		t.Fatalf("the agent (process %s) runs as %s, want %s", pid, user, e.agentUser())
	}
	if u := strings.TrimSpace(run(t, "stat", "-c", "%U", "/proc/"+supervisor)); u != "root" {
		t.Errorf("the supervisor runs as %s", u)
	}
	if st := sudo(t, "cat", "/proc/"+pid+"/status"); !regexp.MustCompile(`CapPrm:\s+0+\n`).MatchString(st) || !regexp.MustCompile(`CapAmb:\s+0+\n`).MatchString(st) {
		t.Errorf("the agent's process has capabilities:\n%s", st)
	}
	const helper = "/var/lib/armada-helper"
	if got := strings.Contains(exe, helper+"/agent/slots/"); got != (version != "1.0.0") {
		t.Errorf("agent %s runs from %s", version, exe)
	}
	as := func(script string) error {
		return exec.Command("sudo", "-n", "-u", e.agentUser(), "sh", "-c", script).Run()
	}
	if err := as("touch /var/lib/armada/.probe && rm /var/lib/armada/.probe"); err != nil {
		t.Errorf("the agent's user can't write its state directory: %v", err)
	}
	for _, s := range []string{"touch " + helper + "/.probe", "mv " + helper + " " + helper + "2", "cat " + helper + "/helper.json",
		"cat " + helper + "/agent/slots.json", "cat /etc/armada/agent.json", "echo >> " + exe, "echo >> " + installedBinary()} {
		if as(s) == nil {
			t.Errorf("the agent's user could do: %s", s)
		}
	}
	out, _ := exec.Command("sudo", "-n", installedBinary(), "doctor").CombinedOutput()
	if !strings.Contains(string(out), "The agent runs as "+user) || strings.Contains(string(out), "doesn't let the supervisor") {
		t.Errorf("armada-agent doctor doesn't report the agent's user:\n%s", out)
	}
	t.Logf("agent %s runs as %s from %s", version, user, exe)
}

// backToRoot takes run_as out of the config, as an operator would.
func (e *env) backToRoot() {
	t := e.t
	sudo(t, "sed", "-i", `/"run_as"/d`, "/etc/armada/agent.json")
	at := time.Now()
	sudo(t, "systemctl", "restart", "armada-agent")
	e.waitFor("the agent to check in as root, still 1.0.1", func() bool {
		d := e.getDevice()
		pk, _ := d["packages"].(map[string]any)
		return pk["armada-agent"] == "1.0.1" && d["status"] == "online" && e.seenSince(at.Add(time.Second))
	})
	if _, user, exe := e.agentProcess(e.servicePID()); user != "root" || !strings.HasPrefix(exe, "/var/lib/armada/agent/slots/") {
		t.Errorf("without run_as the agent runs as %s from %s", user, exe)
	}
	if exec.Command("sudo", "-n", "test", "-e", "/var/lib/armada-helper/helper.json").Run() == nil {
		t.Error("the supervisor's record is still there")
	}
	t.Log("back to an agent that runs as root")
}

// checkSandbox checks the running agent is in the hardened sandbox and it
// holds: inside the agent's mount namespace the state directory is
// writable and the rest of the system isn't.
func (e *env) checkSandbox(pid string) {
	t := e.t
	if v := strings.TrimSpace(run(t, "systemctl", "show", "-p", "ProtectSystem", "--value", "armada-agent")); v != "strict" {
		t.Fatalf("ProtectSystem=%s; the hardened profile wasn't applied", v)
	}
	if st := sudo(t, "cat", "/proc/"+pid+"/status"); !regexp.MustCompile(`NoNewPrivs:\s+1`).MatchString(st) {
		t.Errorf("the agent runs without NoNewPrivs:\n%s", st)
	}
	inside := func(script string) error {
		return exec.Command("sudo", "-n", "nsenter", "-t", pid, "-m", "sh", "-c", script).Run()
	}
	if err := inside("touch /var/lib/armada/.sandbox-probe && rm /var/lib/armada/.sandbox-probe"); err != nil {
		t.Errorf("the agent can't write its state directory in the sandbox: %v", err)
	}
	for _, path := range []string{"/usr/local/bin/.sandbox-probe", "/etc/.sandbox-probe", "/root/.sandbox-probe"} {
		if err := inside("touch " + path); err == nil {
			sudo(t, "rm", "-f", path)
			t.Errorf("the sandbox let the agent write %s", path)
		}
	}
	out, _ := exec.Command("sudo", "-n", installedBinary(), "doctor").CombinedOutput()
	if !strings.Contains(string(out), "Sandboxed (ProtectSystem=strict)") {
		t.Errorf("armada-agent doctor doesn't report the sandbox:\n%s", out)
	}
	t.Log("sandbox checked: state directory writable, /usr/local/bin, /etc and /root not")
}

// hardwareKey reports whether the agent is installed to use the machine's TPM.
func (e *env) hardwareKey() bool {
	return os.Getenv("ARMADA_PLATFORM_HARDWARE_KEY") == "1" && e.mode == "install"
}

// boundKey is the hardware key the server has bound the device to.
func (e *env) boundKey() string {
	k, _ := e.getDevice()["hardware_key"].(map[string]any)
	if k == nil {
		return ""
	}
	if k["kind"] != "tpm" {
		e.t.Fatalf("hardware key: %v", k)
	}
	e.t.Logf("hardware key: held by TPM %v, last proved %v", k["detail"], k["proved_at"])
	s, _ := k["public_key"].(string)
	return s
}

func (e *env) checkHardwareKeyDoctor() {
	var out []byte
	if runtime.GOOS == "windows" {
		out, _ = exec.Command(installedBinary(), "-config", filepath.Join(os.Getenv("ProgramData"), "Armada", "agent.json"), "doctor").CombinedOutput()
	} else {
		out, _ = exec.Command("sudo", "-n", installedBinary(), "doctor").CombinedOutput()
	}
	if !strings.Contains(string(out), "Bound to a key in the TPM") {
		e.t.Errorf("armada-agent doctor doesn't report the hardware key:\n%s", out)
	}
}

// checkHardwareKey checks the installed service bound the device to a key in
// the TPM, and that a copy of its state gets nowhere without that TPM.
func (e *env) checkHardwareKey(bin string) {
	t := e.t
	e.waitFor("the device to be bound to its TPM", func() bool { return e.boundKey() != "" })
	e.hwkey = e.boundKey()
	e.checkHardwareKeyDoctor()

	state, dir := "/var/lib/armada", filepath.Join(e.dir, "copied")
	if runtime.GOOS == "windows" {
		state = filepath.Join(os.Getenv("ProgramData"), "Armada", "state")
		if err := os.CopyFS(dir, os.DirFS(state)); err != nil {
			t.Fatal(err)
		}
	} else {
		sudo(t, "cp", "-r", state, dir)
		sudo(t, "chown", "-R", fmt.Sprint(os.Getuid()), dir)
	}
	conf := filepath.Join(e.dir, "copied.json")
	b, _ := json.Marshal(map[string]any{"server_url": e.url, "state_dir": dir, "hardware_key": true, "tpm_device": filepath.Join(e.dir, "no-tpm")})
	if err := os.WriteFile(conf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-config", conf, "-once").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "hardware key") {
		t.Errorf("a copy of the agent's state checked in without the TPM: %v\n%s", err, out)
	}
	t.Log("bound to the TPM; a copy of the agent's state was refused")
}

func (e *env) uninstall() {
	t := e.t
	switch runtime.GOOS {
	case "windows":
		t.Log(run(t, installedBinary(), "-uninstall-service"))
		if out, _ := exec.Command("sc.exe", "query", "armada-agent").CombinedOutput(); !strings.Contains(string(out), "1060") {
			t.Errorf("the service is still there after -uninstall-service:\n%s", out)
		}
	case "darwin":
		sudo(t, "launchctl", "bootout", "system/com.armada.agent")
		sudo(t, "rm", "-f", "/Library/LaunchDaemons/com.armada.agent.plist")
	default:
		sudo(t, "systemctl", "disable", "--now", "armada-agent")
	}
	t.Log("uninstalled")
}

func installedBinary() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramFiles"), "Armada", "armada-agent.exe")
	default:
		return "/usr/local/bin/armada-agent"
	}
}

// servicePID returns the agent service's process ID ("" in direct mode or
// when it isn't running).
func (e *env) servicePID() string {
	if e.mode != "install" {
		return ""
	}
	var out []byte
	switch runtime.GOOS {
	case "windows":
		out, _ = exec.Command("sc.exe", "queryex", "armada-agent").CombinedOutput()
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "PID" {
				if p := strings.TrimSpace(v); p != "0" {
					return p
				}
			}
		}
	case "darwin":
		out, _ = exec.Command("sudo", "-n", "launchctl", "print", "system/com.armada.agent").CombinedOutput()
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), " = "); ok && k == "pid" {
				return strings.TrimSpace(v)
			}
		}
	default:
		out, _ = exec.Command("systemctl", "show", "-p", "MainPID", "--value", "armada-agent").CombinedOutput()
		if p := strings.TrimSpace(string(out)); p != "0" {
			return p
		}
	}
	return ""
}

func agentLog(e *env) string {
	var out []byte
	switch {
	case e.mode == "android":
		out, _ = exec.Command("adb", "logcat", "-d", "-v", "time", "-t", "300", "-s",
			"ArmadaAgent:V", "ArmadaUpdater:V", "ArmadaKey:V", "AndroidRuntime:E", "PackageInstaller:V", "DevicePolicyManager:V").CombinedOutput()
	case e.mode == "direct":
		out, _ = os.ReadFile(filepath.Join(e.dir, "agent.log"))
	case runtime.GOOS == "windows":
		out, _ = os.ReadFile(filepath.Join(os.Getenv("ProgramData"), "Armada", "agent.log"))
	case runtime.GOOS == "darwin":
		out, _ = exec.Command("sudo", "-n", "cat", "/var/log/armada-agent.log", "/var/log/armada-agent.stderr.log").CombinedOutput()
	default:
		out, _ = exec.Command("sudo", "-n", "journalctl", "-u", "armada-agent", "--no-pager", "-n", "200").CombinedOutput()
	}
	return string(out)
}
