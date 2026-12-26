//go:build !windows

// Package chaostest runs a small fleet through failures: a real server
// process and real agent processes, killed without warning (SIGKILL), with a
// network between them that drops, delays, repeats, cuts off and answers for
// the server. When it stops, everything must settle, and what the server
// says must be what happened on the devices.
//
// The faults come from a seed, which the test prints. The timing of
// processes isn't repeatable, so a seed gives the same faults in the same
// order for each device, not the same run to the microsecond.
//
//	ARMADA_CHAOS_SEED=7 ARMADA_CHAOS_TIME=60s go test -run TestFleetSurvivesChaos -v ./internal/chaostest
package chaostest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

const adminToken = "chaos-admin-token"

// TestMain also plays the server and the agents, each a process of its own.
func TestMain(m *testing.M) {
	switch os.Getenv("ARMADA_CHAOS_ROLE") {
	case "server":
		serverMain()
	case "agent":
		agentMain()
	}
	os.Exit(m.Run())
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "chaos:", err)
	os.Exit(1)
}

func serverMain() {
	cfg := server.DefaultConfig()
	cfg.DataDir = os.Getenv("ARMADA_CHAOS_DIR")
	cfg.AdminTokens = []string{adminToken}
	cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	// Everything that takes minutes in production takes seconds.
	cfg.HeartbeatInterval, cfg.EngineInterval = time.Second, 500*time.Millisecond
	cfg.ActionLease, cfg.PushHold = 2*time.Second, 5*time.Second
	cfg.RolloutApproval = ""
	srv, err := server.New(cfg)
	if err != nil {
		fatal(err)
	}
	l, err := net.Listen("tcp", os.Getenv("ARMADA_CHAOS_LISTEN"))
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)
	go http.Serve(l, srv.Handler())
	<-ctx.Done()
	srv.Close()
	os.Exit(0)
}

func agentMain() {
	raw, err := os.ReadFile(os.Getenv("ARMADA_CHAOS_CONFIG"))
	if err != nil {
		fatal(err)
	}
	cfg, err := agent.ParseConfig(raw)
	if err != nil {
		fatal(err)
	}
	a, err := agent.New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		fatal(err)
	}
	os.Exit(0)
}

// proc is a process that is killed and started again.
type proc struct {
	env []string
	log *os.File
	cmd *exec.Cmd
	end chan struct{} // closed when it has ended
}

func (p *proc) start() error {
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), p.env...)
	c.Stdout, c.Stderr = p.log, p.log
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		return err
	}
	end := make(chan struct{})
	go func() { c.Wait(); close(end) }()
	p.cmd, p.end = c, end
	return nil
}

// kill ends the process and its children at once, as a power cut would
// (what they had written stays: that is the kernel's; see the failpoint
// tests in internal/agent for what is lost before a sync).
func (p *proc) kill() {
	syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	<-p.end
}

func (p *proc) running() bool {
	select {
	case <-p.end:
		return false
	default:
		return true
	}
}

// device is one device: its agent, its folder and its line to the server.
type device struct {
	proc
	name, dir string
	line      *line
	starts    int
}

type rig struct {
	t       *testing.T
	dir     string
	addr    string
	server  proc
	devices []*device
}

func (r *rig) logTail(p string, n int) string {
	b, _ := os.ReadFile(p)
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.Join(l[max(0, len(l)-n):], "\n")
}

func (r *rig) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+r.addr+path, body)
	return r.send(req, out)
}

func (r *rig) send(req *http.Request, out any) error {
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, b)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// must is for the calm parts, when nothing may fail.
func (r *rig) must(method, path string, in, out any) {
	r.t.Helper()
	if err := r.call(method, path, in, out); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) startServer() {
	r.t.Helper()
	if err := r.server.start(); err != nil {
		r.t.Fatal(err)
	}
	for range 200 {
		if resp, err := http.Get("http://" + r.addr + "/healthz"); err == nil {
			resp.Body.Close()
			return
		}
		if !r.server.running() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatalf("the server didn't start:\n%s", r.logTail(r.server.log.Name(), 30))
}

func (r *rig) release(version string) string {
	r.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("package", "app")
	mw.WriteField("version", version)
	fw, _ := mw.CreateFormFile("file", "app")
	fw.Write(bytes.Repeat([]byte("app "+version+"\n"), 20000))
	mw.Close()
	req, _ := http.NewRequest("POST", "http://"+r.addr+"/api/v1/releases", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	var out struct{ Release api.Release }
	if err := r.send(req, &out); err != nil {
		r.t.Fatal(err)
	}
	return out.Release.ID
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

func newRig(t *testing.T, n int, seed uint64) *rig {
	r := &rig{t: t, dir: t.TempDir()}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = l.Addr().String()
	l.Close()
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(r.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	r.server = proc{log: open("server.log"), env: []string{"ARMADA_CHAOS_ROLE=server", "ARMADA_CHAOS_LISTEN=" + r.addr, "ARMADA_CHAOS_DIR=" + filepath.Join(r.dir, "data")}}
	r.startServer()
	t.Cleanup(func() { r.server.kill() })
	for i := range n {
		var tok api.EnrollmentToken
		r.must("POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &tok)
		d := &device{name: fmt.Sprintf("dev-%02d", i), line: newLine(t, r.addr, rand.New(rand.NewPCG(seed, uint64(i))))}
		d.dir = filepath.Join(r.dir, d.name)
		os.MkdirAll(d.dir, 0o755)
		sh := func(s string) []string { return []string{"/bin/sh", "-c", s} }
		cfg := map[string]any{"server_url": "http://" + d.line.addr, "enrollment_token": tok.Token, "name": d.name, "state_dir": d.dir + "/state",
			"allow_exec": true, "health": map[string]any{"disabled": true}, "software_inventory": false,
			"packages": map[string]any{"app": map[string]any{
				// Slow enough to be killed in the middle.
				"install_command":  sh(`echo "$ARMADA_VERSION" >> ` + d.dir + `/installs; sleep 0.3; printf %s "$ARMADA_VERSION" > ` + d.dir + `/v.tmp && mv ` + d.dir + `/v.tmp ` + d.dir + `/version`),
				"rollback_command": sh(`printf %s "$ARMADA_PREVIOUS_VERSION" > ` + d.dir + `/v.tmp && mv ` + d.dir + `/v.tmp ` + d.dir + `/version`),
				"version_command":  sh(`cat ` + d.dir + `/version 2>/dev/null || true`),
				"health_command":   sh(`! grep -q bad ` + d.dir + `/version`),
				"health_retries":   1,
			}}}
		b, _ := json.Marshal(cfg)
		conf := filepath.Join(d.dir, "agent.json")
		os.WriteFile(conf, b, 0o600)
		d.proc = proc{log: open(d.name + ".log"), env: []string{"ARMADA_CHAOS_ROLE=agent", "ARMADA_CHAOS_CONFIG=" + conf}}
		r.devices = append(r.devices, d)
		if err := d.start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.kill() })
	}
	return r
}

func TestFleetSurvivesChaos(t *testing.T) {
	seed := uint64(envInt("ARMADA_CHAOS_SEED", 1))
	length := 12 * time.Second
	if d, err := time.ParseDuration(os.Getenv("ARMADA_CHAOS_TIME")); err == nil {
		length = d
	}
	n := envInt("ARMADA_CHAOS_DEVICES", 6)
	t.Logf("seed %d, %d devices, %s of faults", seed, n, length)
	rng := rand.New(rand.NewPCG(seed, 1<<40))
	r := newRig(t, n, seed)
	// Enrolment has its share of faults: the lines are bad from the start.
	good, bad, last := r.release("1.1"), r.release("1.2-bad"), r.release("1.3")

	exec := map[string]string{} // action ID → its mark
	var refused int
	do := func(method, path string, in, out any) bool {
		// While the server is being killed an operator's request can fail;
		// whether it was done is then for the server to say.
		if err := r.call(method, path, in, out); err != nil {
			refused++
			return false
		}
		return true
	}
	rollout := func(rel string) {
		do("POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel, Strategy: &api.Strategy{Stages: []int{100}, AutoAdvance: true, MaxFailureRate: 1}}, nil)
	}
	stop := time.Now().Add(length)
	steps := []struct {
		at  time.Duration
		rel string
	}{{length / 10, good}, {length * 4 / 10, bad}, {length * 7 / 10, last}}
	began := time.Now()
	for i := 0; time.Now().Before(stop); i++ {
		if len(steps) > 0 && time.Since(began) > steps[0].at {
			rollout(steps[0].rel)
			steps = steps[1:]
		}
		switch x := rng.IntN(10); {
		case x < 1:
			r.server.kill()
			time.Sleep(time.Duration(rng.IntN(1500)) * time.Millisecond)
			r.startServer()
		case x < 5:
			d := r.devices[rng.IntN(n)]
			d.kill()
			d.starts++
			if err := d.start(); err != nil {
				t.Fatal(err)
			}
		default:
			d := r.devices[rng.IntN(n)]
			var ds []*api.Device
			if !do("GET", "/api/v1/devices", nil, &ds) {
				break
			}
			for _, x := range ds {
				if x.Name == d.name {
					mark := fmt.Sprintf("m%d", i)
					var a api.Action
					if do("POST", "/api/v1/devices/"+x.ID+"/actions", api.CreateActionRequest{Type: api.ActionExec, Args: []string{"/bin/sh", "-c", "echo " + mark + " >> " + d.dir + "/ran; sleep 0.1"}}, &a) {
						exec[a.ID] = mark
					}
					break
				}
			}
		}
		// An agent that gave up by itself is started again, as its service
		// would be.
		for _, d := range r.devices {
			if !d.running() {
				d.starts++
				d.start()
			}
		}
		time.Sleep(time.Duration(100+rng.IntN(300)) * time.Millisecond)
	}

	// The faults stop. Everything must settle by itself.
	for _, d := range r.devices {
		d.line.calm.Store(true)
	}
	r.server.kill()
	r.startServer()
	// Install the last version whatever the operator's own requests met.
	r.must("POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: last, Strategy: &api.Strategy{Stages: []int{100}, AutoAdvance: true, MaxFailureRate: 1}}, nil)
	var open []string
	settled := func() bool {
		open = nil
		var ds []*api.Device
		r.must("GET", "/api/v1/devices", nil, &ds)
		for _, d := range r.devices {
			if !d.running() {
				d.starts++
				d.start()
			}
			i := slices.IndexFunc(ds, func(x *api.Device) bool { return x.Name == d.name })
			if i < 0 {
				open = append(open, d.name+" isn't enrolled")
				continue
			}
			if v := ds[i].Packages["app"]; v != "1.3" {
				open = append(open, d.name+" is at "+v)
			}
		}
		for _, x := range ds {
			var acts []*api.Action
			r.must("GET", "/api/v1/devices/"+x.ID+"/actions", nil, &acts)
			for _, a := range acts {
				if api.ActionPending(a.Status) {
					open = append(open, fmt.Sprintf("%s: %s %s is %s", x.Name, a.ID, exec[a.ID], a.Status))
				}
			}
		}
		return len(open) == 0
	}
	for deadline := time.Now().Add(45 * time.Second); !settled(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("not settled 45 s after the faults stopped:\n  %s", strings.Join(open, "\n  "))
			break
		}
	}
	r.check(exec)
	faults := map[string]int{}
	starts := 0
	for _, d := range r.devices {
		starts += d.starts
		for k, v := range d.line.count() {
			faults[k] += v
		}
	}
	t.Logf("%d actions, %d operator requests failed, agents started again %d times, network faults %v", len(exec), refused, starts, faults)
	if t.Failed() {
		t.Logf("server log:\n%s", r.logTail(r.server.log.Name(), 40))
	}
}

// check compares what the server says with what the devices did.
func (r *rig) check(exec map[string]string) {
	t := r.t
	t.Helper()
	var ds []*api.Device
	r.must("GET", "/api/v1/devices", nil, &ds)
	if len(ds) != len(r.devices) {
		var names []string
		for _, d := range ds {
			names = append(names, d.Name)
		}
		slices.Sort(names)
		t.Errorf("%d devices on the server for %d real ones: %v", len(ds), len(r.devices), names)
	}
	lines := func(p string) map[string]int {
		b, _ := os.ReadFile(p)
		m := map[string]int{}
		for _, l := range strings.Fields(string(b)) {
			m[l]++
		}
		return m
	}
	results := map[string]int{}
	seen := map[string]bool{}
	for _, d := range r.devices {
		ran, installs := lines(d.dir+"/ran"), lines(d.dir+"/installs")
		for _, x := range ds {
			if x.Name != d.name {
				continue
			}
			var det struct {
				Updates []*api.DeviceUpdate
				Actions []*api.Action
			}
			r.must("GET", "/api/v1/devices/"+x.ID, nil, &det)
			r.must("GET", "/api/v1/devices/"+x.ID+"/actions", nil, &det.Actions)
			for _, a := range det.Actions {
				if a.Type != api.ActionExec {
					continue
				}
				seen[a.ID] = true
				results[a.Status]++
				mark, times := exec[a.ID], ran[exec[a.ID]]
				if mark == "" {
					// Queued though the operator didn't hear so.
					mark = strings.Fields(a.Args[2])[1]
					times = ran[mark]
				}
				switch {
				case times > 1:
					t.Errorf("%s: %s (%s) ran %d times", d.name, mark, a.Status, times)
				case a.Status == api.ActionSucceeded && times != 1:
					t.Errorf("%s: %s succeeded but never ran", d.name, mark)
				case times > 0 && (a.Status == api.ActionExpired || a.Status == api.ActionRejected):
					t.Errorf("%s: %s is %s but ran", d.name, mark, a.Status)
				}
			}
			for _, u := range det.Updates {
				results["update "+u.Status]++
				if u.Status == api.UpdateSucceeded && installs[u.Version] == 0 {
					t.Errorf("%s: the server says %s was installed; it never was", d.name, u.Version)
				}
				// Nothing here is the release's or the device's fault, except
				// the bad version's health check. It rolls back, unless the
				// device never got the version before it.
				first := strings.Contains(u.Version, "bad") && strings.HasSuffix(u.Message, "no previous version to roll back to") &&
					!slices.ContainsFunc(det.Updates, func(o *api.DeviceUpdate) bool {
						return o.Version == "1.1" && o.Status == api.UpdateSucceeded
					})
				if u.Status == api.UpdateFailed && !first {
					t.Errorf("%s: the update to %s failed: %s", d.name, u.Version, u.Message)
				}
				if u.Status == api.UpdateSucceeded && strings.Contains(u.Version, "bad") {
					t.Errorf("%s: %s succeeded though its health check fails", d.name, u.Version)
				}
				if !api.IsTerminalUpdateStatus(u.Status) {
					t.Errorf("%s: the update to %s is still %s (%s)", d.name, u.Version, u.Status, u.Message)
				}
			}
			real, _ := os.ReadFile(d.dir + "/version")
			if got := x.Packages["app"]; got != string(real) {
				t.Errorf("%s: the server says %q is installed, the device has %q", d.name, got, real)
			}
		}
		if t.Failed() {
			t.Logf("%s log:\n%s", d.name, r.logTail(d.log.Name(), 25))
		}
	}
	for id, mark := range exec {
		if !seen[id] {
			t.Errorf("action %s was accepted and is gone", mark)
		}
	}
	t.Logf("outcomes: %v", results)
	var verify struct {
		Intact     bool
		BrokenAtID int64 `json:"broken_at_id"`
	}
	r.must("POST", "/api/v1/events/integrity", nil, &verify)
	if !verify.Intact {
		t.Errorf("the activity log doesn't verify from event %d", verify.BrokenAtID)
	}
}
