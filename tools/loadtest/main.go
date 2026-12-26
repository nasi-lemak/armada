// Command loadtest measures what one armada-server handles. It starts a
// real server (SQLite, a fresh data directory) for each fleet size, enrolls
// simulated devices through the agent API, and runs them: heartbeats at the
// heartbeat interval with realistic payloads, a long-poll push connection
// each, a staged rollout of a package to every device (devices report the
// install and the new version), and dashboard reads by an operator. It
// records request latencies, errors, the server's CPU and memory, and the
// database size.
//
//	go run ./tools/loadtest -devices 100,1000,5000 -duration 2m
//
// The simulated devices don't download artifacts or run commands: this
// measures the control plane, not artifact bandwidth.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	mrand "math/rand/v2"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

const adminToken = "loadtest-admin-token-0123456789abcdef"

func main() {
	var (
		sizes    = flag.String("devices", "100,1000", "fleet sizes to run, comma-separated")
		duration = flag.Duration("duration", 2*time.Minute, "how long to run each size after enrolling")
		interval = flag.Duration("interval", 30*time.Second, "heartbeat interval (the server's default is 30s)")
		push     = flag.Bool("push", true, "hold a long-poll push connection per device")
		rollout  = flag.Bool("rollout", true, "roll a package out to every device during the run")
		serverBn = flag.String("server-bin", "", "armada-server binary (default: build ./cmd/armada-server)")
		out      = flag.String("out", "", "also write the results as JSON to this file")
		outage   = flag.Duration("outage", 0, "instead, kill the server for this long and measure how the fleet comes back")
		keep     = flag.Bool("keep", false, "keep the data directories")
		engine   = flag.Duration("engine-interval", 10*time.Second, "the server's -engine-interval (its default is 10s)")
		profDir  = flag.String("pprof", "", "start the server with its profiler and save CPU, block, mutex and heap profiles for each size in this directory")
	)
	flag.Parse()
	profileDir, engineInterval = *profDir, *engine
	bin := *serverBn
	if bin == "" {
		dir, err := os.MkdirTemp("", "armada-loadtest-bin-")
		if err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(dir)
		bin = filepath.Join(dir, "armada-server"+exeSuffix())
		c := exec.Command("go", "build", "-o", bin, "./cmd/armada-server")
		c.Stdout, c.Stderr = os.Stderr, os.Stderr
		if err := c.Run(); err != nil {
			log.Fatalf("build armada-server: %v", err)
		}
	}
	var results []result
	for _, s := range strings.Split(*sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n <= 0 {
			log.Fatalf("-devices: %q isn't a number", s)
		}
		if *outage > 0 {
			storms(bin, n, *interval, *outage)
			continue
		}
		r, err := runSize(bin, n, *duration, *interval, *push, *rollout, *keep)
		if err != nil {
			log.Fatalf("%d devices: %v", n, err)
		}
		results = append(results, r)
		printResult(r)
	}
	if *outage > 0 {
		return
	}
	fmt.Println()
	printTable(results)
	if *out != "" {
		b, _ := json.MarshalIndent(map[string]any{"machine": machine(), "results": results}, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

type latency struct {
	Count  int     `json:"count"`
	Errors int     `json:"errors"`
	P50ms  float64 `json:"p50_ms"`
	P95ms  float64 `json:"p95_ms"`
	P99ms  float64 `json:"p99_ms"`
	MaxMs  float64 `json:"max_ms"`
	PerSec float64 `json:"per_second"`
}

type result struct {
	Devices         int                `json:"devices"`
	IntervalSeconds float64            `json:"heartbeat_interval_seconds"`
	DurationSeconds float64            `json:"duration_seconds"`
	EnrollPerSec    float64            `json:"enrollments_per_second"`
	Requests        map[string]latency `json:"requests"`
	CPUPercent      float64            `json:"server_cpu_percent"` // of one core, averaged over the run
	PeakRSSMB       float64            `json:"server_peak_rss_mb"`
	DBMB            float64            `json:"database_mb"`
	RolloutSeconds  float64            `json:"rollout_seconds,omitempty"` // to every device succeeded; 0 = didn't finish
	RolloutDone     int                `json:"rollout_devices_succeeded"`
	ServerErrors    int                `json:"server_log_errors"`
}

// recorder keeps request latencies by kind.
type recorder struct {
	mu   sync.Mutex
	durs map[string][]time.Duration
	errs map[string]int
	last map[string]string
}

func newRecorder() *recorder {
	return &recorder{durs: map[string][]time.Duration{}, errs: map[string]int{}, last: map[string]string{}}
}

func (r *recorder) add(kind string, d time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.errs[kind]++
		r.last[kind] = err.Error()
		return
	}
	r.durs[kind] = append(r.durs[kind], d)
}

func (r *recorder) summary(elapsed time.Duration) map[string]latency {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]latency{}
	kinds := map[string]bool{}
	for k := range r.durs {
		kinds[k] = true
	}
	for k := range r.errs {
		kinds[k] = true
	}
	for k := range kinds {
		d := slices.Clone(r.durs[k])
		slices.Sort(d)
		pct := func(p float64) float64 {
			if len(d) == 0 {
				return 0
			}
			i := int(math.Ceil(p*float64(len(d)))) - 1
			return ms(d[max(i, 0)])
		}
		l := latency{Count: len(d), Errors: r.errs[k], P50ms: pct(.5), P95ms: pct(.95), P99ms: pct(.99), PerSec: float64(len(d)) / elapsed.Seconds()}
		if len(d) > 0 {
			l.MaxMs = ms(d[len(d)-1])
		}
		out[k] = l
	}
	return out
}

func ms(d time.Duration) float64 { return math.Round(float64(d)/float64(time.Millisecond)*10) / 10 }

type server struct {
	url   string
	cmd   *exec.Cmd
	dir   string
	logs  *logBuffer // the server's output
	hc    *http.Client
	debug string // the profiler's address, with -pprof
}

// saveProfile fetches one profile from the server's profiler into
// profileDir as <devices>-<name>.pprof.
func (s *server) saveProfile(n int, name, query string) {
	resp, err := http.Get("http://" + s.debug + "/debug/pprof/" + name + query)
	if err != nil {
		log.Printf("profile %s: %v", name, err)
		return
	}
	defer resp.Body.Close()
	f, err := os.Create(filepath.Join(profileDir, fmt.Sprintf("%d-%s.pprof", n, name)))
	if err != nil {
		log.Printf("profile %s: %v", name, err)
		return
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		log.Printf("profile %s: %v", name, err)
	}
}

// profileDir, if set, makes each server serve its profiler and the run
// save profiles there (-pprof).
var profileDir string

// engineInterval is the server's -engine-interval.
var engineInterval = 10 * time.Second

func freePort() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

func startServer(bin string, interval time.Duration) (*server, error) {
	dir, err := os.MkdirTemp("", "armada-loadtest-")
	if err != nil {
		return nil, err
	}
	addr, err := freePort()
	if err != nil {
		return nil, err
	}
	s := &server{url: "http://" + addr, dir: dir, logs: &logBuffer{}}
	s.hc = &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{MaxIdleConns: 0, MaxIdleConnsPerHost: 20000, MaxConnsPerHost: 0, IdleConnTimeout: time.Minute}}
	s.cmd = exec.Command(bin, "-data-dir", filepath.Join(dir, "data"), "-admin-token", adminToken, "-listen", addr,
		"-public-url", s.url, "-heartbeat-interval", interval.String(), "-rollout-approval", "off", "-engine-interval", engineInterval.String())
	if profileDir != "" {
		if s.debug, err = freePort(); err != nil {
			return nil, err
		}
		s.cmd.Args = append(s.cmd.Args, "-debug-listen", s.debug)
	}
	s.cmd.Stdout, s.cmd.Stderr = s.logs, s.logs
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	if err := s.ready(); err != nil {
		s.stop(false)
		return nil, fmt.Errorf("%w:\n%s", err, s.logs.String())
	}
	return s, nil
}

// ready waits until the server answers.
func (s *server) ready() error {
	for range 200 {
		if res, err := http.Get(s.url + "/healthz"); err == nil {
			res.Body.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("server didn't start")
}

// logBuffer collects the server's stdout and stderr (written from two
// goroutines) and is read while the server still runs.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (s *server) stop(keep bool) {
	s.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		s.cmd.Process.Kill()
		<-done
	}
	if !keep {
		os.RemoveAll(s.dir)
	} else {
		fmt.Println("kept", s.dir)
	}
}

// call makes a request with a bearer token and decodes a JSON answer.
func (s *server) call(ctx context.Context, token, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.url+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := s.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("%s %s: HTTP %d %s", method, path, res.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil && len(b) > 0 {
		return res.StatusCode, json.Unmarshal(b, out)
	}
	return res.StatusCode, nil
}

// proc samples the server process's CPU time and memory (Linux).
type proc struct {
	pid      int
	peakRSS  atomic.Int64 // kB
	ticks0   int64
	started  time.Time
	stopOnce sync.Once
	stopCh   chan struct{}
}

func cpuTicks(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Fields after the command name, which is in parentheses.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+2:]))
	if len(f) < 13 {
		return 0
	}
	u, _ := strconv.ParseInt(f[11], 10, 64)
	s, _ := strconv.ParseInt(f[12], 10, 64)
	return u + s
}

func rssKB(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			n, _ := strconv.ParseInt(strings.Fields(v)[0], 10, 64)
			return n
		}
	}
	return 0
}

func watch(pid int) *proc {
	p := &proc{pid: pid, ticks0: cpuTicks(pid), started: time.Now(), stopCh: make(chan struct{})}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			if r := rssKB(pid); r > p.peakRSS.Load() {
				p.peakRSS.Store(r)
			}
			select {
			case <-p.stopCh:
				return
			case <-t.C:
			}
		}
	}()
	return p
}

// cpuPercent is the CPU used since watch, as a percentage of one core
// (USER_HZ is 100 on Linux).
func (p *proc) cpuPercent() float64 {
	used := float64(cpuTicks(p.pid)-p.ticks0) / 100
	return math.Round(used/time.Since(p.started).Seconds()*1000) / 10
}

func (p *proc) stop() { p.stopOnce.Do(func() { close(p.stopCh) }) }

type device struct {
	id, key string
	version atomic.Value // installed version of "app"
	epoch   int64
	seq     atomic.Int64
	info    api.DeviceInfo
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// enrollAll enrolls n devices, 32 at a time.
func enrollAll(ctx context.Context, srv *server, n int, rec *recorder) ([]*device, time.Duration, error) {
	var tok struct{ Token string }
	if _, err := srv.call(ctx, adminToken, "POST", "/api/v1/tokens", map[string]any{"labels": map[string]string{"fleet": "load"}}, &tok); err != nil {
		return nil, 0, err
	}
	// Enroll.
	devs := make([]*device, n)
	start := time.Now()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	var enrollErr atomic.Value
	for i := range devs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			d := &device{epoch: time.Now().UnixNano(), info: api.DeviceInfo{
				Hostname: fmt.Sprintf("load-%05d", i), OS: "linux", Arch: "amd64", Kernel: "6.8.0-45-generic",
				MachineID: randHex(16), Serial: "SN" + strings.ToUpper(randHex(5)), IPs: []string{fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)},
				AgentVersion: "1.4.0",
			}}
			d.version.Store("1.0.0")
			var resp api.EnrollResponse
			t0 := time.Now()
			_, err := srv.call(ctx, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: d.info.Hostname, Info: d.info}, &resp)
			rec.add("enroll", time.Since(t0), err)
			if err != nil {
				enrollErr.Store(err)
				return
			}
			d.id, d.key = resp.DeviceID, resp.DeviceKey
			devs[i] = d
		}()
	}
	wg.Wait()
	if err, _ := enrollErr.Load().(error); err != nil {
		return nil, 0, fmt.Errorf("enroll: %w", err)
	}
	return devs, time.Since(start), nil
}

func runSize(bin string, n int, duration, interval time.Duration, push, rollout, keep bool) (result, error) {
	fmt.Printf("== %d devices, heartbeat every %s, %s\n", n, interval, duration)
	srv, err := startServer(bin, interval)
	if err != nil {
		return result{}, err
	}
	defer srv.stop(keep)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := newRecorder()

	start := time.Now()
	devs, _, err := enrollAll(ctx, srv, n, rec)
	if err != nil {
		return result{}, err
	}
	enrollRate := float64(n) / time.Since(start).Seconds()
	fmt.Printf("   enrolled in %s (%.0f/s)\n", time.Since(start).Round(time.Millisecond), enrollRate)

	// Run.
	rec = newRecorder()
	p := watch(srv.cmd.Process.Pid)
	runCtx, stopRun := context.WithTimeout(ctx, duration)
	defer stopRun()
	begin := time.Now()
	var profiled sync.WaitGroup
	if srv.debug != "" {
		// A CPU profile from the middle of the run, once the fleet is in
		// its rhythm; lock and heap profiles at the end.
		profiled.Add(1)
		go func() {
			defer profiled.Done()
			select {
			case <-ctx.Done():
				return
			case <-time.After(duration / 3):
			}
			secs := max(1, int(min(30*time.Second, duration/3).Seconds()))
			srv.saveProfile(n, "profile", fmt.Sprintf("?seconds=%d", secs))
		}()
	}
	var running sync.WaitGroup
	for _, d := range devs {
		running.Add(1)
		go func() { defer running.Done(); d.heartbeats(runCtx, srv, rec, interval) }()
		if push {
			running.Add(1)
			go func() { defer running.Done(); d.wait(runCtx, srv, rec) }()
		}
	}
	running.Add(1)
	go func() { defer running.Done(); dashboard(runCtx, srv, rec) }()

	var rolloutSecs float64
	var rolloutDone atomic.Int64
	if rollout {
		running.Add(1)
		go func() {
			defer running.Done()
			// Let the fleet settle into its rhythm first.
			select {
			case <-runCtx.Done():
				return
			case <-time.After(min(duration/4, 2*interval)):
			}
			t0 := time.Now()
			if err := startRollout(runCtx, srv, interval); err != nil {
				log.Printf("rollout: %v", err)
				return
			}
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				done := 0
				for _, d := range devs {
					if d.version.Load() == "1.0.1" {
						done++
					}
				}
				rolloutDone.Store(int64(done))
				if done == n && rolloutSecs == 0 {
					rolloutSecs = time.Since(t0).Seconds()
					fmt.Printf("   rollout reached all %d devices in %s\n", n, time.Since(t0).Round(time.Second))
				}
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	running.Wait()
	elapsed := time.Since(begin)
	if srv.debug != "" {
		profiled.Wait()
		for _, name := range []string{"block", "mutex", "heap", "goroutine"} {
			srv.saveProfile(n, name, "")
		}
		fmt.Printf("   profiles in %s\n", profileDir)
	}
	p.stop()

	r := result{Devices: n, IntervalSeconds: interval.Seconds(), DurationSeconds: math.Round(elapsed.Seconds()), EnrollPerSec: math.Round(enrollRate),
		Requests: rec.summary(elapsed), CPUPercent: p.cpuPercent(), PeakRSSMB: math.Round(float64(p.peakRSS.Load())/1024*10) / 10,
		RolloutSeconds: math.Round(rolloutSecs), RolloutDone: int(rolloutDone.Load())}
	var dbBytes int64
	filepath.Walk(filepath.Join(srv.dir, "data"), func(path string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && strings.Contains(filepath.Base(path), ".db") {
			dbBytes += fi.Size()
		}
		return nil
	})
	r.DBMB = math.Round(float64(dbBytes)/(1<<20)*10) / 10
	for _, line := range strings.Split(srv.logs.String(), "\n") {
		if strings.Contains(line, "level=ERROR") {
			r.ServerErrors++
			if r.ServerErrors <= 5 { // say what went wrong, not only how often
				fmt.Printf("   server error: %s\n", line)
			}
		}
	}
	for kind, msg := range rec.last {
		fmt.Printf("   last %s error: %s\n", kind, msg)
	}
	return r, nil
}

// heartbeats checks in every interval, starting at a random point in the
// first interval so the fleet is spread out as a real one is.
func (d *device) heartbeats(ctx context.Context, srv *server, rec *recorder, interval time.Duration) {
	next := time.Now().Add(time.Duration(mrand.Int64N(int64(interval))))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		next = next.Add(interval)
		req := api.HeartbeatRequest{
			Capabilities: []string{api.CapActionAck},
			Info:         d.info,
			Metrics: api.Metrics{UptimeSeconds: int64(time.Since(time.Time{}).Seconds()) % 864000, Load1: mrand.Float64() * 2, NumCPU: 4,
				MemTotalBytes: 4 << 30, MemAvailableBytes: uint64(1+mrand.IntN(3)) << 30, DiskTotalBytes: 32 << 30, DiskFreeBytes: 20 << 30, DiskUsedBytes: 12 << 30},
			Packages: map[string]string{"armada-agent": "1.4.0", "app": d.version.Load().(string), "firmware": "2024.11"},
			Health: []api.CheckResult{
				{Name: "disk", Status: "ok"}, {Name: "memory", Status: "ok"}, {Name: "app-service", Status: "ok"},
			},
			Number: &api.CheckInNumber{Epoch: d.epoch, Seq: d.seq.Add(1)},
		}
		var resp api.HeartbeatResponse
		t0 := time.Now()
		_, err := srv.call(ctx, d.key, "POST", "/api/v1/agent/heartbeat", req, &resp)
		if ctx.Err() != nil {
			return
		}
		rec.add("heartbeat", time.Since(t0), err)
		if err == nil && resp.Update != nil && resp.Update.Package == "app" {
			// Installed: report it, and the next heartbeat carries the version.
			t0 := time.Now()
			_, err := srv.call(ctx, d.key, "POST", "/api/v1/agent/updates", api.UpdateReport{
				DeploymentID: resp.Update.DeploymentID, ReleaseID: resp.Update.ReleaseID, Status: api.UpdateSucceeded}, nil)
			if ctx.Err() != nil {
				return
			}
			rec.add("update-report", time.Since(t0), err)
			if err == nil {
				d.version.Store(resp.Update.Version)
			}
		}
	}
}

// wait holds the push long-poll, as an agent does.
func (d *device) wait(ctx context.Context, srv *server, rec *recorder) {
	for ctx.Err() == nil {
		t0 := time.Now()
		_, err := srv.call(ctx, d.key, "GET", "/api/v1/agent/wait?hold=55", nil, nil)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			rec.add("push-wait", 0, err)
			time.Sleep(5 * time.Second)
			continue
		}
		rec.add("push-wait", time.Since(t0), nil)
	}
}

// dashboard reads what an operator's dashboard reads, every 5 seconds.
func dashboard(ctx context.Context, srv *server, rec *recorder) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		for _, path := range []string{"/api/v1/summary", "/api/v1/devices", "/api/v1/deployments", "/api/v1/events?limit=100"} {
			t0 := time.Now()
			_, err := srv.call(ctx, adminToken, "GET", path, nil, nil)
			if ctx.Err() != nil {
				return
			}
			kind := "dashboard " + strings.SplitN(strings.TrimPrefix(path, "/api/v1/"), "?", 2)[0]
			rec.add(kind, time.Since(t0), err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// startRollout uploads app 1.0.1 and rolls it out in stages to the fleet.
func startRollout(ctx context.Context, srv *server, interval time.Duration) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"package": "app", "version": "1.0.1", "os": "linux", "arch": "amd64"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "app-1.0.1.tar.gz")
	fw.Write(bytes.Repeat([]byte("armada load test artifact\n"), 40000))
	mw.Close()
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.url+"/api/v1/releases", &buf)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := srv.hc.Do(req)
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var up struct{ Release struct{ ID string } }
	if res.StatusCode != 201 || json.Unmarshal(b, &up) != nil {
		return fmt.Errorf("upload: HTTP %d %s", res.StatusCode, b)
	}
	_, err = srv.call(ctx, adminToken, "POST", "/api/v1/deployments", map[string]any{
		"name": "load test", "release_id": up.Release.ID,
		"selector": map[string]any{"labels": map[string]string{"fleet": "load"}},
		// Advance automatically on evidence: each device must keep checking
		// in for two intervals after installing before it counts.
		"strategy": map[string]any{"stages": []int{5, 25, 100}, "auto_advance": true, "stage_duration_seconds": 10,
			"observe_seconds": int64(2 * interval.Seconds()), "max_failure_rate": 0.05, "min_samples": 1},
	}, nil)
	if err != nil {
		return err
	}
	return nil
}

func machine() map[string]any {
	m := map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "model name"); ok {
				m["cpu"] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), ":"))
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		if f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0]); len(f) >= 2 {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			m["memory_gb"] = math.Round(float64(kb)/(1<<20)*10) / 10
		}
	}
	return m
}

func printResult(r result) {
	keys := make([]string, 0, len(r.Requests))
	for k := range r.Requests {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		l := r.Requests[k]
		fmt.Printf("   %-22s %7d ok %5d err  %7.1f/s  p50 %7.1fms  p95 %7.1fms  p99 %7.1fms  max %7.1fms\n", k, l.Count, l.Errors, l.PerSec, l.P50ms, l.P95ms, l.P99ms, l.MaxMs)
	}
	fmt.Printf("   server: %.0f%% CPU (one core = 100%%), peak RSS %.0f MB, database %.1f MB, %d errors logged; rollout %d/%d devices\n",
		r.CPUPercent, r.PeakRSSMB, r.DBMB, r.ServerErrors, r.RolloutDone, r.Devices)
}

func printTable(rs []result) {
	fmt.Println("| Devices | Heartbeats/s | Heartbeat p50 / p99 | Errors | Dashboard device list p99 | Rollout to all | Server CPU | Peak RSS | Database |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|")
	for _, r := range rs {
		hb, dl := r.Requests["heartbeat"], r.Requests["dashboard devices"]
		errs := 0
		for _, l := range r.Requests {
			errs += l.Errors
		}
		ro := "—"
		if r.RolloutSeconds > 0 {
			ro = fmt.Sprintf("%.0f s", r.RolloutSeconds)
		} else if r.RolloutDone > 0 {
			ro = fmt.Sprintf("%d/%d in the run", r.RolloutDone, r.Devices)
		}
		fmt.Printf("| %d | %.0f | %.1f / %.1f ms | %d | %.1f ms | %s | %.0f%% | %.0f MB | %.1f MB |\n",
			r.Devices, hb.PerSec, hb.P50ms, hb.P99ms, errs, dl.P99ms, ro, r.CPUPercent, r.PeakRSSMB, r.DBMB)
	}
}

// exeSuffix is what Windows needs at the end of a program's name.
func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}
