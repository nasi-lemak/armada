package main

import (
	"context"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// storm measures an outage of the server: it is killed (not asked to stop)
// while every device is checking in, stays away, and comes back on the
// same data to a fleet that wants in. Devices wait between tries as the
// agent does (1 s doubling to 5 min, half of it at random), unless together
// is set: then all of them come in the same second, as after a power cut
// of a whole region. Each brings the readings it took meanwhile.
func storm(bin string, n int, interval, away time.Duration, together bool) error {
	how := "each on its own retry timer"
	if together {
		how = "all in the same second"
	}
	fmt.Printf("== %d devices, server killed for %s, back %s\n", n, away, how)
	srv, err := startServer(bin, interval)
	if err != nil {
		return err
	}
	defer func() { srv.stop(false) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	devs, _, err := enrollAll(ctx, srv, n, newRecorder())
	if err != nil {
		return err
	}
	each(devs, func(d *device) { d.checkIn(ctx, srv, nil, nil) })

	down := time.Now()
	srv.cmd.Process.Kill()
	srv.cmd.Wait()
	up := down.Add(away)
	var back atomic.Pointer[time.Time] // when the server answered again
	restarted := make(chan error, 1)
	go func() {
		time.Sleep(time.Until(up))
		srv.cmd = exec.Command(bin, srv.cmd.Args[1:]...)
		srv.cmd.Stdout, srv.cmd.Stderr = srv.logs, srv.logs
		err := srv.cmd.Start()
		if err == nil {
			err = srv.ready()
		}
		now := time.Now()
		back.Store(&now)
		restarted <- err
	}()

	rec := newRecorder()
	var mu sync.Mutex
	var arrived []time.Duration
	limit, stop := context.WithTimeout(ctx, away+6*time.Minute)
	defer stop()
	done := make(chan struct{})
	go func() {
		each(devs, func(d *device) {
			backoff := time.Second
			if together {
				time.Sleep(time.Until(up.Add(time.Second + time.Duration(mrand.Int64N(int64(time.Second))))))
			}
			for limit.Err() == nil {
				t0 := time.Now()
				since := down
				err := d.checkIn(limit, srv, &api.ConnectivityReport{Since: &since, FailedAttempts: 3, LastError: "connection refused"}, readings(down, time.Now(), interval))
				if b := back.Load(); b != nil && t0.After(*b) {
					rec.add("check-in", time.Since(t0), err)
				}
				if err == nil {
					mu.Lock()
					arrived = append(arrived, time.Since(up))
					mu.Unlock()
					return
				}
				time.Sleep(backoff/2 + time.Duration(mrand.Int64N(int64(backoff/2))))
				backoff = min(2*backoff, 5*time.Minute)
			}
		})
		close(done)
	}()
	if err := <-restarted; err != nil {
		return fmt.Errorf("server didn't come back: %w\n%s", err, srv.logs.String())
	}
	fmt.Printf("   server answers again %s after its start\n", time.Since(up).Round(time.Millisecond))
	p := watch(srv.cmd.Process.Pid)
	<-done
	p.stop()
	if len(arrived) < n {
		return fmt.Errorf("only %d of %d devices came back", len(arrived), n)
	}
	l := rec.summary(time.Since(up))["check-in"]
	fmt.Printf("   half back after %s, all after %s\n", arrived[n/2].Round(100*time.Millisecond), arrived[n-1].Round(100*time.Millisecond))
	fmt.Printf("   check-ins: %d ok, %d failed, p50 %.0f ms, p99 %.0f ms, max %.0f ms; server %.0f%% CPU, peak RSS %d MB\n",
		l.Count, l.Errors, l.P50ms, l.P99ms, l.MaxMs, p.cpuPercent(), p.peakRSS.Load()/1024)
	// Let the engine look at the fleet once or twice.
	time.Sleep(2*engineInterval + time.Second)
	var sum api.FleetSummary
	if _, err := srv.call(ctx, adminToken, "GET", "/api/v1/summary", nil, &sum); err != nil {
		return err
	}
	var alerts []api.Alert
	if _, err := srv.call(ctx, adminToken, "GET", "/api/v1/alerts", nil, &alerts); err != nil {
		return err
	}
	fmt.Printf("   afterwards: %d online, %d offline, %d not heard from yet; %d alerts\n", sum.Online, sum.Offline, sum.Unknown, len(alerts))
	if sum.Offline > 0 || len(alerts) > 0 {
		return fmt.Errorf("the server blames devices for its own outage")
	}
	return nil
}

// readings are what a device kept while it was cut off, one per interval.
func readings(from, to time.Time, interval time.Duration) (out []api.BacklogSample) {
	v := 41.5
	for at := from; at.Before(to) && len(out) < api.MaxBacklogPerHeartbeat; at = at.Add(interval) {
		out = append(out, api.BacklogSample{At: at, Metrics: api.Metrics{NumCPU: 4, Load1: 1, MemTotalBytes: 4 << 30, MemAvailableBytes: 2 << 30, DiskTotalBytes: 32 << 30, DiskFreeBytes: 20 << 30},
			Health: []api.CheckResult{{Name: "disk", Kind: "storage", Status: "ok", Value: &v}, {Name: "memory", Kind: "memory", Status: "ok", Value: &v}}})
	}
	return out
}

func (d *device) checkIn(ctx context.Context, srv *server, conn *api.ConnectivityReport, backlog []api.BacklogSample) error {
	now := time.Now()
	_, err := srv.call(ctx, d.key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{
		Capabilities: []string{api.CapActionAck}, Info: d.info, SentAt: &now, Connectivity: conn, Backlog: backlog,
		Metrics:  api.Metrics{NumCPU: 4, Load1: 1, MemTotalBytes: 4 << 30, MemAvailableBytes: 2 << 30, DiskTotalBytes: 32 << 30, DiskFreeBytes: 20 << 30},
		Packages: map[string]string{"armada-agent": "1.4.0", "app": "1.0.0"},
		Health:   []api.CheckResult{{Name: "disk", Status: "ok"}, {Name: "memory", Status: "ok"}},
		Number:   &api.CheckInNumber{Epoch: d.epoch, Seq: d.seq.Add(1)},
	}, nil)
	return err
}

// each runs f for every device at the same time.
func each(devs []*device, f func(*device)) {
	var wg sync.WaitGroup
	for _, d := range devs {
		wg.Go(func() { f(d) })
	}
	wg.Wait()
}

func storms(bin string, n int, interval, away time.Duration) {
	for _, together := range []bool{false, true} {
		if err := storm(bin, n, interval, away, together); err != nil {
			log.Fatalf("%d devices: %v", n, err)
		}
	}
}
