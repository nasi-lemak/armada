// Command armada-agent runs on each managed device.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "armada-agent:", err)
		os.Exit(1)
	}
}

func run() (err error) {
	var (
		configPath  = flag.String("config", envOr("ARMADA_CONFIG", agent.DefaultConfigPath()), "path to the JSON config file (ARMADA_CONFIG)")
		serverURL   = flag.String("server", os.Getenv("ARMADA_SERVER_URL"), "server URL, overrides config (ARMADA_SERVER_URL)")
		token       = flag.String("token", os.Getenv("ARMADA_ENROLLMENT_TOKEN"), "enrollment token, overrides config (ARMADA_ENROLLMENT_TOKEN)")
		stateDir    = flag.String("state-dir", os.Getenv("ARMADA_STATE_DIR"), "state directory, overrides config (ARMADA_STATE_DIR)")
		name        = flag.String("name", os.Getenv("ARMADA_DEVICE_NAME"), "device name shown in the dashboard (ARMADA_DEVICE_NAME)")
		once        = flag.Bool("once", false, "check in once, wait for any update to finish, and exit")
		showVersion = flag.Bool("version", false, "print version and exit")
		jsonLogs    = flag.Bool("json-logs", os.Getenv("ARMADA_JSON_LOGS") != "", "log as JSON (ARMADA_JSON_LOGS)")
		logFile     = flag.String("log-file", os.Getenv("ARMADA_LOG_FILE"), "log to this file instead of standard error; kept under 10 MB, with one older file (.1) (ARMADA_LOG_FILE)")
		installSvc  = flag.Bool("install-service", false, "Windows: install (or update) the armada-agent service, starting at boot with this -config, and exit")
		removeSvc   = flag.Bool("uninstall-service", false, "Windows: stop and remove the armada-agent service, and exit")
		doctor      = flag.Bool("doctor", false, "check this device's setup (config, state directory, enrollment, reaching the server, certificate, clock) and exit; also: armada-agent doctor")
		noSupervise = flag.Bool("no-supervisor", envBool("ARMADA_NO_SUPERVISOR"), "run the agent in this process, without the supervisor that makes self-updates crash-safe (ARMADA_NO_SUPERVISOR)")
	)
	flag.Parse()
	if flag.NArg() > 0 && flag.Arg(0) == "doctor" {
		*doctor = true // flags go before it: armada-agent -config FILE doctor
	}
	if *showVersion {
		fmt.Println("armada-agent", agent.Version)
		return nil
	}
	if flag.NArg() > 0 && flag.Arg(0) == "inventory" {
		return printInventory(os.Stdout)
	}
	if *installSvc || *removeSvc {
		abs, err := filepath.Abs(*configPath)
		if err != nil {
			return err
		}
		if *removeSvc {
			return uninstallService()
		}
		return installService(abs, *logFile)
	}
	service := isService()
	supervised := os.Getenv(agent.EnvSupervised) == "1"
	if supervised {
		// The supervisor writes our output to its log.
		*logFile = ""
	}
	if service && *logFile == "" {
		*logFile = defaultServiceLog()
	}
	var out io.Writer = os.Stderr
	if *logFile != "" {
		f, err := openLog(*logFile)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	var handler slog.Handler = slog.NewTextHandler(out, nil)
	if *jsonLogs {
		handler = slog.NewJSONHandler(out, nil)
	}
	log := slog.New(handler)
	if *logFile != "" {
		// Nobody sees standard error under a service manager.
		defer func() {
			if err != nil {
				log.Error("armada-agent stopped", "err", err)
			}
		}()
	}

	// The config with flags and environment applied, and the file it is from.
	load := func() (*agent.Config, []byte, error) {
		raw, err := os.ReadFile(*configPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		cfg, err := agent.ParseConfig(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s: %w", *configPath, err)
		}
		return cfg, raw, nil
	}
	if supervised {
		// Running as an ordinary user, the agent can't read the config: the
		// supervisor hands it over.
		helper, err := agent.ConnectHelper()
		if err != nil {
			return err
		}
		if helper != nil {
			load = func() (*agent.Config, []byte, error) {
				cfg, err := helper.Config()
				return cfg, nil, err
			}
		}
	}
	loadFile := load
	load = func() (*agent.Config, []byte, error) {
		cfg, raw, err := loadFile()
		if err != nil {
			return nil, nil, err
		}
		if *serverURL != "" {
			cfg.ServerURL = *serverURL
		}
		if *token != "" {
			cfg.EnrollmentToken = *token
		}
		if *stateDir != "" {
			cfg.StateDir = *stateDir
		}
		if *name != "" {
			cfg.Name = *name
		}
		return cfg, raw, nil
	}
	cfg, _, err := load()
	if err != nil {
		return err
	}
	if *doctor {
		return runDoctor(cfg, *configPath)
	}
	if *once && cfg.RunAs == "" && agent.IsSplit(cfg.StateDir) {
		return errors.New("run_as was removed from the config, but the agent's service hasn't started since; restart it first")
	}
	if !supervised && cfg.RunAs == "" {
		if err := agent.EndSplit(cfg.StateDir, log); err != nil {
			return fmt.Errorf("go back to an agent that runs as root: %w", err)
		}
	}
	if !supervised && !*once && !*noSupervise {
		return supervise(cfg, load, out, *jsonLogs, service)
	}
	a, err := agent.New(cfg, log)
	if err != nil {
		return err
	}
	if service {
		// Run under the Windows Service Control Manager, which stops the
		// agent by cancelling ctx.
		return runService(func(ctx context.Context) error { return a.Run(ctx) })
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if supervised {
		// The supervisor closes our input to stop us (it may not be able
		// to signal: Windows).
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	if *once {
		if err := a.Enroll(ctx); err != nil {
			return err
		}
		// Check in to learn the server's monitors, run all checks, then report them.
		if err := a.CheckIn(ctx); err != nil {
			return err
		}
		a.Wait()
		a.RunHealthChecks(ctx)
		a.ScanPeripherals(ctx)
		if err := a.CheckIn(ctx); err != nil {
			return err
		}
		a.Wait()
		a.FlashPeripherals(ctx)
		return nil
	}
	return a.Run(ctx)
}

// supervise runs the agent as a child process from its current slot and
// keeps self-updates safe (internal/agent/supervisor.go).
func supervise(cfg *agent.Config, load func() (*agent.Config, []byte, error), out io.Writer, jsonLogs bool, service bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	s := &agent.Supervisor{StateDir: cfg.StateDir, Launcher: exe, Args: os.Args[1:],
		HealthTimeout: cfg.SelfUpdateHealthTimeout.Duration, RunAs: cfg.RunAs, LoadConfig: load}
	s.Output = s.LockedWriter(out)
	var h slog.Handler = slog.NewTextHandler(s.Output, nil)
	if jsonLogs {
		h = slog.NewJSONHandler(s.Output, nil)
	}
	s.Log = slog.New(h).With("component", "supervisor")
	if service {
		return runService(s.Run)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}

func envBool(key string) bool {
	switch strings.ToLower(os.Getenv(key)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// maxLogSize is when -log-file is started over (the old one kept as .1).
const maxLogSize = 10 << 20

// openLog opens the log file for appending. The agent runs for months, so
// the file is checked on start and, while open, every write; when it grows
// past maxLogSize it is moved to <file>.1 and started again.
func openLog(path string) (io.WriteCloser, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	w := &rotatingLog{path: path}
	return w, w.open()
}

type rotatingLog struct {
	path string
	f    *os.File
	size int64
}

func (w *rotatingLog) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, fi.Size()
	if w.size > maxLogSize {
		return w.rotate()
	}
	return nil
}

func (w *rotatingLog) rotate() error {
	w.f.Close()
	_ = os.Remove(w.path + ".1")
	if err := os.Rename(w.path, w.path+".1"); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.f, w.size = f, 0
	return nil
}

// Write is called by one slog handler, which serializes its writes.
func (w *rotatingLog) Write(p []byte) (int, error) {
	if w.size+int64(len(p)) > maxLogSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLog) Close() error { return w.f.Close() }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// runDoctor prints the device's setup check and fails if anything must be
// fixed.
func runDoctor(cfg *agent.Config, configPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	mark := map[string]string{agent.DoctorOK: "✓", agent.DoctorInfo: "·", agent.DoctorWarn: "!", agent.DoctorFail: "✗"}
	fails, warns := 0, 0
	for _, c := range agent.Doctor(ctx, cfg, configPath) {
		fmt.Printf("%s %-20s %s\n", mark[c.Status], c.Title, c.Detail)
		if c.Fix != "" {
			fmt.Printf("  %-20s → %s\n", "", c.Fix)
		}
		switch c.Status {
		case agent.DoctorFail:
			fails++
		case agent.DoctorWarn:
			warns++
		}
	}
	fmt.Printf("\narmada-agent %s: %d to fix, %d to look at\n", agent.Version, fails, warns)
	if fails > 0 {
		return fmt.Errorf("the setup check found %d to fix", fails)
	}
	return nil
}

// printInventory prints the OS package inventory the agent reports for
// vulnerability matching (armada-agent inventory), as JSON.
func printInventory(w io.Writer) error {
	inv, err := agent.CollectSoftware(context.Background())
	if err != nil {
		return err
	}
	if inv == nil {
		return errors.New("no dpkg, apk or rpm package database on this machine")
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Hash string `json:"hash"`
		*api.SoftwareInventory
	}{inv.Hash(), inv})
}
