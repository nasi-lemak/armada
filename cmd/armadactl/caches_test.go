package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// A site cache set up as a user would: an agent with artifact_cache in its
// config, registered with armadactl; a till at the site installs a release
// through it.
func TestCachesCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install commands use sh")
	}
	const token = "test-admin-token"
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{token}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.HeartbeatInterval = time.Second
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close(); srv.Close() })
	out := &syncBuffer{}
	c := &cli{server: ts.URL, token: token, out: out, errOut: &syncBuffer{}}
	run := func(args ...string) string {
		t.Helper()
		start := len(out.String())
		if err := c.run(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()[start:]
	}
	start := func(labels map[string]string, ac *agent.ArtifactCacheConfig, pkgs map[string]agent.PackageConfig) *agent.Agent {
		var tok api.EnrollmentToken
		if err := c.do("POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: labels}, &tok); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(&agent.Config{ServerURL: ts.URL, EnrollmentToken: tok.Token, StateDir: t.TempDir(),
			Health: agent.HealthConfig{Disabled: true}, SoftwareInventory: new(bool), ArtifactCache: ac, Packages: pkgs},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); a.Run(ctx) }()
		t.Cleanup(func() { stop(); <-done })
		eventually(t, "enrollment", func() bool { return a.DeviceID() != "" })
		return a
	}

	box := start(map[string]string{"site": "orchard"}, &agent.ArtifactCacheConfig{Listen: freeAddr(t)}, nil)
	eventually(t, "cache listening", func() bool { return box.CacheAddr() != "" })
	if got := run("caches"); !strings.Contains(got, "no site caches") {
		t.Fatalf("empty list: %q", got)
	}
	got := run("caches", "add", "Orchard", "--device", box.DeviceID(), "--url", "http://"+box.CacheAddr(), "--serve", "site=orchard")
	if !strings.Contains(got, "devices with site=orchard download from http://"+box.CacheAddr()) {
		t.Fatalf("add: %q", got)
	}

	vfile := filepath.Join(t.TempDir(), "app-version")
	till := start(map[string]string{"site": "orchard"}, nil, map[string]agent.PackageConfig{"app": {
		InstallCommand: []string{"sh", "-c", `cp "$ARMADA_ARTIFACT" ` + vfile},
	}})
	run("releases", "upload", "--package", "app", "--version", "1.0.0", writeTemp(t, "app.bin", "build 1.0.0"))
	var rels []api.Release
	c.do("GET", "/api/v1/releases", nil, &rels)
	if err := c.do("POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rels[0].ID,
		Selector: api.Selector{DeviceIDs: []string{till.DeviceID()}}, Strategy: &api.Strategy{Stages: []int{100}}}, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "install", func() bool { b, _ := os.ReadFile(vfile); return string(b) == "build 1.0.0" })
	var det struct{ Updates []*api.DeviceUpdate }
	eventually(t, "result", func() bool {
		c.do("GET", "/api/v1/devices/"+till.DeviceID(), nil, &det)
		return len(det.Updates) > 0 && det.Updates[0].Status == api.UpdateSucceeded
	})
	if m := det.Updates[0].Message; !strings.Contains(m, "downloaded from the site cache "+box.CacheAddr()) {
		t.Fatalf("update message: %q", m)
	}
	eventually(t, "cache report", func() bool {
		got = run("caches", "list")
		return strings.Contains(got, "1 served from the cache, 1 fetched from the server, 0 failed")
	})
	for _, want := range []string{"Orchard", "(online)", "serves site=orchard: 1 devices", "1 files"} {
		if !strings.Contains(got, want) {
			t.Fatalf("list lacks %q:\n%s", want, got)
		}
	}
	t.Logf("caches list:\n%s", got)

	id := strings.Fields(got)[0]
	if got := run("caches", "remove", id); !strings.Contains(got, "removed") {
		t.Fatalf("remove: %q", got)
	}
	if err := c.run([]string{"caches", "add", "x", "--device", box.DeviceID(), "--url", "http://h"}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("add without --serve: %v", err)
	}
}
