package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// TestVulnsCommand runs a real agent on this machine against a real server:
// the agent reports the packages dpkg says are installed, an OSV record
// for one of them is imported with armadactl, and armadactl lists it.
func TestVulnsCommand(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/status"); err != nil {
		t.Skip("needs a dpkg system (Debian, Ubuntu)")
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
	newCLI := func() (*cli, *syncBuffer) {
		out := &syncBuffer{}
		return &cli{server: ts.URL, token: token, out: out, errOut: &syncBuffer{}}, out
	}
	admin, _ := newCLI()

	var tok api.EnrollmentToken
	if err := admin.do("POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok); err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(&agent.Config{ServerURL: ts.URL, EnrollmentToken: tok.Token, StateDir: t.TempDir(),
		Health: agent.HealthConfig{Disabled: true}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, stopAgent := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() { defer close(agentDone); a.Run(actx) }()
	t.Cleanup(func() { stopAgent(); <-agentDone })
	eventually(t, "enrollment", func() bool { return a.DeviceID() != "" })
	dev := a.DeviceID()

	// Hash first, then the list once the server says it has none.
	var sw api.DeviceSoftware
	eventually(t, "the package inventory", func() bool {
		return admin.do("GET", "/api/v1/devices/"+dev+"/software", nil, &sw) == nil
	})
	if len(sw.Packages) < 10 || sw.Format != "dpkg" {
		t.Fatalf("inventory: %s, %d packages", sw.Format, len(sw.Packages))
	}
	if sw.Ecosystem == "" {
		t.Skipf("%s isn't a release Armada names for vulnerability data", sw.OS)
	}
	t.Logf("%s (%s): %d packages", sw.OS, sw.Ecosystem, len(sw.Packages))

	c, out := newCLI()
	if err := c.vulns("packages", []string{dev}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), sw.Ecosystem) || !strings.Contains(out.String(), "PACKAGE") {
		t.Errorf("packages:\n%s", out)
	}

	// No data yet.
	c, out = newCLI()
	if err := c.vulns("", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No vulnerability data imported yet") || !strings.Contains(out.String(), "1 device reports its packages") {
		t.Errorf("before import:\n%s", out)
	}

	// A record for the source package of some installed package, fixed in
	// a later version; and one already fixed in an older version.
	p := sw.Packages[len(sw.Packages)/2]
	src, ver := p.Source, p.SourceVersion
	if src == "" {
		src = p.Name
	}
	if ver == "" {
		ver = p.Version
	}
	eco := sw.Ecosystem
	if strings.HasPrefix(eco, "Ubuntu:") {
		eco += ":LTS" // as osv.dev names Ubuntu LTS releases
	}
	rec := func(id, fixed string) string {
		return `{"id":"` + id + `","modified":"2026-01-01T00:00:00Z","summary":"test record for ` + src + `",
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"` + eco + `","name":"` + src + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
	}
	dir := t.TempDir()
	file := dir + "/records.json"
	os.WriteFile(file, []byte("["+rec("TEST-2026-0001", ver+"+fix1")+","+rec("TEST-2026-0002", "0.0.1")+"]"), 0o644)
	c, out = newCLI()
	if err := c.vulns("import", []string{file}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "records.json: 2 records (2 new, 0 updated)") {
		t.Errorf("import:\n%s", out)
	}

	c, out = newCLI()
	if err := c.vulns("", []string{"--device", dev}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "TEST-2026-0001") || !strings.Contains(s, "critical 9.8") ||
		!strings.Contains(s, ver+"+fix1") || strings.Contains(s, "TEST-2026-0002") || !strings.Contains(s, "1 vulnerability: 1 critical; 1 fixable") {
		t.Errorf("device:\n%s", s)
	}
	t.Logf("armadactl vulns --device:\n%s", out)
	c, out = newCLI()
	if err := c.vulns("list", []string{"--severity", "high"}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "1 device reports its packages; 1 affected") || !strings.Contains(s, "1 critical; 1 with a fix") || !strings.Contains(s, "TEST-2026-0001") {
		t.Errorf("fleet:\n%s", s)
	}
	t.Logf("armadactl vulns --severity high:\n%s", out)
	c, out = newCLI()
	if err := c.vulns("status", nil); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "2 records") || !strings.Contains(s, sw.Ecosystem) || !strings.Contains(s, "records.json") {
		t.Errorf("status:\n%s", s)
	}

	for _, bad := range [][]string{{"list", "--severity", "urgent"}, {"import"}, {"nonsense"}, {"packages"}} {
		c, _ := newCLI()
		if err := c.vulns(bad[0], bad[1:]); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}
