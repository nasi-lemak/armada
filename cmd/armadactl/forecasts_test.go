package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/store"
)

// armadactl forecasts against a real server whose history says a disk
// fills 3% a day.
func TestForecastsCommand(t *testing.T) {
	const token = "test-admin-token"
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{token}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	st, err := store.Open(filepath.Join(cfg.DataDir, "armada.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close(); srv.Close(); st.Close() })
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
	var tok api.EnrollmentToken
	if err := c.do("POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok); err != nil {
		t.Fatal(err)
	}
	var er api.EnrollResponse
	if err := c.do("POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "nvr-12", Info: api.DeviceInfo{OS: "linux"}}, &er); err != nil {
		t.Fatal(err)
	}
	// (The fleet-wide list is worked out at most every half hour; a device's
	// own list is worked out when asked.)
	if got := run("forecasts", "--device", er.DeviceID); !strings.Contains(got, "Nothing is heading for a limit") {
		t.Errorf("empty: %q", got)
	}
	// Eight days of readings every hour: 60% rising 3% a day, to 84%.
	now := time.Now().UTC()
	start := now.Add(-8 * 24 * time.Hour).Truncate(time.Hour)
	var samples []store.Sample
	for at := start; at.Before(now.Truncate(time.Hour)); at = at.Add(time.Hour) {
		v := 60 + 3*at.Sub(start).Hours()/24
		samples = append(samples, store.Sample{DeviceID: er.DeviceID, Name: "disk-space /srv", Kind: "disk_space", Unit: "%", At: at, Value: &v, Status: api.HealthOK})
	}
	ctx := context.Background()
	if err := st.AddSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	if err := st.CompactHistory(ctx, now, 72*time.Hour, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}

	got := run("forecasts")
	t.Logf("\n%s", got)
	for _, want := range []string{"nvr-12", "disk-space /srv", "disk full", "5 days", "critical", "+3%/day", "(8 days)"} {
		if !strings.Contains(got, want) {
			t.Errorf("forecasts lacks %q:\n%s", want, got)
		}
	}
	if got := run("forecasts", "--device", er.DeviceID); !strings.Contains(got, "disk-space /srv") {
		t.Errorf("device forecasts:\n%s", got)
	}
	c.json = true
	if got := run("forecasts"); !strings.Contains(got, `"what": "disk full"`) {
		t.Errorf("json:\n%s", got)
	}
}
