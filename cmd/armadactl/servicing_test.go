package main

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// armadactl service against a real server: a plan by name, what is due,
// recording work with a checklist, postponing and history.
func TestServiceCommands(t *testing.T) {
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
	t.Cleanup(func() { ts.Close(); srv.Close() })
	out := &syncBuffer{}
	c := &cli{server: ts.URL, token: token, out: out, errOut: &syncBuffer{}}
	try := func(args ...string) (string, error) {
		start := len(out.String())
		err := c.run(args)
		return out.String()[start:], err
	}
	run := func(want string, args ...string) string {
		t.Helper()
		got, err := try(args...)
		if err != nil || !strings.Contains(got, want) {
			t.Fatalf("%v: %v\n%s\nwant %q", args, err, got, want)
		}
		return got
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if got, err := try(args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v\n%s\nwant an error with %q", args, err, got, want)
		}
	}
	var tok api.EnrollmentToken
	if err := c.do("POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok); err != nil {
		t.Fatal(err)
	}
	var er api.EnrollResponse
	if err := c.do("POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "till-3", Info: api.DeviceInfo{OS: "linux"}}, &er); err != nil {
		t.Fatal(err)
	}
	dev := er.DeviceID
	in := func(days int) string { return time.Now().UTC().AddDate(0, 0, days).Format(time.DateOnly) }

	refused("use a number of days", "service", "plan-create", "--name", "Clean", "--every", "often")
	run("every 6 months", "service", "plan-create", "--name", "Clean", "--every", "6 months", "--first-due", in(3),
		"--check", "Fans", "--check", "Fans: rear", "--check", "Screen")
	run("till-3", "service")
	run("in 3 days", "service", "due", "--plan", "Clean")
	run("enabled", "service", "plans")

	refused("needs a result for: Fans; Screen", "service", "done", dev, "--plan", "Clean", "--problem", "Fans: rear: rattles")
	refused("isn't on the checklist", "service", "done", dev, "--plan", "Clean", "--all-ok", "--skip", "Doors")
	refused("two results", "service", "done", dev, "--plan", "Clean", "--all-ok", "--skip", "Fans", "--problem", "Fans: x")
	refused("no service plan", "service", "done", dev, "--plan", "Polish", "--all-ok")
	refused("name the plan", "service", "done", dev, "--title", "x", "--all-ok")

	run("postponed to "+in(9), "service", "postpone", dev, "--plan", "Clean", "--until", in(9), "--reason", "shop closed")
	run("(postponed)", "service", "due")
	run("1 problem found", "service", "done", dev, "--plan", "Clean", "--all-ok", "--problem", "Fans: rear: rattles", "--by", "Lim", "--date", in(-1))
	run("Replaced the PSU done on "+in(0), "service", "done", dev, "--title", "Replaced the PSU")
	h := run("problem: Fans: rear: rattles", "service", "history", dev)
	for _, want := range []string{"Lim", "Clean postponed to", "Replaced the PSU"} {
		if !strings.Contains(h, want) {
			t.Errorf("history lacks %q:\n%s", want, h)
		}
	}
	if got := run("0 overdue, 0 due soon", "service", "due"); strings.Contains(got, "till-3") {
		t.Errorf("still due after the service:\n%s", got)
	}
	var ds api.DeviceServicing
	if err := c.do("GET", "/api/v1/devices/"+dev+"/servicing", nil, &ds); err != nil || len(ds.Records) != 3 {
		t.Fatalf("records: %v %+v", err, ds.Records)
	}
	if _, err := try("service", "record-delete", ds.Records[0].ID); err != nil {
		t.Fatal(err)
	}

	run("disabled", "service", "plan-disable", "Clean")
	run("0 devices under a service plan", "service", "due", "--all")
	run("enabled", "service", "plan-enable", "Clean")
	run("Clean", "service", "due", "--all")
	run("deleted Clean", "service", "plan-delete", "Clean")

	run("updated", "devices", "set", dev, "--purchased-on", "2025-01-02", "--warranty-until", in(10))
	run("Warranty: "+strings.Repeat(" ", 1)+in(10), "devices", "get", dev)
	run("in 10 days", "service", "due")
}
