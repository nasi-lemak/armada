package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestIncidentsCommand(t *testing.T) {
	list := []api.Incident{}
	var acked api.BulkAckRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/incidents":
			json.NewEncoder(w).Encode(list)
		case "POST /api/v1/alerts/ack":
			json.NewDecoder(r.Body).Decode(&acked)
			json.NewEncoder(w).Encode(api.BulkAckResult{Acked: acked.IDs[1:], Skipped: []api.BulkAckSkip{{ID: acked.IDs[0], Reason: "this alert is no longer firing"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "t", out: &out}
		err := c.run(append([]string{"incidents"}, args...))
		return out.String(), err
	}
	if out, err := run(); err != nil || !strings.Contains(out, "No firing alerts") {
		t.Fatalf("empty: %q %v", out, err)
	}
	list = []api.Incident{{Key: "rul_s/site=sg", Title: "Site down", Severity: "critical", Summary: "3 of 4 devices at site=sg are offline",
		Alerts: 4, Acked: 1, Devices: 23, DeviceNames: []string{"kiosk-1", "kiosk-2"}, StartedAt: time.Now().Add(-5 * time.Minute),
		AlertIDs: []string{"alr_1", "alr_2", "alr_3", "alr_4"}}}
	out, err := run()
	for _, want := range []string{"critical Site down — 4 alerts, 23 devices, started 5m ago, 1 acknowledged", "3 of 4 devices at site=sg",
		"devices: kiosk-1, kiosk-2 and 21 more", "key: rul_s/site=sg"} {
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q (%v)", want, out, err)
		}
	}
	out, err = run("--ack", "rul_s/site=sg", "--note", "ISP ticket")
	if err != nil || acked.Note != "ISP ticket" || len(acked.IDs) != 4 || !strings.Contains(out, "Acknowledged 3 alerts.") ||
		!strings.Contains(out, "skipped alr_1: this alert is no longer firing") {
		t.Fatalf("ack: %q %v %+v", out, err, acked)
	}
	if _, err := run("--ack", "nope"); err == nil || !strings.Contains(err.Error(), `no firing incident "nope"`) {
		t.Fatalf("unknown key: %v", err)
	}
}
