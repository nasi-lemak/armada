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

// One incident: found by its key or by an alert of it, and a note added.
func TestIncidentCommand(t *testing.T) {
	var note api.IncidentNoteRequest
	started, ended := time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	det := api.IncidentDetail{
		Incident: api.Incident{Key: "k 1", Title: "Checks failing", Severity: "warning", Summary: "disk at 95%", Acked: 1, Devices: 25,
			Customers: []string{"acme"}, StartedAt: started, RunbookURL: "/#/runbooks/disk"},
		AlertList: []*api.Alert{{ID: "alr_1"}, {ID: "alr_2"}}, Firing: 1,
		Affected: []api.IncidentDevice{{ID: "dev_1", Name: "kiosk-1"}, {ID: "dev_2", Name: "kiosk-2", Recovered: true}},
		Common:   []api.CommonTrait{{Kind: "label", Name: "site", Value: "sg", Affected: 2, Others: 1}}, Compared: 40,
		Before: []api.IncidentChange{{Time: started, Title: "Updated to 2.0", Devices: 2, Actor: "noor"}},
		Notes:  []api.IncidentNote{{At: started, Author: "sam", Text: "looking\nstill", Shared: true}}}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/incidents":
			json.NewEncoder(w).Encode([]api.Incident{{Key: "k 1", AlertIDs: []string{"alr_1", "alr_2"}}})
		case "GET /api/v1/incidents/alr_1", "GET /api/v1/incidents/alr_old":
			json.NewEncoder(w).Encode(det)
		case "POST /api/v1/incidents/alr_1/notes":
			json.NewDecoder(r.Body).Decode(&note)
			json.NewEncoder(w).Encode(api.IncidentNote{ID: "n", Text: note.Text, Shared: note.Shared})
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
	out, err := run("k 1")
	for _, want := range []string{"warning: Checks failing", "Started 2h ago. 1 of 2 alerts still firing, 1 acknowledged.", "Customers: acme", "What to do: " + ts.URL + "/#/runbooks/disk",
		"Devices (25):", "kiosk-1  dev_1\n", "kiosk-2  dev_2  (recovered)", "label site = sg: 2 of 2 affected, 1 of 40 others", "Updated to 2.0, on 2 of the devices (noor)",
		"sam, shared with the customer\n    looking\n    still"} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("missing %q in %q (%v)", want, out, err)
		}
	}
	det.ResolvedAt, det.Firing = &ended, 0
	if out, err = run("alr_old"); err != nil || !strings.Contains(out, "Over since 1h ago; it started 2h ago.") || strings.Contains(out, "(recovered)") {
		t.Errorf("a past incident: %q %v", out, err)
	}
	if out, err = run("k 1", "--note", "cleared the logs", "--share"); err != nil || note.Text != "cleared the logs" || !note.Shared || !strings.Contains(out, "the customer sees it too") {
		t.Errorf("shared note: %q %v %+v", out, err, note)
	}
	note = api.IncidentNoteRequest{}
	if out, err = run("k 1", "--note", "restarted it"); err != nil || note.Shared || !strings.Contains(out, "for staff only") {
		t.Errorf("note: %q %v %+v", out, err, note)
	}
	note = api.IncidentNoteRequest{}
	for _, bad := range [][]string{{"--note", "x"}, {"k 1", "--share"}, {"k", "1"}, {"k 1", "--ack", "k 1"}, {"nope"}} {
		if out, err := run(bad...); err == nil || note.Text != "" {
			t.Errorf("%q: accepted: %q", bad, out)
		}
	}
}
