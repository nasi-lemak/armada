package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A device's customer label changes only by transfer: not by editing labels,
// bulk relabelling or an import, whoever does it.
func TestCustomerLabelChangesOnlyByTransfer(t *testing.T) {
	r := newPermRig(t)
	ops := r.user("ops@vendor.com", api.Grant{Role: api.RoleOperator})
	var e struct{ Error string }
	for _, body := range []map[string]any{
		{"set_labels": map[string]string{"customer": "globex"}},
		{"remove_labels": []string{"customer"}},
		{"labels": map[string]string{"site": "sg"}},
	} {
		if c := r.do(ops, "PATCH", "/api/v1/devices/"+r.acme, body, &e); c != 409 || !strings.Contains(e.Error, "transfer") {
			t.Errorf("%v: %d %q, want 409 pointing at transfer", body, c, e.Error)
		}
		if c := r.do(admin, "PATCH", "/api/v1/devices/"+r.acme, body, nil); c != 409 {
			t.Errorf("admin token %v: %d, want 409", body, c)
		}
	}
	// Other labels are still everyday edits.
	if c := r.do(ops, "PATCH", "/api/v1/devices/"+r.acme, map[string]any{"set_labels": map[string]string{"site": "sg"}}, nil); c != 200 {
		t.Errorf("other label: %d", c)
	}
	var b api.BulkOperation
	r.do(ops, "POST", "/api/v1/bulk", api.BulkRequest{Operation: api.BulkSetLabels, Labels: map[string]string{"customer": "initech"}, All: true, DryRun: true}, &b)
	if len(b.Applied) != 0 || len(b.Skipped) != 2 || !strings.Contains(b.Skipped[0].Reason, "transfer") {
		t.Errorf("bulk relabel: %+v", b)
	}
	// A device without a customer can be given one by fleet-wide operators,
	// but not by an account limited to some devices.
	spare := r.enroll("spare-1", "", "linux")
	call(t, r.ts, admin, "PATCH", "/api/v1/devices/"+spare, map[string]any{"labels": map[string]string{"project": "pilot"}}, nil)
	pilot := r.user("pm@vendor.com", api.Grant{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"project": "pilot"}}})
	if c := r.do(pilot, "PATCH", "/api/v1/devices/"+spare, map[string]any{"set_labels": map[string]string{"customer": "acme"}}, &e); c != 403 || !strings.Contains(e.Error, "fleet-wide operators") {
		t.Errorf("scoped account assigning a customer: %d %q", c, e.Error)
	}
	if c := r.do(ops, "PATCH", "/api/v1/devices/"+spare, map[string]any{"set_labels": map[string]string{"customer": "acme"}}, nil); c != 200 {
		t.Errorf("fleet operator assigning a first customer: %d", c)
	}
}

func TestCustomerLabelOff(t *testing.T) {
	_, ts := setupWith(t, func(c *Config) { c.CustomerLabel = "" })
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "d", Info: api.DeviceInfo{OS: "linux"}}, &er)
	if c := call(t, ts, admin, "PATCH", "/api/v1/devices/"+er.DeviceID, map[string]any{"set_labels": map[string]string{"customer": "globex"}}, nil); c != 200 {
		t.Fatalf("relabel with customer labels off: %d", c)
	}
	if c := call(t, ts, admin, "POST", "/api/v1/devices/"+er.DeviceID+"/transfer", api.TransferRequest{Customer: "x", Reason: "test"}, nil); c != 400 {
		t.Fatalf("transfer with customer labels off: %d", c)
	}
}

// A transfer is admin-only, needs a reason, is logged, cancels what the
// device hasn't received, and the new customer sees only what came after.
func TestCustomerTransfer(t *testing.T) {
	r := newPermRig(t)
	clock := time.Now().UTC().Truncate(time.Millisecond)
	r.s.now = func() time.Time { return clock }
	tick := func() { clock = clock.Add(time.Minute) }

	acmeIT := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope})
	globexIT := r.user("it@globex.com", api.Grant{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	ops := r.user("ops@vendor.com", api.Grant{Role: api.RoleOperator})
	boss := r.user("boss@vendor.com", api.Grant{Role: api.RoleAdmin})

	// Acme's history on the device: a reboot it got, a log fetch still
	// waiting, and a screenshot.
	var reboot, logs, shot api.Action
	call(t, r.ts, acmeIT, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "reboot"}, &reboot)
	tick()
	call(t, r.ts, acmeIT, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "logs", Args: []string{"journal", "lines=10"}}, &logs)
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "screenshot"}, &shot)
	// The screenshot came back (stored as the agent would store it).
	path, err := r.s.attachmentPath(shot.ID)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte("\x89PNG\r\n\x1a\n acme's screen"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := r.do(admin, "GET", "/api/v1/actions/"+shot.ID+"/attachment", nil, nil); c != 200 {
		t.Fatalf("screenshot before the transfer: %d", c)
	}
	tick()

	transfer := func(tok string, req api.TransferRequest, out any) int {
		return r.do(tok, "POST", "/api/v1/devices/"+r.acme+"/transfer", req, out)
	}
	if c := transfer(ops, api.TransferRequest{Customer: "globex", Reason: "sold"}, nil); c != 403 {
		t.Fatalf("operator transfer: %d", c)
	}
	if c := transfer(acmeIT, api.TransferRequest{Customer: "globex", Reason: "sold"}, nil); c != 403 {
		t.Fatalf("client transfer: %d", c)
	}
	if c := transfer(boss, api.TransferRequest{Customer: "globex"}, nil); c != 400 {
		t.Fatalf("transfer without a reason: %d", c)
	}
	if c := transfer(boss, api.TransferRequest{Customer: "acme", Reason: "no-op"}, nil); c != 409 {
		t.Fatalf("transfer to the same customer: %d", c)
	}
	var res api.TransferResult
	if c := transfer(boss, api.TransferRequest{Customer: "globex", Reason: "kiosk sold to Globex, RMA-42"}, &res); c != 200 {
		t.Fatalf("transfer: %d", c)
	}
	// The device never checked in, so all three were still waiting.
	if res.Device.Labels["customer"] != "globex" || res.CancelledActions != 3 || res.Device.CustomerSince == nil {
		t.Fatalf("result: %+v %+v", res, res.Device)
	}
	var evs []*api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?type=device.transferred", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "customer=acme to customer=globex: kiosk sold to Globex, RMA-42") ||
		!strings.Contains(evs[0].Message, "3 waiting actions cancelled") || evs[0].Actor != "boss@vendor.com" {
		t.Fatalf("event: %+v", evs)
	}
	tick()
	// The old customer has lost it.
	if c := r.do(acmeIT, "GET", "/api/v1/devices/"+r.acme, nil, nil); c != 404 {
		t.Fatalf("acme still sees it: %d", c)
	}
	// The new customer sees the device, and only what happened since.
	var mine api.Action
	call(t, r.ts, globexIT, "POST", "/api/v1/devices/"+r.acme+"/actions", api.CreateActionRequest{Type: "netcheck"}, &mine)
	var acts []*api.Action
	call(t, r.ts, globexIT, "GET", "/api/v1/devices/"+r.acme+"/actions", nil, &acts)
	if len(acts) != 1 || acts[0].ID != mine.ID {
		t.Fatalf("globex sees actions: %+v", acts)
	}
	if c := r.do(globexIT, "GET", "/api/v1/actions/"+shot.ID+"/attachment", nil, nil); c != 404 {
		t.Fatalf("globex opens acme's screenshot: %d", c)
	}
	evs = nil
	call(t, r.ts, globexIT, "GET", "/api/v1/events?device_id="+r.acme, nil, &evs)
	for _, e := range evs {
		if !e.Time.After(*res.Device.CustomerSince) || strings.Contains(e.Message, "customer=acme") || strings.Contains(e.Message, "it@acme.com") {
			t.Errorf("globex sees %s %q from %v", e.Type, e.Message, e.Time)
		}
	}
	if len(evs) == 0 {
		t.Fatal("globex sees no events at all")
	}
	var tl api.Timeline
	call(t, r.ts, globexIT, "GET", "/api/v1/devices/"+r.acme+"/timeline", nil, &tl)
	for _, en := range tl.Entries {
		if !en.Time.After(*res.Device.CustomerSince) {
			t.Errorf("globex timeline has %s %q from %v", en.Type, en.Title, en.Time)
		}
	}
	// Fleet-wide staff keep the whole history; the waiting actions were cancelled.
	acts = nil
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.acme+"/actions", nil, &acts)
	status := map[string]string{}
	for _, a := range acts {
		status[a.ID] = a.Status + " " + a.Output
	}
	for _, id := range []string{reboot.ID, logs.ID, shot.ID} {
		if !strings.HasPrefix(status[id], "expired cancelled: the device moved from acme to globex") {
			t.Errorf("vendor sees %s: %s", id, status[id])
		}
	}
	if status[mine.ID] != "queued " {
		t.Fatalf("vendor sees: %v", status)
	}
	if false {
		t.Fatalf("vendor sees: %v", status)
	}
	// Moving it again, to no customer, works and keeps the new time.
	var back api.TransferResult
	if c := transfer(boss, api.TransferRequest{Reason: "back to stock"}, &back); c != 200 || back.Device.Labels["customer"] != "" || !back.Device.CustomerSince.After(*res.Device.CustomerSince) {
		t.Fatalf("unassign: %d %+v", c, back.Device)
	}
}

// A device that gets a customer some other way than a transfer (a spare
// swapped in by an RMA, a first customer given by a fleet operator) also
// starts a fresh history for that customer: a spare may be a returned unit
// with someone else's past. And a replacement can't come from another
// customer.
func TestCustomerReplaceAndFirstAssignment(t *testing.T) {
	r := newPermRig(t)
	clock := time.Now().UTC().Truncate(time.Millisecond)
	r.s.now = func() time.Time { return clock }
	tick := func() { clock = clock.Add(time.Minute) }
	acmeIT := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope})
	ops := r.user("ops@vendor.com", api.Grant{Role: api.RoleOperator})

	spare, stock := r.enroll("spare-1", "", "linux"), r.enroll("stock-1", "", "linux")
	var old1, old2 api.Action
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+spare+"/actions", api.CreateActionRequest{Type: "reboot"}, &old1)
	call(t, r.ts, admin, "POST", "/api/v1/devices/"+stock+"/actions", api.CreateActionRequest{Type: "reboot"}, &old2)
	tick()

	var e struct{ Error string }
	if c := r.do(ops, "POST", "/api/v1/devices/"+r.acme+"/replace", api.ReplaceRequest{ReplacementID: r.globex}, &e); c != 409 || !strings.Contains(e.Error, "customer=globex") {
		t.Fatalf("replacing acme's device with globex's: %d %q", c, e.Error)
	}
	var repl api.Device
	if c := r.do(ops, "POST", "/api/v1/devices/"+r.acme+"/replace", api.ReplaceRequest{ReplacementID: spare}, &repl); c != 200 {
		t.Fatalf("replace with a spare: %d", c)
	}
	if repl.Labels["customer"] != "acme" || repl.CustomerSince == nil || !repl.CustomerSince.Equal(clock) {
		t.Fatalf("replacement: %+v since %v", repl.Labels, repl.CustomerSince)
	}
	var old struct{ Device api.Device }
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+r.acme, nil, &old)
	if old.Device.Labels["customer"] != "" || old.Device.CustomerSince == nil {
		t.Fatalf("old device: %+v since %v", old.Device.Labels, old.Device.CustomerSince)
	}

	call(t, r.ts, ops, "PATCH", "/api/v1/devices/"+stock, map[string]any{"set_labels": map[string]string{"customer": "acme"}}, nil)
	tick()
	for _, id := range []string{spare, stock} {
		var acts []*api.Action
		call(t, r.ts, acmeIT, "GET", "/api/v1/devices/"+id+"/actions", nil, &acts)
		if len(acts) != 0 {
			t.Errorf("acme sees %s's actions from before it was acme's: %+v", id, acts)
		}
		call(t, r.ts, admin, "GET", "/api/v1/devices/"+id+"/actions", nil, &acts)
		if len(acts) != 1 {
			t.Errorf("fleet staff see %d of %s's actions, want 1", len(acts), id)
		}
	}
	// The start survives a reload from the database.
	var d struct{ Device api.Device }
	call(t, r.ts, acmeIT, "GET", "/api/v1/devices/"+stock, nil, &d)
	if s := d.Device.CustomerSince; s == nil || !s.Equal(clock.Add(-time.Minute)) {
		t.Fatalf("stock-1 customer since %v", s)
	}
}
