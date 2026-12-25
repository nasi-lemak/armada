package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// plan, apply and export against a real server.
func TestDeclarativeConfig(t *testing.T) {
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
	run := func(args ...string) (string, error) {
		t.Helper()
		start := len(out.String())
		err := c.run(args)
		return out.String()[start:], err
	}
	ok := func(args ...string) string {
		t.Helper()
		got, err := run(args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, got)
		}
		return got
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("OPS_HOOK_SECRET", "s3cret-from-env")

	file1 := `{
  "version": 1,
  "groups": [{"name": "Singapore kiosks", "labels": {"site": "sg"}}],
  "channels": [{"name": "Ops", "type": "webhook", "webhook": {"url": "https://hooks.example.com/ops", "secret": "${OPS_HOOK_SECRET}"}}],
  "config_profiles": [{"name": "POS settings", "kind": "files", "target": "pos", "enabled": true,
    "selector": {"group": "Singapore kiosks"}, "files": [{"name": "pos.conf", "content": "mode=live\n"}]}],
  "monitors": [{"name": "POS API", "enabled": true, "selector": {"group": "Singapore kiosks"},
    "check": {"type": "http", "target": "http://127.0.0.1:8080/health"}}],
  "alert_rules": [{"name": "Kiosk offline", "enabled": true, "condition": "device_offline", "offline_minutes": 15,
    "selector": {"group": "Singapore kiosks"}, "channels": ["Ops"], "notify_resolved": true}],
  "service_plans": [{"name": "Clean fans", "enabled": true, "every": 6, "unit": "months", "checklist": ["Fans", "Vents"],
    "selector": {"group": "Singapore kiosks"}}]
}`
	f1 := write("armada.json", file1)

	// The plan lists six creations and changes nothing.
	got := ok("plan", "-f", f1)
	for _, want := range []string{`+ create device group "Singapore kiosks"`, `+ create channel "Ops"`, `+ create configuration profile "POS settings"`,
		`+ create monitor "POS API"`, `+ create alert rule "Kiosk offline"`, `+ create service plan "Clean fans"`, "Plan: 6 to create, 0 to change, 0 to delete."} {
		if !strings.Contains(got, want) {
			t.Errorf("plan lacks %q:\n%s", want, got)
		}
	}
	if _, err := run("plan", "-f", f1, "--detailed-exitcode"); !errors.Is(err, errChanges) {
		t.Errorf("--detailed-exitcode with changes: %v", err)
	}
	var groups []api.DeviceGroup
	if err := c.do("GET", "/api/v1/groups", nil, &groups); err != nil || len(groups) != 0 {
		t.Fatalf("plan created something: %v %+v", err, groups)
	}

	// Apply makes them, with references resolved to IDs.
	got = ok("apply", "-f", f1)
	if !strings.Contains(got, "Applied 6 changes.") {
		t.Errorf("apply:\n%s", got)
	}
	var chans []api.NotificationChannel
	var rules []api.AlertRule
	var monitors []api.Monitor
	c.do("GET", "/api/v1/groups", nil, &groups)
	c.do("GET", "/api/v1/channels", nil, &chans)
	c.do("GET", "/api/v1/alert-rules", nil, &rules)
	c.do("GET", "/api/v1/monitors", nil, &monitors)
	if len(groups) != 1 || len(chans) != 1 || len(rules) != 1 || len(monitors) != 1 {
		t.Fatalf("after apply: %d groups, %d channels, %d rules, %d monitors", len(groups), len(chans), len(rules), len(monitors))
	}
	r := rules[0]
	if r.Selector.Group != groups[0].ID || len(r.Channels) != 1 || r.Channels[0] != chans[0].ID || r.OfflineMinutes != 15 {
		t.Errorf("rule references: %+v (group %s, channel %s)", r, groups[0].ID, chans[0].ID)
	}
	if monitors[0].Selector.Group != groups[0].ID {
		t.Errorf("monitor group: %+v", monitors[0].Selector)
	}
	if chans[0].Webhook == nil || chans[0].Webhook.Secret != "********" {
		t.Errorf("channel secret not stored: %+v", chans[0].Webhook)
	}

	// A second plan is clean: server defaults (the profile file's mode) and
	// secrets don't count as differences.
	if got := ok("plan", "-f", f1, "--detailed-exitcode"); !strings.Contains(got, "No changes") || !strings.Contains(got, "= 6 unchanged") {
		t.Errorf("second plan:\n%s", got)
	}

	// A field set elsewhere (not in the file) is kept through an update.
	r.RepeatMinutes = 30
	if err := c.do("PUT", "/api/v1/alert-rules/"+r.ID, r, nil); err != nil {
		t.Fatal(err)
	}
	if got := ok("plan", "-f", f1); !strings.Contains(got, "No changes") {
		t.Errorf("field outside the file shows as a change:\n%s", got)
	}
	f2 := write("armada2.json", strings.Replace(file1, `"offline_minutes": 15`, `"offline_minutes": 20`, 1))
	if got := ok("plan", "-f", f2); !strings.Contains(got, `~ update alert rule "Kiosk offline": offline_minutes`) || !strings.Contains(got, "Plan: 0 to create, 1 to change, 0 to delete.") {
		t.Errorf("update plan:\n%s", got)
	}
	ok("apply", "-f", f2)
	c.do("GET", "/api/v1/alert-rules", nil, &rules)
	if len(rules) != 1 || rules[0].ID != r.ID || rules[0].OfflineMinutes != 20 || rules[0].RepeatMinutes != 30 || len(rules[0].Channels) != 1 {
		t.Errorf("after update: %+v", rules)
	}

	// Export: names, not IDs; no server fields; secrets hidden; and it
	// plans clean against the server it came from.
	exported := ok("export")
	if strings.Contains(exported, `"id"`) || strings.Contains(exported, r.ID) || strings.Contains(exported, groups[0].ID) ||
		strings.Contains(exported, "created_at") || strings.Contains(exported, "s3cret") {
		t.Errorf("export has IDs, server fields or a secret:\n%s", exported)
	}
	var ex map[string]any
	if err := json.Unmarshal([]byte(exported), &ex); err != nil {
		t.Fatal(err)
	}
	exRule := ex["alert_rules"].([]any)[0].(map[string]any)
	if exRule["selector"].(map[string]any)["group"] != "Singapore kiosks" || exRule["channels"].([]any)[0] != "Ops" {
		t.Errorf("exported rule: %v", exRule)
	}
	if !strings.Contains(exported, "********") {
		t.Errorf("export lacks the hidden secret:\n%s", exported)
	}
	if got := ok("plan", "-f", write("exported.json", exported)); !strings.Contains(got, "No changes") {
		t.Errorf("export doesn't round-trip:\n%s", got)
	}

	// An exported file on a server without the channel: the hidden secret
	// can't be kept, so it is refused rather than set to ********.
	other := ok("export", "--only", "channels")
	if err := c.do("DELETE", "/api/v1/alert-rules/"+r.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.do("DELETE", "/api/v1/channels/"+chans[0].ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := run("apply", "-f", write("other.json", other)); err == nil || !strings.Contains(err.Error(), "no current secret to keep") {
		t.Errorf("redacted secret on create: %v", err)
	}
	ok("apply", "-f", f2) // and back
	c.do("GET", "/api/v1/alert-rules", nil, &rules)
	c.do("GET", "/api/v1/channels", nil, &chans)
	if len(rules) != 1 || len(chans) != 1 || rules[0].Channels[0] != chans[0].ID {
		t.Fatalf("recreated: %+v %+v", rules, chans)
	}

	// Left out of the file: kept unless --prune, and --prune only touches
	// the sections the file has.
	f3 := write("no-monitors.json", `{"groups": [{"name": "Singapore kiosks", "labels": {"site": "sg"}}], "monitors": []}`)
	if got := ok("plan", "-f", f3); !strings.Contains(got, "No changes") {
		t.Errorf("without --prune:\n%s", got)
	}
	got = ok("apply", "-f", f3, "--prune")
	if !strings.Contains(got, `- delete monitor "POS API"`) || !strings.Contains(got, "Applied 1 changes.") {
		t.Errorf("prune:\n%s", got)
	}
	c.do("GET", "/api/v1/monitors", nil, &monitors)
	c.do("GET", "/api/v1/alert-rules", nil, &rules)
	if len(monitors) != 0 || len(rules) != 1 {
		t.Errorf("after prune: %d monitors, %d rules", len(monitors), len(rules))
	}

	// Files that are refused before anything is read from the server.
	for _, tc := range []struct{ body, want string }{
		{`{"groups": [{"name": "a"}, {"name": "a"}]}`, `two device groups named "a"`},
		{`{"groups": [{"labels": {"site": "sg"}}]}`, "has no name"},
		{`{"groups": [{"name": "a", "id": "grp_1"}]}`, "leave id out"},
		{`{"users": []}`, `unknown section "users"`},
		{`{"channels": [{"name": "x", "type": "slack", "slack": {"webhook_url": "${NOT_SET_ANYWHERE}"}}]}`, "aren't set: NOT_SET_ANYWHERE"},
		{`{"groups": `, "unexpected EOF"},
	} {
		if _, err := run("plan", "-f", write("bad.json", tc.body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.body, err)
		}
	}

	// A reference to something that exists nowhere stops the apply at that
	// object; what came before it is made, and the message says so.
	bad := write("badref.json", `{"groups": [{"name": "Malaysia kiosks", "labels": {"site": "my"}}],
  "alert_rules": [{"name": "MY offline", "enabled": true, "condition": "device_offline", "selector": {"group": "Nowhere"}, "channels": ["Ops"]}]}`)
	_, err = run("apply", "-f", bad)
	if err == nil || !strings.Contains(err.Error(), "refers to Nowhere, which doesn't exist") || !strings.Contains(err.Error(), "1 of 2 changes made") {
		t.Errorf("bad reference: %v", err)
	}
	// Two groups with the name a rule refers to: which one is meant can't
	// be told, so apply stops instead of picking one.
	if err := c.do("POST", "/api/v1/groups", map[string]any{"name": "Malaysia kiosks", "labels": map[string]string{"site": "my2"}}, nil); err != nil {
		t.Fatal(err)
	}
	_, err = run("apply", "-f", write("ambiguous.json", `{"alert_rules": [{"name": "MY offline", "enabled": true, "condition": "device_offline", "selector": {"group": "Malaysia kiosks"}, "channels": ["Ops"]}]}`))
	if err == nil || !strings.Contains(err.Error(), "refers to Malaysia kiosks, and the server has two") {
		t.Errorf("ambiguous reference: %v", err)
	}
	if _, err = run("plan", "-f", bad); err == nil || !strings.Contains(err.Error(), `two device groups named "Malaysia kiosks"`) {
		t.Errorf("duplicate on the server: %v", err)
	}
	// Server-side validation errors come through too.
	_, err = run("apply", "-f", write("invalid.json", `{"alert_rules": [{"name": "Kiosk offline", "enabled": true, "condition": "no_such_thing", "channels": ["Ops"]}]}`))
	if err == nil || !strings.Contains(err.Error(), "condition must be one of") {
		t.Errorf("invalid rule: %v", err)
	}

	// Site caches have no update: a change removes and adds the cache.
	var tok api.EnrollmentToken
	if err := c.do("POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok); err != nil {
		t.Fatal(err)
	}
	var er api.EnrollResponse
	if err := c.do("POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "sg-gw", Info: api.DeviceInfo{OS: "linux"}}, &er); err != nil {
		t.Fatal(err)
	}
	cache := `{"artifact_caches": [{"name": "SG cache", "device_id": "` + er.DeviceID + `", "url": "http://10.9.0.2:8089", "serves": {"site": "sg"}}]}`
	ok("apply", "-f", write("cache.json", cache))
	var caches []api.ArtifactCache
	c.do("GET", "/api/v1/artifact-caches", nil, &caches)
	if len(caches) != 1 {
		t.Fatalf("caches: %+v", caches)
	}
	moved := write("cache2.json", strings.Replace(cache, "10.9.0.2", "10.9.0.3", 1))
	if got := ok("plan", "-f", moved); !strings.Contains(got, `± replace site cache "SG cache"`) || !strings.Contains(got, "url changed") {
		t.Errorf("cache plan:\n%s", got)
	}
	ok("apply", "-f", moved)
	var after []api.ArtifactCache
	c.do("GET", "/api/v1/artifact-caches", nil, &after)
	if len(after) != 1 || after[0].ID == caches[0].ID || after[0].URL != "http://10.9.0.3:8089" {
		t.Errorf("cache after replace: %+v (was %s)", after, caches[0].ID)
	}
	if got := ok("plan", "-f", moved); !strings.Contains(got, "No changes") {
		t.Errorf("cache plan after replace:\n%s", got)
	}
}
