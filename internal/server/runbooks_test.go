package server

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/web"
)

// Every alert condition has a runbook with every tier.
func TestRunbooksCoverEveryCondition(t *testing.T) {
	for _, c := range allConditions {
		rb, ok := readRunbook(c)
		if !ok {
			t.Errorf("no runbook for %s: add web/runbooks/%s.md", c, c)
			continue
		}
		for _, section := range []string{"## What it means", "(L0)", "(L1, support)", "(L2, operator)", "(L3, engineering)", "(L4)"} {
			if !strings.Contains(rb.Markdown, section) {
				t.Errorf("runbook %s lacks %q", c, section)
			}
		}
	}
	files, _ := fs.Glob(web.Runbooks, "runbooks/*.md")
	if len(files) != len(allConditions) {
		t.Errorf("%d runbooks for %d conditions", len(files), len(allConditions))
	}
	if _, ok := readRunbook("../web"); ok {
		t.Error("runbook names can climb out of the folder")
	}
}

func TestRunbookLinks(t *testing.T) {
	s, ts := setupWith(t, func(c *Config) { c.Android.PublicURL = "https://fleet.example.com" })
	var list []runbook
	if code := call(t, ts, admin, "GET", "/api/v1/runbooks", nil, &list); code != 200 || len(list) != len(allConditions) {
		t.Fatalf("list: %d %d", code, len(list))
	}
	var rb runbook
	if code := call(t, ts, admin, "GET", "/api/v1/runbooks/device_offline", nil, &rb); code != 200 || rb.Title != "Device offline" || !strings.Contains(rb.Markdown, "First checks") {
		t.Fatalf("get: %d %+v", code, rb)
	}
	if code := call(t, ts, admin, "GET", "/api/v1/runbooks/nope", nil, nil); code != 404 {
		t.Errorf("missing runbook: %d", code)
	}
	builtin := &api.AlertRule{Condition: api.ConditionDeviceOffline}
	if got := runbookURL(builtin, s.cfg.Android.PublicURL); got != "https://fleet.example.com/#/runbooks/device_offline" {
		t.Errorf("built-in link %q", got)
	}
	own := &api.AlertRule{Condition: api.ConditionHealth, RunbookURL: "https://wiki.example.com/armada/health"}
	if got := runbookURL(own, s.cfg.Android.PublicURL); got != own.RunbookURL {
		t.Errorf("own link %q", got)
	}
	// Rules take only web links.
	for _, bad := range []string{"javascript:alert(1)", "ftp://x/y", "wiki/page"} {
		if code := call(t, ts, admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "x", Condition: api.ConditionHealth, Enabled: true, RunbookURL: bad}, nil); code != 400 {
			t.Errorf("runbook_url %q: %d", bad, code)
		}
	}
}
