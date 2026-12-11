package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestAttentionCommand(t *testing.T) {
	a := api.Attention{CustomerLabel: "customer"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/attention" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(a)
	}))
	defer ts.Close()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "t", out: &out}
		err := c.run(append([]string{"attention"}, args...))
		return out.String(), err
	}

	if out, err := run(); err != nil || !strings.Contains(out, "Nothing needs attention") {
		t.Fatalf("empty: %q %v", out, err)
	}
	a.Items = []api.AttentionItem{{Kind: "approval", Severity: api.AttentionWarning, Title: "1 rollout waiting for approval", Action: "Ask another operator."}}
	if out, err := run(); err != nil || !strings.Contains(out, "! warning  1 rollout waiting for approval") || !strings.Contains(out, "→ Ask another operator.") {
		t.Fatalf("warning only: %q %v", out, err)
	}
	if _, err := run("--strict"); err == nil {
		t.Fatal("--strict with an item: no error")
	}
	a.Items = append([]api.AttentionItem{{Kind: "offline", Severity: api.AttentionCritical, Title: "2 devices offline",
		Detail: "Every device of globex is offline", Customers: []string{"globex"}, Action: "Contact the site."}}, a.Items...)
	a.Customers = []api.CustomerImpact{{Customer: "globex", Devices: 2, Offline: 2}, {Customer: "acme", Devices: 3, Alerts: 1}}
	out, err := run()
	if err == nil || !strings.Contains(err.Error(), "1 critical item") {
		t.Fatalf("critical: no error (%v)", err)
	}
	for _, want := range []string{"✗ critical 2 devices offline", "customers: globex", "Most affected"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !regexp.MustCompile(`(?m)^globex\s+2\s+2\s+0\s+0\s+0$`).MatchString(out) {
		t.Errorf("customer table:\n%s", out)
	}
}
