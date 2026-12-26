package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestConfigApplyDryRun(t *testing.T) {
	var asked api.ConfigPreviewRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/config-profiles":
			json.NewEncoder(w).Encode([]api.ConfigProfile{{ID: "cfg_1", Name: "Kiosk"}})
		case "POST /api/v1/config-profiles/preview":
			json.NewDecoder(r.Body).Decode(&asked)
			json.NewEncoder(w).Encode(api.ConfigPreview{Matched: 5, Change: 4, Same: 1, Trial: []api.ConfigPreviewDevice{{Name: "kiosk-3"}}, Diff: "+volume = 5\n",
				Checks: []api.PreviewCheck{{Severity: "warning", Title: "Another profile wins on 1 device", Count: 1, DeviceNames: []string{"kiosk-1"}}}})
		default:
			t.Errorf("a dry run called %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()
	file := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(file, []byte(`{"name":"kiosk","kind":"files","target":"kiosk","files":[{"name":"a","content":"volume = 5\n"}]}`), 0o600)
	var out bytes.Buffer
	c := &cli{server: ts.URL, token: "t", out: &out}
	if err := c.run([]string{"config", "apply", "-f", file, "--try", "2", "--for", "30m", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"for 5 devices; 0 would get it, 4 change", "warning: Another profile wins on 1 device\n  kiosk-1", "tried first on: kiosk-3", "+volume = 5", "nothing was saved"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if asked.Profile.ID != "cfg_1" || !asked.Profile.Enabled || asked.Profile.Trial == nil || asked.Profile.Trial.Devices != 2 || asked.Profile.Trial.Minutes != 30 {
		t.Errorf("asked: %+v", asked.Profile)
	}
}
