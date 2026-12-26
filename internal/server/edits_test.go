package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Two people open the same object; the second to save is told, instead of
// undoing what the first did.
func TestEditsDontOverwrite(t *testing.T) {
	srv, ts := setup(t)
	// Each look at the clock is later than the last; deliveries in the
	// background look too.
	start, looks := time.Now(), atomic.Int64{}
	srv.now = func() time.Time { return start.Add(time.Duration(looks.Add(1)) * 5 * time.Millisecond) }
	put := func(path, based string, body map[string]any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("PUT", ts.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+admin)
		if based != "" {
			req.Header.Set(updatedAtHeader, based)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	var ch map[string]any
	if code := call(t, ts, admin, "POST", "/api/v1/channels", map[string]any{"name": "hook", "type": "webhook", "webhook": map[string]any{"url": "https://example.com/x"}}, &ch); code != 201 {
		t.Fatal(code)
	}
	seen := map[string]bool{"channels": true}
	created := map[string]map[string]any{"channels": ch}
	for kind, body := range map[string]map[string]any{
		"alert-rules":       {"name": "r", "enabled": true, "condition": api.ConditionDeviceOffline, "channels": []any{ch["id"]}},
		"cert-policies":     {"name": "p", "enabled": true, "renew_days": 30},
		"event-hooks":       {"name": "h", "url": "https://example.com/h", "enabled": true},
		"scheduled-actions": {"name": "s", "operation": "reboot", "all": true, "at": "03:00", "enabled": true},
		"service-plans":     {"name": "sp", "every": 6, "unit": "months", "enabled": true},
		"config-profiles":   {"name": "c", "kind": api.ConfigAndroidApp, "target": "com.example.kiosk", "values": map[string]any{"a": "b"}, "enabled": true},
		"groups":            {"name": "g", "labels": map[string]string{"a": "b"}},
		"monitors":          {"name": "m", "enabled": true, "check": map[string]any{"type": "tcp", "target": "a:1"}},
		"self-healing":      {"name": "f", "enabled": true, "check": "service x", "fix": map[string]any{"type": api.FixRestartService, "service": "x"}},
	} {
		var o map[string]any
		if code := call(t, ts, admin, "POST", "/api/v1/"+kind, body, &o); code != 201 {
			t.Errorf("create %s: %d", kind, code)
			continue
		}
		seen[kind], created[kind] = true, o
	}
	for kind, o := range created {
		path := "/api/v1/" + kind + "/" + o["id"].(string)
		based, _ := o["updated_at"].(string)
		if based == "" {
			t.Errorf("%s: no updated_at", kind)
			continue
		}
		// The first saves, and may go on editing from the answer.
		o["name"] = "first"
		if code, msg := put(path, based, o); code != 200 {
			t.Errorf("%s: first save: %d %s", kind, code, msg)
			continue
		}
		o["name"] = "second"
		if code, msg := put(path, based, o); code != 409 || !strings.Contains(msg, "someone else changed this") {
			t.Errorf("%s: second save: %d %s", kind, code, msg)
		}
		// Scripts that don't say what they saw replace it, as ever.
		if code, msg := put(path, "", o); code != 200 {
			t.Errorf("%s: without the header: %d %s", kind, code, msg)
		}
		if code, _ := put(path, "yesterday", o); code != 400 {
			t.Errorf("%s: nonsense in the header: %d", kind, code)
		}
		if code, _ := put("/api/v1/"+kind+"/nothere", based, o); code != 404 {
			t.Errorf("%s: unknown object: %d", kind, code)
		}
	}
	for kind := range editables {
		if !seen[strings.TrimSuffix(kind, "/{id}")] {
			t.Errorf("%s isn't tested", kind)
		}
	}
}
