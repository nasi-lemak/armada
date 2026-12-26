package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestSupportBundle(t *testing.T) {
	_, ts := setup(t)
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": "acme"}}, &tok)
	var er api.EnrollResponse
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: "till 04/b", Info: api.DeviceInfo{OS: "linux"}}, &er)
	call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, Packages: map[string]string{"myapp": "1.0.0"}}, nil)
	// Logs fetched earlier: in the bundle.
	var act api.Action
	call(t, ts, admin, "POST", "/api/v1/devices/"+er.DeviceID+"/actions", api.CreateActionRequest{Type: api.ActionLogs, Args: []string{"journal", "unit=armada-agent"}}, &act)
	if code := call(t, ts, er.DeviceKey, "POST", "/api/v1/agent/actions/"+act.ID+"/result", api.ActionResult{Status: api.ActionSucceeded, Output: "agent: check-in failed: timeout\nconnecting with password=hunter2"}, nil); code >= 300 {
		t.Fatalf("action result: %d", code)
	}

	get := func(token string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/devices/"+er.DeviceID+"/support-bundle", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, body := get(admin)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/zip" ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), `filename="armada-till-04-b-`) {
		t.Fatalf("bundle: %d %v", resp.StatusCode, resp.Header)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
	}
	for _, name := range []string{"README.txt", "device.json", "events.json", "alerts.json", "updates.json", "config.json", "outages.json",
		"health-history.json", "certificates.json", "actions.json"} {
		if _, ok := files[name]; !ok {
			t.Errorf("missing %s", name)
		}
	}
	if !strings.Contains(files["README.txt"], "support bundle for till 04/b ("+er.DeviceID+")") {
		t.Errorf("README: %s", files["README.txt"])
	}
	var dev api.Device
	if err := json.Unmarshal([]byte(files["device.json"]), &dev); err != nil || dev.Packages["myapp"] != "1.0.0" || dev.Status != api.DeviceOnline {
		t.Errorf("device.json: %v %+v", err, dev)
	}
	if strings.Contains(files["device.json"], er.DeviceKey) {
		t.Error("the device key is in the bundle")
	}
	if !strings.Contains(files["actions.json"], "check-in failed: timeout") {
		t.Errorf("actions.json: %s", files["actions.json"])
	}
	if strings.Contains(files["actions.json"], "hunter2") || !strings.Contains(files["README.txt"], "(1 place)") {
		t.Errorf("a password in the output is in the bundle: %s\n%s", files["actions.json"], files["README.txt"])
	}
	if !strings.Contains(files["events.json"], "device.enrolled") {
		t.Errorf("events.json: %.300s", files["events.json"])
	}

	// Recorded, with who took it.
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type=device.support_bundle", nil, &evs)
	if len(evs) != 1 || evs[0].DeviceID != er.DeviceID {
		t.Errorf("events: %+v", evs)
	}

	// Viewers can't; another customer's support user can't see the device.
	for email, u := range map[string]api.CreateUserRequest{
		"viewer@vendor.com": {Role: api.RoleViewer},
		"help@globex.com":   {Role: api.RoleSupport, Scope: api.Selector{Labels: map[string]string{"customer": "globex"}}},
		"help@acme.com":     {Role: api.RoleSupport, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}},
	} {
		u.Email, u.Password = email, "long-password-1"
		call(t, ts, admin, "POST", "/api/v1/users", u, nil)
	}
	login := func(email string) string {
		var lr api.LoginResponse
		call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: email, Password: "long-password-1"}, &lr)
		return lr.Token
	}
	for email, want := range map[string]int{"viewer@vendor.com": 403, "help@globex.com": 404, "help@acme.com": 200} {
		if resp, _ := get(login(email)); resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", email, resp.StatusCode, want)
		}
	}
}
