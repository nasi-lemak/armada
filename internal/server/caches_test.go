package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// Site caches: who registers them, which devices are told about them, and
// what a cache may fetch.
func TestArtifactCaches(t *testing.T) {
	_, ts := setup(t)
	info := api.DeviceInfo{OS: "linux", Arch: "amd64"}
	type dev struct{ id, key string }
	enroll := func(name string, labels map[string]string) dev {
		t.Helper()
		var tok api.EnrollmentToken
		call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: labels}, &tok)
		var er api.EnrollResponse
		if c := call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: info}, &er); c != 200 {
			t.Fatalf("enroll %s: %d", name, c)
		}
		return dev{er.DeviceID, er.DeviceKey}
	}
	beat := func(d dev, cache *api.CacheReport) api.HeartbeatResponse {
		t.Helper()
		var hr api.HeartbeatResponse
		if c := call(t, ts, d.key, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: info, Packages: map[string]string{}, Cache: cache}, &hr); c != 200 {
			t.Fatalf("heartbeat: %d", c)
		}
		return hr
	}
	acme := map[string]string{"customer": "acme", "site": "orchard"}
	box := enroll("orchard-cache", acme)
	tills := []dev{enroll("till-1", acme), enroll("till-2", acme)}
	other := enroll("globex-till", map[string]string{"customer": "globex", "site": "orchard"}) // same site label, another customer
	elsewhere := enroll("till-9", map[string]string{"customer": "acme", "site": "harbour"})

	add := func(token string, req api.ArtifactCacheRequest, want int) api.ArtifactCache {
		t.Helper()
		var c api.ArtifactCache
		if got := call(t, ts, token, "POST", "/api/v1/artifact-caches", req, &c); got != want {
			t.Fatalf("add %+v: %d, want %d", req, got, want)
		}
		return c
	}
	good := api.ArtifactCacheRequest{Name: "Orchard", DeviceID: box.id, URL: "http://10.0.4.2:8089/", Serves: map[string]string{"site": "orchard"}}
	for _, bad := range []api.ArtifactCacheRequest{
		{Name: "", DeviceID: box.id, URL: good.URL, Serves: good.Serves},
		{Name: "x", DeviceID: box.id, URL: "ftp://10.0.4.2", Serves: good.Serves},
		{Name: "x", DeviceID: box.id, URL: "http://user:pw@10.0.4.2", Serves: good.Serves},
		{Name: "x", DeviceID: box.id, URL: "http://10.0.4.2?x=1", Serves: good.Serves},
		{Name: "x", DeviceID: box.id, URL: good.URL},
		{Name: "x", DeviceID: "dev_nope", URL: good.URL, Serves: good.Serves},
	} {
		add(admin, bad, 400)
	}
	// A cache on acme's device can't be pointed at globex's devices.
	add(admin, api.ArtifactCacheRequest{Name: "x", DeviceID: box.id, URL: good.URL, Serves: map[string]string{"customer": "globex"}}, 409)

	// Operators (even fleet-wide) don't register caches: admins do.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "ops@msp.example", Role: api.RoleOperator, Password: "long-password-1"}, nil)
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "ops@msp.example", Password: "long-password-1"}, &lr)
	add(lr.Token, good, 403)

	c := add(admin, good, 201)
	if c.URL != "http://10.0.4.2:8089" || c.DeviceName != "orchard-cache" {
		t.Fatalf("registered %+v", c)
	}
	add(admin, good, 409) // one per device

	// Nothing offered yet: no update, so no caches. Offer one.
	rel := uploadFor(t, ts, "app", "1.0.0", "linux", "amd64")
	if code := call(t, ts, admin, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel.ID,
		Selector: api.Selector{Labels: map[string]string{"app": "yes"}}, Strategy: &api.Strategy{Stages: []int{100}}}, nil); code != 201 {
		t.Fatalf("deploy: %d", code)
	}
	for _, d := range append([]dev{box, other, elsewhere}, tills...) {
		call(t, ts, admin, "PATCH", "/api/v1/devices/"+d.id, map[string]any{"set_labels": map[string]string{"app": "yes"}}, nil)
	}
	cacheFetch := func(d dev, sha string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agent/cache/artifacts/"+sha, nil)
		req.Header.Set("Authorization", "Bearer "+d.key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Before any device it serves is offered the file, the cache can't fetch it.
	if code, body := cacheFetch(box, rel.SHA256); code != 403 {
		t.Fatalf("cache fetch before an offer: %d %s", code, body)
	}
	// The globex till is offered it first: still not one the cache serves.
	if hr := beat(other, nil); hr.Update == nil || len(hr.Update.Caches) != 0 {
		t.Fatalf("another customer's device: %+v", hr.Update)
	}
	if code, _ := cacheFetch(box, rel.SHA256); code != 403 {
		t.Fatalf("cache fetch for another customer's device: %d", code)
	}
	if hr := beat(elsewhere, nil); hr.Update == nil || len(hr.Update.Caches) != 0 {
		t.Fatalf("a device at another site: %+v", hr.Update)
	}
	hr := beat(tills[0], nil)
	if hr.Update == nil || len(hr.Update.Caches) != 1 || hr.Update.Caches[0] != "http://10.0.4.2:8089" {
		t.Fatalf("served device's update: %+v", hr.Update)
	}
	if hr := beat(box, &api.CacheReport{Listen: ":8089", Files: 0, MaxBytes: 1 << 30}); hr.Update == nil || len(hr.Update.Caches) != 0 {
		t.Fatalf("the cache itself is not sent to itself: %+v", hr.Update)
	}
	// Now the cache can fetch it; other devices and unknown files can't.
	if code, body := cacheFetch(box, rel.SHA256); code != 200 || len(body) == 0 {
		t.Fatalf("cache fetch: %d", code)
	}
	if code, _ := cacheFetch(tills[1], rel.SHA256); code != 403 {
		t.Fatalf("a device that isn't a cache: %d", code)
	}
	if code, _ := cacheFetch(box, strings.Repeat("ab", 32)); code != 403 {
		t.Fatalf("unknown file: %d", code)
	}
	if code, _ := cacheFetch(box, "../../etc"); code != 400 && code != 404 {
		t.Fatalf("bad name: %d", code)
	}

	var list []api.ArtifactCache
	call(t, ts, admin, "GET", "/api/v1/artifact-caches", nil, &list)
	if len(list) != 1 || list[0].Devices != 2 || !list[0].Online || list[0].Report == nil || list[0].Report.Listen != ":8089" {
		t.Fatalf("list: %+v", list)
	}
	// Client accounts don't see the fleet's caches.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Role: api.RoleViewer,
		Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}, Password: "long-password-1"}, nil)
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "long-password-1"}, &lr)
	if code := call(t, ts, lr.Token, "GET", "/api/v1/artifact-caches", nil, nil); code != 403 {
		t.Fatalf("client lists caches: %d", code)
	}

	// Removed: devices download from the server again.
	if code := call(t, ts, admin, "DELETE", "/api/v1/artifact-caches/"+c.ID, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if hr := beat(tills[1], nil); hr.Update == nil || len(hr.Update.Caches) != 0 {
		t.Fatalf("after removal: %+v", hr.Update)
	}
	if code, _ := cacheFetch(box, rel.SHA256); code != 403 {
		t.Fatalf("removed cache fetch: %d", code)
	}
}
