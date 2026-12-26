package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// awayRig is a server that can be stopped and started again on its data,
// with a clock the test sets.
type awayRig struct {
	t   *testing.T
	dir string
	now time.Time
	srv *Server
	url string
	do  func(token, method, path string, in, out any) int
}

func newAwayRig(t *testing.T) *awayRig {
	r := &awayRig{t: t, dir: t.TempDir(), now: time.Now().UTC().Truncate(time.Second)}
	r.start()
	return r
}

func (r *awayRig) start() {
	r.t.Helper()
	cfg := dirConfig(r.dir)
	cfg.RolloutApproval = ""
	cfg.clock = func() time.Time { return r.now }
	srv, err := New(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	r.t.Cleanup(ts.Close)
	r.srv, r.url = srv, ts.URL
	r.do = func(token, method, path string, in, out any) int { return call(r.t, ts, token, method, path, in, out) }
	r.t.Cleanup(func() { srv.Close() })
}

// text is a response's body, whatever its status.
func (r *awayRig) text(method, path, body string) string {
	req, _ := http.NewRequest(method, r.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func (r *awayRig) tick() {
	r.t.Helper()
	if err := r.srv.Tick(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *awayRig) beat(keys ...string) {
	r.t.Helper()
	for _, k := range keys {
		if code := r.do(k, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{}, nil); code != http.StatusOK {
			r.t.Fatalf("check-in: %d", code)
		}
	}
}

func (r *awayRig) enroll(name string) api.EnrollResponse {
	var tok api.EnrollmentToken
	var dev api.EnrollResponse
	r.do(admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	r.do("", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux", Arch: "amd64"}}, &dev)
	return dev
}

func (r *awayRig) status() string {
	var ds []*api.Device
	r.do(admin, "GET", "/api/v1/devices", nil, &ds)
	var out []string
	for _, d := range ds {
		out = append(out, d.Name+" "+d.Status)
	}
	return strings.Join(out, ", ")
}

func (r *awayRig) offlineAlerts() (names []string) {
	var as []*api.Alert
	r.do(admin, "GET", "/api/v1/alerts", nil, &as)
	for _, a := range as {
		if a.Status != api.AlertResolved {
			names = append(names, a.DeviceName)
		}
	}
	return names
}

func (r *awayRig) events(typ string) (out []*api.Event) {
	var es []*api.Event
	r.do(admin, "GET", "/api/v1/events?type="+typ, nil, &es)
	return es
}

// A server that was stopped for an hour doesn't know how its devices are:
// it doesn't call them offline, raise alerts or time out their updates
// before they had time to come back.
func TestServerWasStopped(t *testing.T) {
	r := newAwayRig(t)
	a, b := r.enroll("a"), r.enroll("b")
	r.enroll("gone")
	if code := r.do(admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 5, Enabled: true}, nil); code >= 300 {
		t.Fatalf("rule: %d", code)
	}
	r.now = r.now.Add(20 * time.Minute) // "gone" was offline before
	r.beat(a.DeviceKey, b.DeviceKey)
	r.tick()
	if got := r.offlineAlerts(); len(got) != 1 || got[0] != "gone" {
		t.Fatalf("alerts before: %v", got)
	}
	before := len(r.events("device.online"))
	r.srv.Close()

	r.now = r.now.Add(time.Hour)
	r.start()
	r.tick()
	if got := r.status(); got != "a unknown, b unknown, gone offline" {
		t.Errorf("right after the start: %s", got)
	}
	if got := r.offlineAlerts(); len(got) != 1 || got[0] != "gone" {
		t.Errorf("alerts right after the start: %v", got)
	}
	var sum api.FleetSummary
	r.do(admin, "GET", "/api/v1/summary", nil, &sum)
	if sum.Unknown != 2 || sum.Offline != 1 || sum.Online != 0 {
		t.Errorf("summary: %+v", sum)
	}
	if es := r.events("server.back"); len(es) != 1 || !strings.Contains(es[0].Message, "1.0 h") || !strings.Contains(es[0].Message, "it was stopped") {
		t.Errorf("activity log: %d %+v", len(es), *es[0])
	}
	// One comes back. It was never offline as far as anybody knows.
	r.now = r.now.Add(4 * time.Minute)
	r.beat(a.DeviceKey)
	r.tick()
	if got := r.status(); got != "a online, b unknown, gone offline" {
		t.Errorf("after 4 minutes: %s", got)
	}
	if es := r.events("device.online"); len(es) != before {
		t.Errorf("blamed the device for the server's outage: %v", es[0].Message)
	}
	// The other doesn't: now that is its own doing.
	r.now = r.now.Add(4 * time.Minute)
	r.beat(a.DeviceKey)
	r.tick()
	if got := r.status(); got != "a online, b offline, gone offline" {
		t.Errorf("after 8 minutes: %s", got)
	}
	if got := r.offlineAlerts(); len(got) != 2 {
		t.Errorf("alerts after 8 minutes: %v", got)
	}
	if es := r.events("server.back"); len(es) != 1 {
		t.Errorf("logged the outage %d times", len(es))
	}
}

// Crashing again before the fleet is back doesn't turn the devices still
// missing into offline ones.
func TestServerStoppedTwice(t *testing.T) {
	r := newAwayRig(t)
	r.enroll("a")
	r.tick()
	r.srv.Close()
	r.now = r.now.Add(10 * time.Minute)
	r.start()
	r.tick()
	r.srv.Close()
	r.now = r.now.Add(30 * time.Second)
	r.start()
	r.tick()
	if got := r.status(); got != "a unknown" {
		t.Error(got)
	}
	r.now = r.now.Add(8 * time.Minute)
	if got := r.status(); got != "a offline" {
		t.Error(got)
	}
}

// Setting the clock back must not make a dead device look alive.
func TestServerClockSetBack(t *testing.T) {
	r := newAwayRig(t)
	r.enroll("a")
	r.tick()
	r.srv.Close()
	r.now = r.now.Add(-24 * time.Hour)
	r.start()
	r.tick()
	if got := r.status(); got != "a online" {
		t.Errorf("right after: %s", got)
	}
	r.now = r.now.Add(10 * time.Minute)
	if got := r.status(); got != "a offline" {
		t.Errorf("ten minutes later: %s", got)
	}
}

// With a full disk the server says so, and takes nothing it can't keep.
// (max_page_count makes SQLite itself report a full disk.)
func TestServerDiskFull(t *testing.T) {
	r := newAwayRig(t)
	a := r.enroll("a")
	r.tick()
	db := r.srv.store.DB()
	fill := func(on bool) {
		t.Helper()
		if on {
			var n int
			if err := db.QueryRow(`PRAGMA page_count`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`PRAGMA max_page_count=` + strconv.Itoa(n)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			// Use up the free space inside the file too.
			for {
				if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES (hex(randomblob(8)), randomblob(2000))`); err != nil {
					break
				}
			}
			for {
				if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES (hex(randomblob(8)), 'x')`); err != nil {
					return
				}
			}
		}
		var n int
		if err := db.QueryRow(`PRAGMA max_page_count=1000000`).Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	fill(true)
	var e api.ErrorResponse
	big := strings.Repeat("x", 20000)
	code := 0
	for range 200 { // until the table's last page is full too
		if code = r.do(admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &e); code != http.StatusCreated {
			break
		}
	}
	if msg := r.text("POST", "/api/v1/tokens", `{}`); code != http.StatusInsufficientStorage || !strings.Contains(msg, "the disk is full") {
		t.Errorf("a change: %d %s", code, msg)
	}
	code = r.do(a.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Status: big[:500], Info: api.DeviceInfo{OS: "linux", Hostname: big}}, &e)
	if code != http.StatusInsufficientStorage {
		t.Errorf("a check-in: %d", code)
	}
	if msg := r.text("GET", "/readyz", ""); !strings.Contains(msg, `"problem":"the disk is full"`) {
		t.Errorf("readyz: %s", msg)
	}
	var at api.Attention
	r.do(admin, "GET", "/api/v1/attention", nil, &at)
	if len(at.Items) == 0 || at.Items[0].Kind != "storage" || at.Items[0].Severity != api.AttentionCritical {
		t.Errorf("attention: %+v", at.Items)
	}
	// While it lasts and right after, silence isn't the devices' fault.
	r.now = r.now.Add(10 * time.Minute)
	r.do(a.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", Hostname: big}}, &e)
	if got := r.status(); got != "a unknown" {
		t.Errorf("during it: %s", got)
	}
	fill(false)
	r.tick()
	if code := r.do("", "GET", "/readyz", nil, nil); code != http.StatusOK {
		t.Errorf("readyz after: %d", code)
	}
	if got := r.status(); got != "a unknown" {
		t.Errorf("after it: %s", got)
	}
	r.beat(a.DeviceKey)
	if got := r.status(); got != "a online" {
		t.Errorf("after a check-in: %s", got)
	}
	if es := r.events("server.back"); len(es) != 1 || !strings.Contains(es[0].Message, "the disk is full") {
		t.Errorf("activity log: %+v", es)
	}
}

// A device is away for 45 days (a shop closed for the season) and comes
// back: what was waiting for it is judged by today, not by back then.
func TestDeviceAwayForWeeks(t *testing.T) {
	r := newAwayRig(t)
	defer r.srv.Close()
	dev, other := r.enroll("season"), r.enroll("other")
	r.beat(dev.DeviceKey, other.DeviceKey)
	if code := r.do(admin, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "off", Enabled: true, Condition: api.ConditionDeviceOffline, OfflineMinutes: 10}, nil); code != 201 {
		t.Fatal(code)
	}
	var act api.Action
	if code := r.do(admin, "POST", "/api/v1/devices/"+dev.DeviceID+"/actions", api.CreateActionRequest{Type: api.ActionReboot}, &act); code != 201 {
		t.Fatal(code)
	}
	left := r.now
	for range 45 * 4 {
		r.now = r.now.Add(6 * time.Hour)
		r.beat(other.DeviceKey)
		r.tick()
	}
	if got := r.status(); !strings.Contains(got, "season offline") || !strings.Contains(got, "other online") {
		t.Fatal(got)
	}
	if a := r.offlineAlerts(); len(a) != 1 || a[0] != "season" {
		t.Fatalf("alerts: %v", a)
	}
	// It kept a week of readings, and they come in batches.
	v := 50.0
	sent := r.now
	req := api.HeartbeatRequest{SentAt: &sent, Connectivity: &api.ConnectivityReport{Since: &left, FailedAttempts: 9000, LastError: "no route"}}
	for i := range api.MaxBacklogPerHeartbeat {
		req.Backlog = append(req.Backlog, api.BacklogSample{At: r.now.Add(time.Duration(i-api.MaxBacklogPerHeartbeat) * 5 * time.Minute),
			Health: []api.CheckResult{{Name: "cpu temperature", Kind: "temperature", Unit: "°C", Value: &v, Status: api.HealthOK}}})
	}
	var resp api.HeartbeatResponse
	if code := r.do(dev.DeviceKey, "POST", "/api/v1/agent/heartbeat", req, &resp); code != 200 {
		t.Fatal(code)
	}
	if len(resp.Actions) != 0 {
		t.Errorf("a reboot asked for 45 days ago: %+v", resp.Actions)
	}
	r.tick()
	if got := r.status(); strings.Contains(got, "offline") {
		t.Error(got)
	}
	if a := r.offlineAlerts(); len(a) != 0 {
		t.Errorf("alerts: %v", a)
	}
	outs, err := r.srv.store.ListOutages(context.Background(), left.Add(-time.Hour), r.now, dev.DeviceID)
	if err != nil || len(outs) != 1 || outs[0].Seconds < 44*24*3600 {
		t.Errorf("outages: %v %+v", err, outs)
	}
	var n int
	if err := r.srv.store.DB().QueryRow(`SELECT COUNT(*) FROM samples WHERE value=50`).Scan(&n); err != nil || n != api.MaxBacklogPerHeartbeat {
		t.Errorf("%d readings (%v)", n, err)
	}
}
