package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// fakeOSV serves a bucket laid out like osv.dev's.
type fakeOSV struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string]string // path → contents
	gets  []string          // paths asked for
	fail  func(path string) int
}

func newFakeOSV(t *testing.T) *fakeOSV {
	f := &fakeOSV{files: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gets = append(f.gets, r.URL.Path)
		if f.fail != nil {
			if code := f.fail(r.URL.Path); code != 0 {
				w.WriteHeader(code)
				return
			}
		}
		b, ok := f.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeOSV) set(path, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = body
}

// took returns the paths asked for since the last call, sorted.
func (f *fakeOSV) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.gets
	f.gets = nil
	slices.Sort(out)
	return out
}

// osvRec is a Debian 12 record for one package.
func osvRec(id, modified, pkg, fixed, cvss string) string {
	ev := `{"introduced":"0"}`
	if fixed != "" {
		ev += `,{"fixed":"` + fixed + `"}`
	}
	sev := ""
	if cvss != "" {
		sev = `"severity":[{"type":"CVSS_V3","score":"` + cvss + `"}],`
	}
	return `{"id":"` + id + `","modified":"` + modified + `",` + sev + `"affected":[{"package":{"ecosystem":"Debian:12","name":"` + pkg + `"},"ranges":[{"type":"ECOSYSTEM","events":[` + ev + `]}]}]}`
}

const (
	cvssCritical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9.8
	cvssHigh     = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" // 8.1
	cvssMedium   = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" // 5.5
)

type feedRig struct {
	*vulnRig
	osv *fakeOSV
	now time.Time
	mu  sync.Mutex
}

func newFeedRig(t *testing.T) *feedRig {
	r := &feedRig{osv: newFakeOSV(t), now: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)}
	s, ts := setupWith(t, func(c *Config) { c.VulnUpdates = VulnUpdatesConfig{Enabled: true, URL: r.osv.URL + "/"} })
	s.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now }
	s.vulnFeedBackoff = time.Millisecond
	r.vulnRig = &vulnRig{t: t, s: s, ts: ts, keys: map[string]string{}}
	return r
}

func (r *feedRig) forward(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.mu.Unlock()
}

// tick runs the schedule and waits for what it started; it returns the
// paths fetched.
func (r *feedRig) tick() []string {
	r.t.Helper()
	r.s.vulnFeedTick(context.Background(), r.s.now())
	r.s.bg.Wait()
	return r.osv.took()
}

func (r *feedRig) status() api.VulnDBStatus {
	r.t.Helper()
	var st api.VulnDBStatus
	if c := call(r.t, r.ts, admin, "GET", "/api/v1/vulnerabilities/status", nil, &st); c != 200 {
		r.t.Fatalf("status: %d", c)
	}
	return st
}

func (r *feedRig) findings(dev string) string {
	r.t.Helper()
	var dv api.DeviceVulns
	call(r.t, r.ts, admin, "GET", "/api/v1/devices/"+dev+"/vulnerabilities", nil, &dv)
	var ids []string
	for _, f := range dv.Findings {
		ids = append(ids, f.ID+">"+f.Fixed)
	}
	slices.Sort(ids)
	return strings.Join(ids, " ")
}

func want(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := fmt.Sprint(got), fmt.Sprint(want); g != w {
		t.Errorf("%s:\n got %s\nwant %s", what, g, w)
	}
}

// TestVulnUpdates follows one distribution through the first complete
// download, updates of only what changed, failures and withdrawals.
func TestVulnUpdates(t *testing.T) {
	r := newFeedRig(t)
	// Nothing to do before a device reports its packages.
	want(t, "no devices", r.tick(), []string{})
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupInfo {
		t.Errorf("setup check without devices: %+v", chk)
	}
	dev := r.enroll("web-1", "acme")
	r.beat(dev, debianInv, true)
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupInfo || !strings.Contains(chk.Detail, "first time") {
		t.Errorf("setup check before the first download: %+v", chk)
	}

	// The export was made before the newest changes were listed: CVE-3 is
	// only in the list, and CVE-1 has a newer copy.
	r.osv.set("/Debian/all.zip", string(zipOf(t, map[string]string{
		"a.json":   osvRec("DEBIAN-CVE-2026-1", "2026-12-20T00:00:00Z", "openssh", "", cvssHigh),
		"b.json":   osvRec("DEBIAN-CVE-2026-2", "2026-12-01T00:00:00Z", "openssl", "3.0.20", cvssCritical),
		"bad.json": `{"broken`, // one bad record at the source mustn't stop the rest
	})))
	r.osv.set("/Debian/modified_id.csv", "2026-12-25T10:00:00.123456Z,DEBIAN-CVE-2026-3\n2026-12-25T09:00:00Z,DEBIAN-CVE-2026-1\n2026-12-24T09:00:00Z,DEBIAN-CVE-2026-GONE\n2026-12-01T00:00:00Z,DEBIAN-CVE-2026-2\n")
	r.osv.set("/Debian/DEBIAN-CVE-2026-1.json", osvRec("DEBIAN-CVE-2026-1", "2026-12-25T09:00:00Z", "openssh", "1:9.9", cvssHigh))
	r.osv.set("/Debian/DEBIAN-CVE-2026-3.json", osvRec("DEBIAN-CVE-2026-3", "2026-12-25T10:00:00.123456Z", "bash", "", cvssMedium))
	r.forward(2 * time.Minute)
	want(t, "first download", r.tick(), []string{"/Debian/DEBIAN-CVE-2026-1.json", "/Debian/DEBIAN-CVE-2026-3.json", "/Debian/DEBIAN-CVE-2026-GONE.json",
		"/Debian/all.zip", "/Debian/modified_id.csv", "/Debian/modified_id.csv"})
	want(t, "findings", r.findings(dev), "DEBIAN-CVE-2026-1>1:9.9 DEBIAN-CVE-2026-2>3.0.20 DEBIAN-CVE-2026-3>")
	st := r.status()
	if len(st.Imports) != 2 || st.Imports[1].File != "Debian/all.zip" || st.Imports[0].File != "Debian changes" || st.Imports[0].Updated != 1 || st.Imports[0].Added != 1 || st.Imports[0].Actor != vulnFeedActor {
		t.Errorf("imports: %+v", st.Imports)
	}
	if up := st.Updates; !up.Enabled || up.EveryHours != 24 || up.Running || len(up.Feeds) != 1 || up.Feeds[0].Name != "Debian" || up.Feeds[0].Error != "" ||
		up.Feeds[0].OKAt == nil || !up.Feeds[0].OKAt.Equal(r.now) || st.CurrentAt == nil || !st.CurrentAt.Equal(r.now) {
		t.Errorf("updates: %+v, current %v", up, st.CurrentAt)
	}
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupOK || !strings.Contains(chk.Detail, "updated automatically") {
		t.Errorf("setup check: %+v", chk)
	}

	// Not before a day has passed.
	r.forward(23 * time.Hour)
	want(t, "within a day", r.tick(), []string{})
	// Nothing changed: only the list is read (and the one that was gone is
	// asked for again: the export is still recent). No line in the history.
	r.forward(time.Hour)
	want(t, "nothing changed", r.tick(), []string{"/Debian/DEBIAN-CVE-2026-GONE.json", "/Debian/modified_id.csv"})
	if st := r.status(); len(st.Imports) != 2 || !st.CurrentAt.Equal(r.now) {
		t.Errorf("after an update without changes: %d imports, current %v", len(st.Imports), st.CurrentAt)
	}

	// Later: a new record, a withdrawn one, and one whose contents are for
	// another ID (left out).
	r.osv.set("/Debian/modified_id.csv", "2026-12-28T08:00:00Z,DEBIAN-CVE-2026-9\n2026-12-28T07:00:00Z,DEBIAN-CVE-2026-2\n2026-12-28T06:00:00Z,DEBIAN-CVE-2026-8\n2026-12-25T10:00:00.123456Z,DEBIAN-CVE-2026-3\n2026-12-25T09:00:00Z,DEBIAN-CVE-2026-1\n2026-12-24T09:00:00Z,DEBIAN-CVE-2026-GONE\n")
	r.osv.set("/Debian/DEBIAN-CVE-2026-9.json", osvRec("DEBIAN-CVE-2026-9", "2026-12-28T08:00:00Z", "openssl", "3.0.21", cvssCritical))
	r.osv.set("/Debian/DEBIAN-CVE-2026-8.json", osvRec("DEBIAN-CVE-2026-1", "2026-12-28T06:00:00Z", "openssh", "", cvssCritical))
	r.osv.set("/Debian/DEBIAN-CVE-2026-2.json", strings.Replace(osvRec("DEBIAN-CVE-2026-2", "2026-12-28T07:00:00Z", "openssl", "", ""), `"modified"`, `"withdrawn":"2026-12-28T07:00:00Z","modified"`, 1))
	r.forward(3 * 24 * time.Hour)
	want(t, "only what changed", r.tick(), []string{"/Debian/DEBIAN-CVE-2026-2.json", "/Debian/DEBIAN-CVE-2026-8.json", "/Debian/DEBIAN-CVE-2026-9.json", "/Debian/modified_id.csv"})
	want(t, "findings after changes", r.findings(dev), "DEBIAN-CVE-2026-1>1:9.9 DEBIAN-CVE-2026-3> DEBIAN-CVE-2026-9>3.0.21")

	// A failure: retried after an hour, logged once, and the changes it
	// missed are taken in when it works again.
	r.osv.set("/Debian/modified_id.csv", "2026-12-29T08:00:00Z,DEBIAN-CVE-2026-10\n2026-12-28T08:00:00Z,DEBIAN-CVE-2026-9\n")
	r.osv.set("/Debian/DEBIAN-CVE-2026-10.json", osvRec("DEBIAN-CVE-2026-10", "2026-12-29T08:00:00Z", "bash", "5.3", cvssHigh))
	r.osv.fail = func(p string) int {
		if strings.HasSuffix(p, "-10.json") {
			return 503
		}
		return 0
	}
	okAt := r.now
	r.forward(24 * time.Hour)
	want(t, "failing", r.tick(), []string{"/Debian/DEBIAN-CVE-2026-10.json", "/Debian/DEBIAN-CVE-2026-10.json", "/Debian/DEBIAN-CVE-2026-10.json", "/Debian/modified_id.csv"})
	r.forward(30 * time.Minute)
	want(t, "too soon to retry", r.tick(), []string{})
	r.forward(30 * time.Minute)
	want(t, "retried", len(r.tick()), 4)
	if f := r.status().Updates.Feeds[0]; !strings.Contains(f.Error, "503") || !f.OKAt.Equal(okAt) || !f.TriedAt.Equal(r.now) {
		t.Errorf("status while failing: %+v", f)
	}
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupOK {
		t.Errorf("setup check after a short failure: %+v", chk)
	}
	r.forward(25 * time.Hour)
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupWarn || !strings.Contains(chk.Detail, "Debian (last updated 2 days ago)") || !strings.Contains(chk.Detail, "503") {
		t.Errorf("setup check after failing for two days: %+v", chk)
	}
	var evs []api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?type=vulns.update_failed", nil, &evs)
	if len(evs) != 1 {
		t.Errorf("%d failure events, want 1", len(evs))
	}
	r.osv.mu.Lock()
	r.osv.fail = nil
	r.osv.mu.Unlock()
	want(t, "works again", r.tick(), []string{"/Debian/DEBIAN-CVE-2026-10.json", "/Debian/modified_id.csv"})
	want(t, "findings after the failure", r.findings(dev), "DEBIAN-CVE-2026-10>5.3 DEBIAN-CVE-2026-1>1:9.9 DEBIAN-CVE-2026-3> DEBIAN-CVE-2026-9>3.0.21")
}

// TestVulnUpdatesManyChanges: with more changes than are fetched one by
// one, the complete export is downloaded again.
func TestVulnUpdatesManyChanges(t *testing.T) {
	r := newFeedRig(t)
	dev := r.enroll("web-1", "acme")
	r.beat(dev, debianInv, true)
	r.osv.set("/Debian/all.zip", string(zipOf(t, map[string]string{"a.json": osvRec("DEBIAN-CVE-2026-1", "2026-12-20T00:00:00Z", "openssh", "", cvssHigh)})))
	r.osv.set("/Debian/modified_id.csv", "2026-12-20T00:00:00Z,DEBIAN-CVE-2026-1\n")
	want(t, "first", r.tick(), []string{"/Debian/all.zip", "/Debian/modified_id.csv", "/Debian/modified_id.csv"})

	var csv strings.Builder
	files := map[string]string{}
	for i := range vulnFeedMaxSingle + 1 {
		id := fmt.Sprintf("DEBIAN-CVE-2027-%d", i)
		fmt.Fprintf(&csv, "2026-12-26T00:00:00Z,%s\n", id)
		files[id+".json"] = osvRec(id, "2026-12-26T00:00:00Z", "bash", "9", cvssMedium)
	}
	r.osv.set("/Debian/all.zip", string(zipOf(t, files)))
	r.osv.set("/Debian/modified_id.csv", csv.String())
	r.forward(24 * time.Hour)
	want(t, "many changes", r.tick(), []string{"/Debian/all.zip", "/Debian/modified_id.csv", "/Debian/modified_id.csv", "/Debian/modified_id.csv"})
	if st := r.status(); st.Records != vulnFeedMaxSingle+2 {
		t.Errorf("%d records", st.Records)
	}
}

// TestVulnUpdatesPerDistribution: each distribution in use has its own
// state; a new one is fetched right away, one that fails doesn't hold up
// the others, and Rocky Linux's space is escaped.
func TestVulnUpdatesPerDistribution(t *testing.T) {
	r := newFeedRig(t)
	a := r.enroll("web-1", "acme")
	r.beat(a, debianInv, true)
	deb := osvRec("DEBIAN-CVE-2026-1", "2026-12-20T00:00:00Z", "openssh", "", cvssHigh)
	r.osv.set("/Debian/all.zip", string(zipOf(t, map[string]string{"a.json": deb})))
	r.osv.set("/Debian/modified_id.csv", "2099-01-01T00:00:00Z,DEBIAN-CVE-2026-1\n") // a date in the future
	r.osv.set("/Debian/DEBIAN-CVE-2026-1.json", deb)
	r.tick()
	if f := r.status().Updates.Feeds[0]; f.Error != "" || f.NewestAt == nil || f.NewestAt.After(r.now) {
		t.Errorf("a future date hides later changes: %+v", f)
	}

	b := r.enroll("web-2", "globex")
	r.beat(b, api.SoftwareInventory{Ecosystem: "Rocky Linux:9", Format: "rpm", Packages: []api.OSPackage{{Name: "glibc", Version: "2.34-60.el9"}}}, true)
	c := r.enroll("other", "globex")
	r.beat(c, api.SoftwareInventory{Ecosystem: "", Format: "rpm", OS: "Fedora", Packages: []api.OSPackage{{Name: "glibc", Version: "2.38"}}}, true)
	r.osv.took()
	r.forward(2 * time.Minute)
	want(t, "a new distribution", r.tick(), []string{"/Rocky Linux/modified_id.csv"}) // 404
	st := r.status()
	if len(st.Updates.Feeds) != 2 || st.Updates.Feeds[1].Name != "Rocky Linux" || !strings.Contains(st.Updates.Feeds[1].Error, "Rocky%20Linux/modified_id.csv: not found") || st.CurrentAt != nil {
		t.Errorf("feeds: %+v, current %v", st.Updates.Feeds, st.CurrentAt)
	}
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupWarn || !strings.Contains(chk.Detail, "Rocky Linux (never updated)") || strings.Contains(chk.Detail, "Debian") {
		t.Errorf("setup check: %+v", chk)
	}

	// A client's user learns neither the other customers' distributions nor
	// the server's errors, and can't start an update.
	call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Password: "acme-password-1",
		Grants: []api.Grant{{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}}}}, nil)
	var lr api.LoginResponse
	call(t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "acme-password-1"}, &lr)
	var cst api.VulnDBStatus
	call(t, r.ts, lr.Token, "GET", "/api/v1/vulnerabilities/status", nil, &cst)
	if b, _ := json.Marshal(cst.Updates); string(b) != `{"enabled":true}` {
		t.Errorf("a client sees %s", b)
	}
	if code := call(t, r.ts, lr.Token, "POST", "/api/v1/vulnerabilities/update", nil, nil); code != 403 {
		t.Errorf("a client started an update: %d", code)
	}
}

// TestVulnUpdateNow starts an update by hand.
func TestVulnUpdateNow(t *testing.T) {
	r := newFeedRig(t)
	post := func() (int, string) {
		req, _ := http.NewRequest("POST", r.ts.URL+"/api/v1/vulnerabilities/update", nil)
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, msg := post(); code != 400 || !strings.Contains(msg, "no device") {
		t.Errorf("without devices: %d %s", code, msg)
	}
	r.beat(r.enroll("web-1", "acme"), debianInv, true)
	r.osv.set("/Debian/modified_id.csv", "2026-12-20T00:00:00Z,DEBIAN-CVE-2026-1\n")
	r.osv.set("/Debian/all.zip", string(zipOf(t, map[string]string{"a.json": osvRec("DEBIAN-CVE-2026-1", "2026-12-20T00:00:00Z", "openssh", "", cvssHigh)})))
	r.osv.mu.Lock() // holds up the download
	if code, _ := post(); code != 202 {
		t.Errorf("started: %d", code)
	}
	if !r.status().Updates.Running {
		t.Error("not shown as running")
	}
	if code, msg := post(); code != 409 {
		t.Errorf("a second one: %d %s", code, msg)
	}
	r.osv.mu.Unlock()
	r.s.bg.Wait()
	if st := r.status(); st.Records != 1 || st.Updates.Running {
		t.Errorf("after: %+v", st)
	}
	// It doesn't wait for the schedule.
	r.osv.took()
	post()
	r.s.bg.Wait()
	want(t, "again", r.osv.took(), []string{"/Debian/modified_id.csv"})
}

// TestVulnUpdatesOffByDefault: nothing is fetched, by the schedule or by hand.
func TestVulnUpdatesOffByDefault(t *testing.T) {
	osv := newFakeOSV(t)
	s, ts := setup(t)
	if s.cfg.VulnUpdates.Enabled {
		t.Error("on by default")
	}
	s.cfg.VulnUpdates.URL = osv.URL
	off := &vulnRig{t: t, s: s, ts: ts, keys: map[string]string{}}
	off.beat(off.enroll("web-1", "acme"), debianInv, true)
	s.vulnFeedTick(context.Background(), s.now())
	s.bg.Wait()
	if code := call(t, ts, admin, "POST", "/api/v1/vulnerabilities/update", nil, nil); code != 400 {
		t.Errorf("by hand while off: %d", code)
	}
	want(t, "while off", osv.took(), []string{})
}

// TestVulnUpdateRefuses: what a wrong or hostile source sends.
func TestVulnUpdateRefuses(t *testing.T) {
	good := string(zipOf(t, map[string]string{"a.json": osvRec("DEBIAN-CVE-2026-1", "2026-12-20T00:00:00Z", "openssh", "", cvssHigh)}))
	for name, tc := range map[string]struct{ csv, zip, want string }{
		"a path in an ID":  {"2026-12-20T00:00:00Z,../../secret\n", good, "expected lines of a date and a record ID"},
		"an HTML page":     {"<html>sign in</html>\n", good, "expected lines of a date and a record ID"},
		"an empty list":    {"\n", good, "is empty"},
		"not a zip":        {"2026-12-20T00:00:00Z,X-1\n", "<html>", "not a valid zip"},
		"nothing to match": {"2026-12-20T00:00:00Z,X-1\n", string(zipOf(t, map[string]string{"a.json": osvNPM})), "no records Armada can match"},
		"only broken ones": {"2026-12-20T00:00:00Z,X-1\n", string(zipOf(t, map[string]string{"a.json": "{"})), "no records Armada can match"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newFeedRig(t)
			r.beat(r.enroll("web-1", "acme"), debianInv, true)
			r.osv.set("/Debian/modified_id.csv", tc.csv)
			r.osv.set("/Debian/all.zip", tc.zip)
			r.tick()
			st := r.status()
			if f := st.Updates.Feeds[0]; !strings.Contains(f.Error, tc.want) || f.OKAt != nil || st.Records != 0 || len(st.Imports) != 0 {
				t.Errorf("feed: %+v, %d records, %d imports", f, st.Records, len(st.Imports))
			}
		})
	}
}

// TestVulnUpdateStopsWithServer: closing the server doesn't wait for a
// download, and leaves no temporary file.
func TestVulnUpdateStopsWithServer(t *testing.T) {
	started := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".csv") {
			w.Write([]byte("2026-12-20T00:00:00Z,DEBIAN-CVE-2026-1\n"))
			return
		}
		w.Write([]byte("PK"))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer slow.Close()
	s, ts := setupWith(t, func(c *Config) { c.VulnUpdates = VulnUpdatesConfig{Enabled: true, URL: slow.URL} })
	r := &vulnRig{t: t, s: s, ts: ts, keys: map[string]string{}}
	r.beat(r.enroll("web-1", "acme"), debianInv, true)
	s.vulnFeedTick(context.Background(), s.now())
	<-started
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close waits for the download")
	}
}

// TestVulnFeedLive updates from the real osv.dev: a complete export, then
// single records. The "Vulnerability data" workflow runs it.
func TestVulnFeedLive(t *testing.T) {
	if os.Getenv("ARMADA_OSV_FEED_LIVE") == "" {
		t.Skip("set ARMADA_OSV_FEED_LIVE=1 to download from osv.dev (see .github/workflows/vulndata.yml)")
	}
	s, ts := setupWith(t, func(c *Config) { c.VulnUpdates.Enabled = true })
	r := &vulnRig{t: t, s: s, ts: ts, keys: map[string]string{}}
	r.beat(r.enroll("edge-1", "acme"), alpineInv, true)
	r.beat(r.enroll("web-1", "acme"), api.SoftwareInventory{Ecosystem: "Rocky Linux:9", Format: "rpm", Packages: []api.OSPackage{{Name: "glibc", Version: "2.34-60.el9"}}}, true)
	ctx := context.Background()
	update := func() api.VulnDBStatus {
		t.Helper()
		if code := call(t, ts, admin, "POST", "/api/v1/vulnerabilities/update", nil, nil); code != 202 {
			t.Fatalf("update: %d", code)
		}
		s.bg.Wait()
		var st api.VulnDBStatus
		call(t, ts, admin, "GET", "/api/v1/vulnerabilities/status", nil, &st)
		for _, f := range st.Updates.Feeds {
			if f.Error != "" || f.NewestAt == nil || time.Since(*f.NewestAt) > 60*24*time.Hour {
				t.Fatalf("%s: %+v", f.Name, f)
			}
		}
		return st
	}
	start := time.Now()
	st := update()
	t.Logf("first update: %d records in %s: %+v", st.Records, time.Since(start).Round(time.Millisecond), st.Imports)
	if st.Records < 2000 || !strings.HasSuffix(st.Imports[len(st.Imports)-1].File, "/all.zip") {
		t.Fatalf("first update: %+v", st)
	}

	// Remove the records that changed most recently and go back to before
	// they did: they are fetched one by one.
	const name = "Alpine"
	list, err := s.listVulnChanges(ctx, s.cfg.VulnUpdates.base()+"/"+name, time.Now().Add(-3650*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d changed, %d not held", name, len(list.changed), len(list.unsure))
	rows, err := s.store.DB().Query(`SELECT DISTINCT v.id, v.modified FROM vulns v JOIN vuln_targets t ON t.vuln_id=v.id WHERE t.ecosystem LIKE 'Alpine:%' ORDER BY v.modified DESC LIMIT 50`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	var oldest int64
	for rows.Next() {
		var id string
		if err := rows.Scan(&id, &oldest); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if _, err := s.store.PutVulns(ctx, nil, ids); err != nil {
		t.Fatal(err)
	}
	feeds, _ := s.loadVulnFeeds(ctx)
	f := feeds[name]
	f.Newest, f.FullAt = time.UnixMilli(oldest).Add(-time.Second), time.Time{}
	if err := s.saveVulnFeed(ctx, name, f); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	st = update()
	t.Logf("second update in %s: %+v", time.Since(start).Round(time.Millisecond), st.Imports)
	held, err := s.store.VulnsModified(ctx, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 50 || len(held) != 50 {
		t.Errorf("%d of %d records are back", len(held), len(ids))
	}
}

// TestVulnUpdateKeepsTLS: the data isn't signed, so a redirect that gives
// up TLS isn't followed.
func TestVulnUpdateKeepsTLS(t *testing.T) {
	plain := newFakeOSV(t)
	plain.set("/Debian/modified_id.csv", "2026-12-20T00:00:00Z,DEBIAN-CVE-2026-1\n")
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(secure.Close)
	s, _ := setup(t)
	s.vulnFeedClient.Transport = secure.Client().Transport
	if _, err := s.listVulnChanges(t.Context(), secure.URL+"/Debian", time.Time{}); err == nil || !strings.Contains(err.Error(), "gives up TLS") {
		t.Errorf("followed a redirect to plain HTTP: %v", err)
	}
}
