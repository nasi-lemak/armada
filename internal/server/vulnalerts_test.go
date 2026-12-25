package server

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// vulnAlertRig: alert rules on a server with devices' packages.
type vulnAlertRig struct {
	*vulnRig
	e *alertEnv
}

func newVulnAlertRig(t *testing.T) *vulnAlertRig {
	e := setupAlerts(t)
	return &vulnAlertRig{e: e, vulnRig: &vulnRig{t: t, s: e.s, ts: e.ts, keys: map[string]string{}}}
}

// settle runs the engine until a scan started by the first tick is read by
// the second.
func (r *vulnAlertRig) settle() {
	r.t.Helper()
	r.e.tick(r.t)
	r.s.bg.Wait()
	r.e.tick(r.t)
}

func (r *vulnAlertRig) imp(recs ...string) {
	r.t.Helper()
	if code, _, msg := r.importBody(admin, "x.json", []byte("["+strings.Join(recs, ",")+"]")); code != 200 {
		r.t.Fatalf("import: %d %s", code, msg)
	}
}

// firing lists the firing vulnerability alerts: "severity: summary".
func (r *vulnAlertRig) firing(tok string) []string {
	r.t.Helper()
	var as []*api.Alert
	call(r.t, r.ts, tok, "GET", "/api/v1/alerts?status=firing", nil, &as)
	out := []string{}
	for _, a := range as {
		if a.Condition == api.ConditionVulnerability && a.Status == api.AlertFiring {
			out = append(out, a.Severity+": "+a.Summary)
		}
	}
	slices.Sort(out)
	return out
}

func (r *vulnAlertRig) sent() []string {
	r.t.Helper()
	var out []string
	for {
		select {
		case n := <-r.e.hook:
			out = append(out, string(n.body))
		case <-time.After(300 * time.Millisecond):
			return out
		}
	}
}

// inv is debianInv with these versions of openssl and bash.
func invWith(openssl, bash string) api.SoftwareInventory {
	inv := debianInv
	inv.Packages = []api.OSPackage{{Name: "libssl3", Version: openssl, Source: "openssl"}, {Name: "bash", Version: bash}}
	return inv
}

func TestVulnerabilityAlerts(t *testing.T) {
	r := newVulnAlertRig(t)
	day := r.e.clock.Format("2 Jan 2006")
	a, b, c := r.enroll("web-1", "acme"), r.enroll("web-2", "acme"), r.enroll("web-3", "globex")
	r.beat(a, invWith("3.0.1", "5.1"), true)
	r.beat(b, invWith("3.0.1", "5.1"), true)
	r.beat(c, invWith("3.0.5", "5.1"), true)
	r.imp(osvRec("DEBIAN-CVE-2026-1", "2026-12-01T00:00:00Z", "openssl", "3.0.3", cvssCritical), // web-1, web-2
		osvRec("DEBIAN-CVE-2026-2", "2026-12-01T00:00:00Z", "openssl", "3.0.9", cvssCritical), // all three
		osvRec("DEBIAN-CVE-2026-3", "2026-12-01T00:00:00Z", "bash", "5.2", cvssHigh),
		osvRec("DEBIAN-CVE-2026-4", "2026-12-01T00:00:00Z", "bash", "", cvssCritical), // no fix
		osvRec("DEBIAN-CVE-2026-5", "2026-12-01T00:00:00Z", "bash", "5.2", cvssMedium))
	r.e.tick(t)
	r.s.bg.Wait()
	if r.s.lastVulnScan() != nil {
		t.Error("scanned though no rule needs it")
	}
	r.e.rule(t, api.AlertRule{Name: "CVEs", Condition: api.ConditionVulnerability, NotifyResolved: true})
	r.settle()
	first := "critical: 2 critical vulnerabilities that an update fixes on 3 devices: CVE-2026-2 (openssl, 3 devices), CVE-2026-1 (openssl, 2 devices); found " + day
	want(t, "first alert", r.firing(admin), []string{first})
	r.settle()
	if n := r.sent(); len(n) != 1 || !strings.Contains(n[0], "CVE-2026-2") {
		t.Errorf("notified %d times: %v", len(n), n)
	}

	// The next day's new vulnerability makes its own alert, though the
	// first ones aren't fixed; so does a fix published for a known one, and
	// a rating raised to critical.
	r.e.clock = r.e.clock.Add(24 * time.Hour)
	day2 := r.e.clock.Format("2 Jan 2006")
	r.imp(osvRec("DEBIAN-CVE-2026-6", "2026-12-02T00:00:00Z", "bash", "5.3", cvssCritical),
		osvRec("DEBIAN-CVE-2026-4", "2026-12-02T00:00:00Z", "bash", "5.3", cvssCritical),
		osvRec("DEBIAN-CVE-2026-3", "2026-12-02T00:00:00Z", "bash", "5.2", cvssCritical))
	r.settle()
	second := "critical: 3 critical vulnerabilities that an update fixes on 3 devices: CVE-2026-3 (bash, 3 devices), CVE-2026-4 (bash, 3 devices), CVE-2026-6 (bash, 3 devices); found " + day2
	want(t, "second alert", r.firing(admin), []string{first, second})
	if n := r.sent(); len(n) != 1 || !strings.Contains(n[0], "CVE-2026-6") {
		t.Errorf("notified %d times: %v", len(n), n)
	}

	// Updating the packages clears the first alert, device by device, also
	// while one is in maintenance.
	r.beat(a, invWith("3.0.9", "5.1"), true)
	r.beat(b, invWith("3.0.3", "5.1"), true)
	r.e.clock = r.e.clock.Add(vulnScanEvery)
	r.settle()
	if got := r.firing(admin); len(got) != 2 || got[0] != "critical: 1 critical vulnerability that an update fixes on 2 devices: CVE-2026-2 (openssl, 2 devices); found "+day {
		t.Errorf("half fixed: %q", got)
	}
	r.beat(b, invWith("3.0.9", "5.1"), true)
	// A device that leaves service no longer counts.
	if code := call(t, r.ts, admin, "POST", "/api/v1/devices/"+c+"/lifecycle", api.LifecycleRequest{State: api.LifecycleRepair}, nil); code != 200 {
		t.Fatalf("into repair: %d", code)
	}
	r.e.tick(t) // right away, not only after the next scan
	if got := r.firing(admin); len(got) != 2 || !strings.Contains(got[1], "vulnerabilities that an update fixes on 2 devices") {
		t.Errorf("a device just taken out of service still counts: %q", got)
	}
	r.e.clock = r.e.clock.Add(vulnScanEvery)
	r.settle()
	if got := r.firing(admin); len(got) != 1 || !strings.Contains(got[0], "on 2 devices") || !strings.Contains(got[0], "CVE-2026-6") {
		t.Errorf("first fixed: %q", got)
	}
	if n := r.sent(); len(n) != 1 || !strings.Contains(n[0], `"resolved"`) {
		t.Errorf("resolved notification: %v", n)
	}

	// After a restart nothing is known until the first scan: the alert
	// stays, and is the same one afterwards.
	r.s.vulnScan.mu.Lock()
	r.s.vulnScan.last = nil
	r.s.vulnScan.mu.Unlock()
	r.e.tick(t)
	want(t, "before the first scan", len(r.firing(admin)), 1)
	r.s.bg.Wait()
	r.settle()
	want(t, "after it", len(r.firing(admin)), 1)
	if n := r.sent(); len(n) != 0 {
		t.Errorf("a restart notified: %v", n)
	}
}

// TestVulnerabilityAlertScope: a rule for high ones too, a rule for some
// devices, and a client's own rule.
func TestVulnerabilityAlertScope(t *testing.T) {
	r := newVulnAlertRig(t)
	a, b := r.enroll("web-1", "acme"), r.enroll("web-2", "globex")
	r.beat(a, invWith("3.0.1", "5.1"), true)
	r.beat(b, invWith("3.0.1", "5.2"), true)
	r.imp(osvRec("DEBIAN-CVE-2026-1", "2026-12-01T00:00:00Z", "openssl", "3.0.3", cvssHigh),
		osvRec("DEBIAN-CVE-2026-2", "2026-12-01T00:00:00Z", "bash", "5.2", cvssCritical))
	call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Password: "acme-password-1",
		Grants: []api.Grant{{Role: api.RoleOperator, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}}}}, nil)
	var lr api.LoginResponse
	call(t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "acme-password-1"}, &lr)

	r.e.rule(t, api.AlertRule{Name: "fleet", Condition: api.ConditionVulnerability, MinSeverity: api.HealthWarning})
	r.e.rule(t, api.AlertRule{Name: "globex", Condition: api.ConditionVulnerability, MinSeverity: api.HealthWarning, Selector: api.Selector{Labels: map[string]string{"customer": "globex"}}})
	r.settle()
	day := r.e.clock.Format("2 Jan 2006")
	want(t, "vendor rules", r.firing(admin), []string{
		"critical: 1 critical and 1 high vulnerabilities that an update fixes on 2 devices: CVE-2026-2 (bash, 1 device), CVE-2026-1 (openssl, 2 devices); found " + day,
		"warning: 1 high vulnerability that an update fixes on 1 device: CVE-2026-1 (openssl, 1 device); found " + day,
	})
	// Their counts take in other customers' devices: not for a client.
	want(t, "a client, without a rule", r.firing(lr.Token), []string{})

	if code := call(t, r.ts, lr.Token, "POST", "/api/v1/alert-rules", api.AlertRule{Name: "ours", Enabled: true, Condition: api.ConditionVulnerability}, nil); code != 201 {
		t.Fatalf("client rule: %d", code)
	}
	r.settle()
	want(t, "a client's rule", r.firing(lr.Token), []string{"critical: 1 critical vulnerability that an update fixes on 1 device: CVE-2026-2 (bash, 1 device); found " + day})

	// The fleet alert links to the vulnerabilities page.
	r.s.cfg.Android.PublicURL = "https://fleet.example.com"
	r.sent()
	r.e.clock = r.e.clock.Add(time.Hour)
	r.imp(osvRec("DEBIAN-CVE-2026-7", "2026-12-02T00:00:00Z", "openssl", "3.0.4", cvssCritical))
	r.settle()
	if n := r.sent(); len(n) == 0 || !strings.Contains(strings.Join(n, ""), "https://fleet.example.com/#/vulnerabilities") {
		t.Errorf("no link to the page: %v", n)
	}
}

func TestVulnName(t *testing.T) {
	for _, tc := range []struct {
		id      string
		aliases []string
		want    string
	}{
		{"DEBIAN-CVE-2026-1", nil, "CVE-2026-1"},
		{"USN-1-1", []string{"UBUNTU-CVE-2026-1", "CVE-2026-1"}, "CVE-2026-1"},
		{"ALSA-2026:1", []string{"CVE-2026-1", "CVE-2026-2"}, "ALSA-2026:1"},
		{"ALSA-2026:1", nil, "ALSA-2026:1"},
	} {
		if got := vulnName(api.VulnFinding{ID: tc.id, Aliases: tc.aliases}); got != tc.want {
			t.Errorf("%s %v: %s, want %s", tc.id, tc.aliases, got, tc.want)
		}
	}
}

// TestVulnScanReuse: a scan matches again only lists it hasn't seen, unless
// the data changed.
func TestVulnScanReuse(t *testing.T) {
	r := newVulnAlertRig(t)
	a := r.enroll("web-1", "acme")
	r.beat(a, invWith("3.0.1", "5.1"), true)
	r.imp(osvRec("DEBIAN-CVE-2026-1", "2026-12-01T00:00:00Z", "openssl", "3.0.3", cvssCritical))
	scan := func() *vulnScan {
		t.Helper()
		if err := r.s.scanVulns(context.Background()); err != nil {
			t.Fatal(err)
		}
		return r.s.lastVulnScan()
	}
	h := invWith("3.0.1", "5.1")
	h.Normalize()
	one, two := scan(), scan()
	if v1, v2 := one.sets[h.Hash()], two.sets[h.Hash()]; len(v1) != 1 || len(v2) != 1 || v1[0] != v2[0] {
		t.Errorf("matched again: %v %v", v1, v2)
	}
	r.imp(osvRec("DEBIAN-CVE-2026-2", "2026-12-01T00:00:00Z", "bash", "5.3", cvssCritical))
	if v := scan().sets[h.Hash()]; len(v) != 2 {
		t.Errorf("after new data: %d findings", len(v))
	}

	// The scan finds what the device's own report lists: other lists with
	// the same package at the same and another version, another release
	// with the same package, and one package under two versions.
	devs := map[string]string{}
	for name, inv := range map[string]api.SoftwareInventory{
		"same":     {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "libssl3", Version: "3.0.1", Source: "openssl"}, {Name: "zsh", Version: "5"}}},
		"fixed":    {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "libssl3", Version: "3.0.3", Source: "openssl"}, {Name: "bash", Version: "5.1"}}},
		"two":      {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "bash", Version: "5.1"}, {Name: "bash-static", Version: "5.2", Source: "bash"}}},
		"alpine":   alpineInv,
		"musl":     {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "musl", Version: "1.2.4-r2"}}},
		"no match": {Ecosystem: "Debian:11", Format: "dpkg", Packages: []api.OSPackage{{Name: "bash", Version: "5.1"}, {Name: "musl", Version: "1.2.4-r2"}}},
	} {
		devs[name] = r.enroll(name, "acme")
		r.beat(devs[name], inv, true)
	}
	r.imp(osvAlpine, osvRec("DEBIAN-CVE-2026-3", "2026-12-01T00:00:00Z", "musl", "1.3", cvssCritical),
		strings.Replace(osvRec("DEBIAN-CVE-2026-4", "2026-12-01T00:00:00Z", "dash", "1", cvssCritical), "Debian:12", "Debian:11", 1))
	sc := scan()
	for name, dev := range devs {
		var dv api.DeviceVulns
		call(t, r.ts, admin, "GET", "/api/v1/devices/"+dev+"/vulnerabilities?severity=high&fixable=1", nil, &dv)
		var report, scanned []string
		for _, f := range dv.Findings {
			report = append(report, f.ID+" "+f.Package)
		}
		for _, v := range sc.sets[sc.refs[dev]] {
			scanned = append(scanned, v.id+" "+v.pkg)
		}
		slices.Sort(report)
		slices.Sort(scanned)
		want(t, name, scanned, report)
		if len(report) == 0 && name != "no match" {
			t.Errorf("%s: nothing found, so nothing compared", name)
		}
	}
}

// TestVulnScanScale measures the scan and the alert engine when every
// device has its own package list, the worst case (devices built from one
// image share theirs). ARMADA_SCALE_DEVICES=25000 for the size documented.
func TestVulnScanScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ARMADA_SCALE_DEVICES"))
	if n == 0 {
		t.Skip("set ARMADA_SCALE_DEVICES")
	}
	r := newVulnAlertRig(t)
	ctx := context.Background()
	tx, err := r.s.store.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	// Copies of the rig's own device under other names and keys.
	if _, err := tx.Exec(`CREATE TEMP TABLE d AS SELECT * FROM devices WHERE id=?`, r.e.devID); err != nil {
		t.Fatal(err)
	}
	const pkgs, vulnerable = 400, 40
	for i := range n {
		id := fmt.Sprintf("dev_scale%d", i)
		if _, err := tx.Exec(`UPDATE d SET id=?, name=?, key_hash=?`, id, id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO devices SELECT * FROM d`); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		inv := api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg"}
		for p := range pkgs {
			v := "1.0"
			if p == 0 {
				v = fmt.Sprintf("1.0.%d", i) // makes the list its own
			}
			inv.Packages = append(inv.Packages, api.OSPackage{Name: fmt.Sprintf("pkg%d", p), Version: v})
		}
		if err := r.s.store.PutDeviceSoftware(ctx, fmt.Sprintf("dev_scale%d", i), inv.Hash(), &inv, r.e.clock); err != nil {
			t.Fatal(err)
		}
	}
	var recs []string
	for p := range pkgs * 5 { // most don't affect the version installed
		fixed, sev := "0.9", cvssHigh
		if p < vulnerable {
			fixed = "2.0"
		}
		if p%2 == 0 {
			sev = cvssCritical
		}
		recs = append(recs, osvRec(fmt.Sprintf("DEBIAN-CVE-2026-%d", p), "2026-12-01T00:00:00Z", fmt.Sprintf("pkg%d", p%pkgs), fixed, sev))
	}
	r.imp(recs...)
	measure := func(what string, f func() error) {
		t.Helper()
		start := time.Now()
		if err := f(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s", what, time.Since(start).Round(time.Millisecond))
	}
	measure("engine tick without the rule", func() error { return r.s.Tick(ctx) })
	measure("first scan", func() error { return r.s.scanVulns(ctx) })
	measure("later scan", func() error { return r.s.scanVulns(ctx) })
	r.e.rule(t, api.AlertRule{Name: "CVEs", Condition: api.ConditionVulnerability, MinSeverity: api.HealthWarning})
	measure("engine tick with the rule", func() error { return r.s.Tick(ctx) })
	measure("engine tick with the rule", func() error { return r.s.Tick(ctx) })
	if got := r.firing(admin); len(got) != 1 || !strings.Contains(got[0], fmt.Sprintf("%d devices", n)) {
		t.Errorf("alerts: %q", got)
	}
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("heap: %d MB", ms.HeapAlloc>>20)
}
