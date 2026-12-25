package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// OSV records, trimmed from the shapes osv.dev publishes.
const (
	osvDebianSSH = `{"id":"DEBIAN-CVE-2024-6387","modified":"2024-07-10T00:00:00Z","summary":"regreSSHion","aliases":["CVE-2024-6387"],
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected":[{"package":{"ecosystem":"Debian:12","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"}]}]}]}`
	osvDebianSSL = `{"id":"DEBIAN-CVE-2024-5535","modified":"2024-07-01T00:00:00Z","details":"SSL_select_next_proto buffer overread",
		"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	osvAlpine = `{"id":"ALPINE-CVE-2025-26519","modified":"2025-02-20T00:00:00Z","database_specific":{"severity":"high"},
		"affected":[{"package":{"ecosystem":"Alpine:v3.19","name":"musl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.4-r3"}]}]}]}`
	osvNPM = `{"id":"GHSA-xxxx-yyyy-zzzz","modified":"2024-01-01T00:00:00Z",
		"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.1"}]}]}]}`
)

var (
	debianInv = api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg", OS: "Debian GNU/Linux 12 (bookworm)", Packages: []api.OSPackage{
		{Name: "openssh-server", Version: "1:9.2p1-2+deb12u2", Source: "openssh", Arch: "amd64"},
		{Name: "libssl3", Version: "3.0.11-1~deb12u2+b1", Source: "openssl", SourceVersion: "3.0.11-1~deb12u2", Arch: "amd64"},
		{Name: "bash", Version: "5.2.15-2+b2", Arch: "amd64"},
	}}
	alpineInv = api.SoftwareInventory{Ecosystem: "Alpine:v3.19", Format: "apk", Packages: []api.OSPackage{
		{Name: "musl", Version: "1.2.4-r2", Arch: "x86_64"},
	}}
)

type vulnRig struct {
	t    *testing.T
	s    *Server
	ts   *httptest.Server
	keys map[string]string // device ID → key
}

func newVulnRig(t *testing.T) *vulnRig {
	s, ts := setup(t)
	return &vulnRig{t: t, s: s, ts: ts, keys: map[string]string{}}
}

func (r *vulnRig) enroll(name, customer string) string {
	r.t.Helper()
	var tok api.EnrollmentToken
	call(r.t, r.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"customer": customer}}, &tok)
	var er api.EnrollResponse
	if c := call(r.t, r.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux"}}, &er); c != 200 {
		r.t.Fatalf("enroll %s: %d", name, c)
	}
	r.keys[er.DeviceID] = er.DeviceKey
	return er.DeviceID
}

// beat sends a heartbeat with the inventory's hash, and the list itself
// if withList; it returns the hash the server says it holds.
func (r *vulnRig) beat(dev string, inv api.SoftwareInventory, withList bool) string {
	r.t.Helper()
	inv.Packages = append([]api.OSPackage(nil), inv.Packages...)
	req := api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, SoftwareHash: inv.Hash()}
	if withList {
		req.Software = &inv
	}
	var resp api.HeartbeatResponse
	if c := call(r.t, r.ts, r.keys[dev], "POST", "/api/v1/agent/heartbeat", req, &resp); c != 200 {
		r.t.Fatalf("heartbeat: %d", c)
	}
	return resp.SoftwareHash
}

func (r *vulnRig) importBody(tok, file string, body []byte) (int, api.VulnImport, string) {
	r.t.Helper()
	req, _ := http.NewRequest("POST", r.ts.URL+"/api/v1/vulnerabilities/import?file="+file, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var im api.VulnImport
	json.Unmarshal(b, &im)
	return resp.StatusCode, im, string(b)
}

func zipOf(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	return buf.Bytes()
}

func TestSoftwareInventoryHeartbeat(t *testing.T) {
	r := newVulnRig(t)
	a := r.enroll("web-1", "acme")
	b := r.enroll("web-2", "globex")
	hash := debianInv.Hash()

	// Nothing held yet: the server says "none", so the agent sends the list.
	if got := r.beat(a, debianInv, false); got != "none" {
		t.Fatalf("before any inventory: %q", got)
	}
	if got := r.beat(a, debianInv, true); got != hash {
		t.Fatalf("after sending it: %q, want %q", got, hash)
	}
	if got := r.beat(a, debianInv, false); got != hash {
		t.Fatalf("hash only: %q", got)
	}
	// A second device with the same image shares the stored set.
	r.beat(b, debianInv, true)
	infos, _ := r.s.store.SoftwareSetInfos(context.Background())
	if len(infos) != 1 || infos[hash].Packages != 3 || infos[hash].Ecosystem != "Debian:12" {
		t.Fatalf("sets: %+v", infos)
	}
	var sw api.DeviceSoftware
	if c := call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/software", nil, &sw); c != 200 || len(sw.Packages) != 3 || sw.Hash != hash || sw.OS == "" {
		t.Fatalf("device software: %d %+v", c, sw)
	}

	// An install: the new list replaces the old; the old set stays while
	// web-2 has it, and goes when nothing does.
	newer := debianInv
	newer.Packages = append(append([]api.OSPackage(nil), debianInv.Packages...), api.OSPackage{Name: "curl", Version: "7.88.1-10+deb12u5"})
	if got := r.beat(a, newer, true); got != newer.Hash() {
		t.Fatalf("after install: %q", got)
	}
	infos, _ = r.s.store.SoftwareSetInfos(context.Background())
	if len(infos) != 2 {
		t.Fatalf("want both sets while web-2 has the old one: %d", len(infos))
	}
	r.beat(b, newer, true)
	infos, _ = r.s.store.SoftwareSetInfos(context.Background())
	if len(infos) != 1 || infos[newer.Hash()].Packages != 4 {
		t.Fatalf("old set not dropped: %+v", infos)
	}

	// Deleting the devices drops the set too.
	call(t, r.ts, admin, "DELETE", "/api/v1/devices/"+a, nil, nil)
	call(t, r.ts, admin, "DELETE", "/api/v1/devices/"+b, nil, nil)
	if infos, _ = r.s.store.SoftwareSetInfos(context.Background()); len(infos) != 0 {
		t.Fatalf("sets left after deleting the devices: %+v", infos)
	}

	// Heartbeats without a hash (older agents, other OSes) get none back.
	c := r.enroll("old-agent", "acme")
	var resp api.HeartbeatResponse
	call(t, r.ts, r.keys[c], "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}}, &resp)
	if resp.SoftwareHash != "" {
		t.Errorf("answered a heartbeat without a hash: %q", resp.SoftwareHash)
	}
}

func TestSoftwareInventoryLimits(t *testing.T) {
	r := newVulnRig(t)
	a := r.enroll("web-1", "acme")
	for name, inv := range map[string]api.SoftwareInventory{
		"too many packages": {Ecosystem: "Debian:12", Format: "dpkg", Packages: make([]api.OSPackage, api.MaxSoftwarePackages+1)},
		"unknown format":    {Ecosystem: "Debian:12", Format: "msi", Packages: debianInv.Packages},
		"empty version":     {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "bash"}}},
		"long name":         {Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: strings.Repeat("x", 201), Version: "1"}}},
	} {
		if name == "too many packages" {
			for i := range inv.Packages {
				inv.Packages[i] = api.OSPackage{Name: "p" + strconv.Itoa(i), Version: "1"}
			}
		}
		// Acknowledged (so the agent doesn't resend it), but not stored.
		if got := r.beat(a, inv, true); got != inv.Hash() {
			t.Errorf("%s: answered %q", name, got)
		}
		if h, _ := r.s.store.DeviceSoftwareHash(context.Background(), a); h != "" {
			t.Errorf("%s: stored", name)
		}
	}
	// An invalid list after a valid one: the old one is dropped (it is no
	// longer what the device has), and the device's hash is acknowledged
	// so it doesn't resend.
	if got := r.beat(a, debianInv, true); got != debianInv.Hash() {
		t.Fatalf("valid list: %q", got)
	}
	bad := api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{{Name: "bash"}}}
	r.beat(a, bad, true)
	if h, _ := r.s.store.DeviceSoftwareHash(context.Background(), a); h != "" {
		t.Errorf("old list still held after an invalid one: %q", h)
	}
	if got := r.beat(a, bad, false); got != bad.Hash() {
		t.Errorf("hash-only after an invalid list: %q (the agent would resend)", got)
	}
	// A device whose hash differs from the server's: stored under the
	// server's, answered with the device's.
	req := api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux"}, SoftwareHash: "hashed-differently", Software: &debianInv}
	var resp api.HeartbeatResponse
	call(t, r.ts, r.keys[a], "POST", "/api/v1/agent/heartbeat", req, &resp)
	if h, _ := r.s.store.DeviceSoftwareHash(context.Background(), a); resp.SoftwareHash != "hashed-differently" || h != debianInv.Hash() {
		t.Errorf("mismatched hash: answered %q, stored %q", resp.SoftwareHash, h)
	}
	req.Software = nil
	resp = api.HeartbeatResponse{}
	call(t, r.ts, r.keys[a], "POST", "/api/v1/agent/heartbeat", req, &resp)
	if resp.SoftwareHash != "hashed-differently" {
		t.Errorf("hash-only after a mismatch: %q (the agent would resend)", resp.SoftwareHash)
	}

	// A 20,000-package list fits in a heartbeat.
	big := api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg"}
	for i := range api.MaxSoftwarePackages {
		big.Packages = append(big.Packages, api.OSPackage{Name: "package-number-" + strconv.Itoa(i), Version: "1:2.3.4-5+deb12u6", Arch: "amd64", Source: "src-" + strconv.Itoa(i/10)})
	}
	if got := r.beat(a, big, true); got != big.Hash() {
		t.Fatalf("big list: %q", got)
	}
}

func TestVulnImportAndMatch(t *testing.T) {
	r := newVulnRig(t)
	a := r.enroll("web-1", "acme")
	b := r.enroll("web-2", "globex")
	c := r.enroll("edge-1", "acme")
	r.beat(a, debianInv, true)
	r.beat(b, debianInv, true)
	r.beat(c, alpineInv, true)

	// Before any import: the setup check says so, and reports say why
	// they're empty.
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupWarn || !strings.Contains(chk.Detail, "no vulnerability data") {
		t.Errorf("setup check before import: %+v", chk)
	}
	var dv api.DeviceVulns
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/vulnerabilities", nil, &dv)
	if len(dv.Findings) != 0 || !strings.Contains(dv.Note, "no vulnerability data imported") || dv.Packages != 3 {
		t.Errorf("before import: %+v", dv)
	}

	// A zip as osv.dev publishes it, plus a record for an ecosystem
	// Armada doesn't match and a file that isn't JSON.
	body := zipOf(t, map[string]string{
		"DEBIAN-CVE-2024-6387.json": osvDebianSSH,
		"DEBIAN-CVE-2024-5535.json": osvDebianSSL,
		"GHSA-xxxx-yyyy-zzzz.json":  osvNPM,
		"README.txt":                "not a record",
	})
	code, im, msg := r.importBody(admin, "Debian.zip", body)
	if code != 200 || im.Records != 2 || im.Added != 2 || im.Skipped != 1 || im.File != "Debian.zip" {
		t.Fatalf("zip import: %d %+v %s", code, im, msg)
	}
	// A JSON array.
	code, im, msg = r.importBody(admin, "alpine.json", []byte("["+osvAlpine+"]"))
	if code != 200 || im.Added != 1 {
		t.Fatalf("array import: %d %+v %s", code, im, msg)
	}

	dv = api.DeviceVulns{}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/vulnerabilities", nil, &dv)
	if dv.Note != "" || !dv.Covered || dv.Ecosystem != "Debian:12" || len(dv.Findings) != 2 {
		t.Fatalf("device report: %+v", dv)
	}
	f := dv.Findings[0] // critical first
	if f.ID != "DEBIAN-CVE-2024-6387" || f.Severity != "high" || f.Score != 8.1 || f.Package != "openssh" ||
		f.Installed != "1:9.2p1-2+deb12u2" || f.Fixed != "1:9.2p1-2+deb12u3" || f.Summary != "regreSSHion" {
		t.Errorf("openssh finding: %+v", f)
	}
	if f := dv.Findings[1]; f.ID != "DEBIAN-CVE-2024-5535" || f.Package != "openssl" || f.Installed != "3.0.11-1~deb12u2" || f.Fixed != "" || f.Severity != "unknown" {
		t.Errorf("openssl finding (matched by source version, no fix): %+v", f)
	}
	dv = api.DeviceVulns{}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/vulnerabilities?fixable=1", nil, &dv)
	if len(dv.Findings) != 1 {
		t.Errorf("fixable only: %d", len(dv.Findings))
	}
	dv = api.DeviceVulns{}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/vulnerabilities?severity=critical", nil, &dv)
	if len(dv.Findings) != 0 {
		t.Errorf("critical only: %d", len(dv.Findings))
	}

	// Fleet: the openssh finding on both Debian devices, worst first.
	var fv api.FleetVulns
	call(t, r.ts, admin, "GET", "/api/v1/vulnerabilities", nil, &fv)
	if fv.Devices != 3 || fv.DevicesAffected != 3 || len(fv.Vulns) != 3 || fv.Fixable != 2 || fv.BySeverity["high"] != 2 || fv.Database.Records != 3 {
		t.Fatalf("fleet: %+v", fv)
	}
	if v := fv.Vulns[0]; v.ID != "DEBIAN-CVE-2024-6387" || v.Devices != 2 || len(v.DeviceIDs) != 2 || v.Ecosystems[0] != "Debian:12" {
		t.Errorf("fleet first: %+v", v)
	}

	// A customer's user sees their own devices only.
	if code := call(t, r.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "it@acme.com", Password: "acme-password-1",
		Grants: []api.Grant{{Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"customer": "acme"}}}}}, nil); code != 201 {
		t.Fatalf("create user: %d", code)
	}
	var lr api.LoginResponse
	call(t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "it@acme.com", Password: "acme-password-1"}, &lr)
	fv = api.FleetVulns{}
	call(t, r.ts, lr.Token, "GET", "/api/v1/vulnerabilities", nil, &fv)
	if fv.Devices != 2 || len(fv.Vulns) != 3 || fv.Vulns[0].Devices != 1 || fv.Vulns[0].DeviceIDs[0] != a {
		t.Errorf("acme's view: %+v", fv)
	}
	if code := call(t, r.ts, lr.Token, "GET", "/api/v1/devices/"+b+"/vulnerabilities", nil, nil); code != 404 {
		t.Errorf("another customer's device: %d", code)
	}
	if code, _, _ := r.importBody(lr.Token, "x.json", []byte(osvAlpine)); code != 403 {
		t.Errorf("a viewer imported: %d", code)
	}

	// Re-importing the same records changes nothing; a newer copy replaces
	// the old; a withdrawn record is removed.
	code, im, _ = r.importBody(admin, "Debian.zip", body)
	if code != 200 || im.Added != 0 || im.Updated != 0 {
		t.Errorf("re-import: %+v", im)
	}
	fixed := strings.Replace(strings.Replace(osvDebianSSL, `"2024-07-01T00:00:00Z"`, `"2024-08-01T00:00:00Z"`, 1), `{"introduced":"0"}]`, `{"introduced":"0"},{"fixed":"3.0.13-1~deb12u1"}]`, 1)
	withdrawn := strings.Replace(osvAlpine, `"modified"`, `"withdrawn":"2025-03-01T00:00:00Z","modified"`, 1)
	code, im, msg = r.importBody(admin, "update.json", []byte("["+fixed+","+withdrawn+"]"))
	if code != 200 || im.Updated != 1 || im.Withdraw != 1 {
		t.Fatalf("update: %d %+v %s", code, im, msg)
	}
	dv = api.DeviceVulns{}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+a+"/vulnerabilities?fixable=1", nil, &dv)
	if len(dv.Findings) != 2 || dv.Findings[1].Fixed != "3.0.13-1~deb12u1" {
		t.Errorf("after the update: %+v", dv.Findings)
	}
	dv = api.DeviceVulns{}
	call(t, r.ts, admin, "GET", "/api/v1/devices/"+c+"/vulnerabilities", nil, &dv)
	if len(dv.Findings) != 0 || !strings.Contains(dv.Note, "no records for Alpine:v3.19") {
		t.Errorf("after the withdrawal: %+v", dv)
	}

	var st api.VulnDBStatus
	call(t, r.ts, admin, "GET", "/api/v1/vulnerabilities/status", nil, &st)
	if st.Records != 2 || st.Ecosystems["Debian:12"] != 2 || len(st.Imports) != 4 || st.ImportedAt == nil || st.Imports[0].File != "update.json" {
		t.Errorf("status: %+v", st)
	}
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupOK {
		t.Errorf("setup check after import: %+v", chk)
	}
	r.s.now = func() time.Time { return time.Now().UTC().Add(31 * 24 * time.Hour) }
	if chk := r.s.checkVulnData(context.Background()); chk.Status != api.SetupWarn || !strings.Contains(chk.Detail, "last imported") {
		t.Errorf("setup check, a month on: %+v", chk)
	}

	// The import is in the activity log.
	var evs []api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?type=vulns.imported", nil, &evs)
	if len(evs) != 4 || !strings.Contains(evs[0].Message, "update.json") {
		t.Errorf("events: %d %+v", len(evs), evs)
	}
}

func TestVulnImportRejects(t *testing.T) {
	r := newVulnRig(t)
	for name, body := range map[string][]byte{
		"not json":       []byte("hello"),
		"no records":     []byte("[]"),
		"not a record":   []byte(`[{"foo":1}]`),
		"zip of nothing": zipOf(t, map[string]string{"a.txt": "x"}),
		"bad zip":        append([]byte("PK\x03\x04"), make([]byte, 100)...),
		"number":         []byte("42"),
	} {
		if code, _, msg := r.importBody(admin, "f", body); code != 400 {
			t.Errorf("%s: %d %s", name, code, msg)
		}
	}
	// A record over the size limit inside a zip.
	big := `{"id":"X","modified":"2024-01-01T00:00:00Z","details":"` + strings.Repeat("a", vulnRecordMaxBytes) + `"}`
	if code, _, msg := r.importBody(admin, "f.zip", zipOf(t, map[string]string{"x.json": big})); code != 400 || !strings.Contains(msg, "larger than 8 MB") {
		t.Errorf("oversized record: %d %s", code, msg)
	}
	var st api.VulnDBStatus
	call(t, r.ts, admin, "GET", "/api/v1/vulnerabilities/status", nil, &st)
	if st.Records != 0 || len(st.Imports) != 0 {
		t.Errorf("a rejected import left something: %+v", st)
	}
}
