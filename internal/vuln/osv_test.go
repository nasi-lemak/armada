package vuln

import (
	"math"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestCVSS3BaseScore(t *testing.T) {
	// Scores from NVD / the FIRST calculator.
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
		"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N": 2.5,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		got, err := CVSS3BaseScore(vec)
		if err != nil || math.Abs(got-want) > 1e-9 {
			t.Errorf("%s: %v %v, want %v", vec, got, err, want)
		}
	}
	for _, bad := range []string{"", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, err := CVSS3BaseScore(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// Records shaped like the OSV exports of each distribution.
const (
	debianRecord = `{"id":"DEBIAN-CVE-2024-6387","modified":"2024-07-10T00:00:00Z","summary":"",
	 "details":"A signal handler race condition was found in OpenSSH's server (sshd).\nMore text.",
	 "upstream":["CVE-2024-6387"],
	 "affected":[
	  {"package":{"ecosystem":"Debian:12","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"}]}]},
	  {"package":{"ecosystem":"Debian:11","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	usnRecord = `{"id":"USN-6859-1","modified":"2024-07-01T00:00:00Z","summary":"OpenSSH vulnerability",
	 "aliases":["CVE-2024-6387"],
	 "severity":[{"type":"Ubuntu","score":"high"},{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	 "affected":[
	  {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}],
	   "versions":["1:8.9p1-3","1:8.9p1-3ubuntu0.1"]},
	  {"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:7.6p1-4ubuntu0.7+esm3"}]}]}]}`
	alpineRecord = `{"id":"ALPINE-CVE-2023-5678","modified":"2023-11-10T00:00:00Z",
	 "affected":[{"package":{"ecosystem":"Alpine:v3.19","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.1.4-r1"}]}]}]}`
	almaRecord = `{"id":"ALSA-2024:2447","modified":"2024-05-01T00:00:00Z","summary":"Moderate: openssl security update",
	 "affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-27.el9"}]}]}],
	 "database_specific":{"severity":"Moderate"}}`
	npmRecord          = `{"id":"GHSA-xxxx","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
	lastAffectedRecord = `{"id":"DEBIAN-CVE-2099-0001","modified":"2099-01-01T00:00:00Z","summary":"Range with last_affected",
	 "affected":[{"package":{"ecosystem":"Debian:12","name":"zlib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1:1.2.12"},{"last_affected":"1:1.2.13.dfsg-1"}]}]}]}`
)

func mustReduce(t *testing.T, raw string) *Vuln {
	t.Helper()
	r, err := ParseRecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	v, ok := Reduce(r)
	if !ok {
		t.Fatalf("%s: nothing kept", r.ID)
	}
	return &v
}

func TestReduce(t *testing.T) {
	deb := mustReduce(t, debianRecord)
	if len(deb.Affected) != 2 || deb.Severity != SeverityUnknown || deb.Aliases[0] != "CVE-2024-6387" ||
		!strings.HasPrefix(deb.Summary, "A signal handler race") || strings.Contains(deb.Summary, "More text") {
		t.Errorf("debian: %+v", deb)
	}
	usn := mustReduce(t, usnRecord)
	if len(usn.Affected) != 1 || usn.Affected[0].Ecosystem != "Ubuntu:22.04" || usn.Severity != SeverityHigh || usn.Score != 8.1 {
		t.Errorf("ubuntu (Pro skipped, LTS dropped, worst severity): %+v", usn)
	}
	if alma := mustReduce(t, almaRecord); alma.Severity != SeverityMedium {
		t.Errorf("alma severity from database_specific: %q", alma.Severity)
	}
	// No rating field, but one in a Red Hat style title.
	titled := strings.Replace(strings.Replace(almaRecord, `"database_specific"`, `"x_unused"`, 1), `"Moderate: `, `"Important: `, 1)
	if alma := mustReduce(t, titled); alma.Severity != SeverityHigh {
		t.Errorf("alma severity from the title %q: %q", alma.Summary, alma.Severity)
	}
	for summary, want := range map[string]string{
		"Critical: kernel update": SeverityCritical, "Low: vim update": SeverityLow,
		"openssl: fix a crash": SeverityUnknown, "Security update: openssl": SeverityUnknown, "no colon": SeverityUnknown,
	} {
		v := Vuln{Summary: summary, Severity: SeverityUnknown}
		if RateBySummary(&v); v.Severity != want {
			t.Errorf("title %q rated %q, want %q", summary, v.Severity, want)
		}
	}
	if v := (Vuln{Summary: "Low: x", Severity: SeverityHigh}); RateBySummary(&v) || v.Severity != SeverityHigh {
		t.Error("a rating from the record was replaced by the title's")
	}
	r, _ := ParseRecord([]byte(npmRecord))
	if _, ok := Reduce(r); ok {
		t.Error("npm record kept")
	}
	if _, err := ParseRecord([]byte(`{"modified":"2024-01-01T00:00:00Z"}`)); err == nil {
		t.Error("record without id accepted")
	}
}

func TestAffects(t *testing.T) {
	deb := mustReduce(t, debianRecord)
	for v, want := range map[string]struct {
		affected bool
		fixed    string
	}{
		"1:9.2p1-2+deb12u2": {true, "1:9.2p1-2+deb12u3"},
		"1:9.2p1-2+deb12u3": {false, ""},
		"1:9.2p1-2+deb12u4": {false, ""},
		"1:9.2p1-2":         {true, "1:9.2p1-2+deb12u3"},
		"1:10.0p1-1":        {false, ""},
	} {
		ok, fixed := deb.Affected[0].Affects(v)
		if ok != want.affected || fixed != want.fixed {
			t.Errorf("debian 12 %s: %v %q, want %v %q", v, ok, fixed, want.affected, want.fixed)
		}
	}
	if ok, fixed := deb.Affected[1].Affects("1:8.4p1-5+deb11u3"); !ok || fixed != "" {
		t.Errorf("debian 11 has no fix yet: %v %q", ok, fixed)
	}
	la := mustReduce(t, lastAffectedRecord).Affected[0]
	for v, want := range map[string]bool{"1:1.2.11.dfsg-2": false, "1:1.2.12": true, "1:1.2.13.dfsg-1": true, "1:1.2.13.dfsg-2": false} {
		if ok, _ := la.Affects(v); ok != want {
			t.Errorf("last_affected %s: %v", v, ok)
		}
	}
	usn := mustReduce(t, usnRecord).Affected[0]
	if ok, fixed := usn.Affects("1:8.9p1-3ubuntu0.1"); !ok || fixed != "1:8.9p1-3ubuntu0.10" {
		t.Errorf("listed version: %v %q", ok, fixed)
	}
	alpine := mustReduce(t, alpineRecord).Affected[0]
	if ok, _ := alpine.Affects("3.1.4-r0"); !ok {
		t.Error("alpine r0")
	}
	if ok, _ := alpine.Affects("3.1.4-r1"); ok {
		t.Error("alpine r1 fixed")
	}
	alma := mustReduce(t, almaRecord).Affected[0]
	if ok, _ := alma.Affects("1:3.0.7-24.el9"); !ok {
		t.Error("alma 24")
	}
	if ok, _ := alma.Affects("1:3.0.7-27.el9"); ok {
		t.Error("alma 27 fixed")
	}
}

func TestMatch(t *testing.T) {
	var vs []*Vuln
	for _, r := range []string{debianRecord, usnRecord, alpineRecord, almaRecord, lastAffectedRecord} {
		vs = append(vs, mustReduce(t, r))
	}
	ix := NewIndex(vs)
	if ix.Records() != 5 || !ix.Covers("Debian:12") || !ix.Covers("Ubuntu:22.04") || ix.Covers("Ubuntu:18.04") || ix.Ecosystems()["Debian:12"] != 2 {
		t.Fatalf("index: %d %v", ix.Records(), ix.Ecosystems())
	}
	// Debian binaries from the openssh source: one finding, under the source name, at the source version.
	inv := &api.SoftwareInventory{Ecosystem: "Debian:12", Format: "dpkg", Packages: []api.OSPackage{
		{Name: "openssh-client", Version: "1:9.2p1-2+deb12u2", Source: "openssh"},
		{Name: "openssh-server", Version: "1:9.2p1-2+deb12u2", Source: "openssh"},
		{Name: "zlib1g", Version: "1:1.2.13.dfsg-1+b1", Source: "zlib", SourceVersion: "1:1.2.13.dfsg-1"},
		{Name: "bash", Version: "5.2.15-2+b2"},
	}}
	got := ix.Match(inv)
	if len(got) != 2 || got[0].ID != "DEBIAN-CVE-2099-0001" && got[1].ID != "DEBIAN-CVE-2099-0001" {
		t.Fatalf("debian findings: %+v", got)
	}
	for _, f := range got {
		switch f.ID {
		case "DEBIAN-CVE-2024-6387":
			if f.Package != "openssh" || f.Installed != "1:9.2p1-2+deb12u2" || f.Fixed != "1:9.2p1-2+deb12u3" {
				t.Errorf("openssh: %+v", f)
			}
		case "DEBIAN-CVE-2099-0001":
			if f.Installed != "1:1.2.13.dfsg-1" || f.Fixed != "" {
				t.Errorf("zlib uses the source version: %+v", f)
			}
		}
	}
	// The same packages on another release don't match Debian 12's records.
	inv.Ecosystem = "Debian:13"
	if got := ix.Match(inv); len(got) != 0 {
		t.Errorf("other release: %+v", got)
	}
	// rpm: the binary name is looked up too.
	rpm := &api.SoftwareInventory{Ecosystem: "AlmaLinux:9", Format: "rpm", Packages: []api.OSPackage{
		{Name: "openssl", Version: "1:3.0.7-24.el9", Source: "openssl"},
		{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Source: "openssl"},
	}}
	if got := ix.Match(rpm); len(got) != 1 || got[0].Severity != SeverityMedium {
		t.Errorf("alma: %+v", got)
	}
	// Worst first.
	fs := []api.VulnFinding{{ID: "b", Severity: "low"}, {ID: "a", Severity: "critical"}, {ID: "c", Severity: "high", Fixed: "2"}, {ID: "d", Severity: "high"}}
	SortFindings(fs)
	if fs[0].ID != "a" || fs[1].ID != "c" || fs[2].ID != "d" || fs[3].ID != "b" {
		t.Errorf("order: %+v", fs)
	}
}
