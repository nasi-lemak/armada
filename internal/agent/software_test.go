package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

const dpkgSample = `Package: openssh-server
Status: install ok installed
Priority: optional
Architecture: arm64
Source: openssh
Version: 1:9.2p1-2+deb12u2
Description: secure shell (SSH) server
 a second description line
 Package: not-a-package

Package: libssl3
Status: hold ok installed
Architecture: arm64
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1

Package: removed-pkg
Status: deinstall ok config-files
Architecture: all
Version: 1.0-1

Package: half-installed
Status: install reinstreq half-installed
Version: 2.0-1

Package: bash
Status: install ok installed
Architecture: arm64
Version: 5.2.15-2+b2
`

func TestParseDpkgStatus(t *testing.T) {
	got, err := parseDpkgStatus(strings.NewReader(dpkgSample))
	if err != nil {
		t.Fatal(err)
	}
	want := []api.OSPackage{
		{Name: "openssh-server", Version: "1:9.2p1-2+deb12u2", Source: "openssh", Arch: "arm64"},
		{Name: "libssl3", Version: "3.0.11-1~deb12u2+b1", Source: "openssl", SourceVersion: "3.0.11-1~deb12u2", Arch: "arm64"},
		{Name: "bash", Version: "5.2.15-2+b2", Arch: "arm64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseAPKInstalled(t *testing.T) {
	in := "C:Q1abc=\nP:musl\nV:1.2.4-r2\nA:aarch64\nS:383152\no:musl\nm:Somebody\n\n" +
		"P:libcrypto3\nV:3.1.4-r5\nA:aarch64\no:openssl\nD:so:libc.musl-aarch64.so.1\n\nP:noversion\n"
	got, err := parseAPKInstalled(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []api.OSPackage{
		{Name: "musl", Version: "1.2.4-r2", Arch: "aarch64"},
		{Name: "libcrypto3", Version: "3.1.4-r5", Source: "openssl", Arch: "aarch64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseRPMList(t *testing.T) {
	in := "openssl-libs\t1:3.0.7-24.el9\topenssl-3.0.7-24.el9.src.rpm\tx86_64\n" +
		"bash\t0:5.1.8-6.el9_1\tbash-5.1.8-6.el9_1.src.rpm\tx86_64\n" +
		"gpg-pubkey\t0:3abb34f8-5ffd890e\t(none)\t(none)\n" +
		"python3-libs\t0:3.9.18-1.el9_3\tpython3.9-3.9.18-1.el9_3.src.rpm\tx86_64\n" +
		"garbage line\n"
	got := parseRPMList(in)
	want := []api.OSPackage{
		{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Source: "openssl", Arch: "x86_64"},
		{Name: "bash", Version: "5.1.8-6.el9_1", Arch: "x86_64"},
		{Name: "python3-libs", Version: "3.9.18-1.el9_3", Source: "python3.9", Arch: "x86_64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if s := srpmName("(none)"); s != "" {
		t.Errorf("srpmName((none)) = %q", s)
	}
}

func TestEcosystemFor(t *testing.T) {
	for _, c := range []struct{ id, ver, want string }{
		{"debian", "12", "Debian:12"},
		{"raspbian", "11", "Debian:11"},
		{"ubuntu", "24.04", "Ubuntu:24.04"},
		{"alpine", "3.19.1", "Alpine:v3.19"},
		{"alpine", "3", ""},
		{"almalinux", "9.4", "AlmaLinux:9"},
		{"rocky", "8.10", "Rocky Linux:8"},
		{"fedora", "40", ""},
		{"debian", "", ""}, // testing/sid has no VERSION_ID
	} {
		if got := ecosystemFor(map[string]string{"ID": c.id, "VERSION_ID": c.ver}); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.id, c.ver, got, c.want)
		}
	}
}

// softwareRoot makes a directory tree with an os-release and a dpkg status.
func softwareRoot(t *testing.T, status string) string {
	root := t.TempDir()
	for p, s := range map[string]string{
		"etc/os-release":      "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status": status,
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSoftwareTracker(t *testing.T) {
	ctx := context.Background()
	root := softwareRoot(t, dpkgSample)
	tr := &softwareTracker{root: root}
	now := time.Now()

	// First heartbeat: the hash only; the server hasn't said what it has.
	var req api.HeartbeatRequest
	tr.attach(ctx, &req, now)
	if req.SoftwareHash == "" || req.Software != nil {
		t.Fatalf("first: hash %q, list %v", req.SoftwareHash, req.Software != nil)
	}
	hash := req.SoftwareHash
	tr.acknowledge(&req, &api.HeartbeatResponse{SoftwareHash: "none"})

	// The server has none: the list goes.
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now.Add(time.Minute))
	if req.Software == nil || len(req.Software.Packages) != 3 || req.Software.Ecosystem != "Debian:12" || req.Software.Format != "dpkg" {
		t.Fatalf("second: %+v", req.Software)
	}
	if req.Software.OS != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("OS = %q", req.Software.OS)
	}
	tr.acknowledge(&req, &api.HeartbeatResponse{SoftwareHash: hash})

	// Acknowledged: hash only again.
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now.Add(2*time.Minute))
	if req.SoftwareHash != hash || req.Software != nil {
		t.Fatalf("third: hash %q, list %v", req.SoftwareHash, req.Software != nil)
	}
	tr.acknowledge(&req, &api.HeartbeatResponse{SoftwareHash: hash})

	// An install changes the database: rescanned, and the new list goes.
	status := dpkgSample + "\nPackage: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u5\n"
	p := filepath.Join(root, "var/lib/dpkg/status")
	os.WriteFile(p, []byte(status), 0o644)
	later := time.Now().Add(time.Hour)
	os.Chtimes(p, later, later)
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now.Add(3*time.Minute))
	if req.SoftwareHash == hash || req.Software == nil || len(req.Software.Packages) != 4 {
		t.Fatalf("after install: hash %q, list %+v", req.SoftwareHash, req.Software)
	}
	if req.Software.Hash() != req.SoftwareHash {
		t.Error("the list sent doesn't hash to the hash sent")
	}
}

func TestSoftwareTrackerOlderServer(t *testing.T) {
	ctx := context.Background()
	tr := &softwareTracker{root: softwareRoot(t, dpkgSample)}
	now := time.Now()
	var req api.HeartbeatRequest
	tr.attach(ctx, &req, now)
	tr.acknowledge(&req, &api.HeartbeatResponse{}) // says nothing
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now)
	if req.Software == nil {
		t.Fatal("the list wasn't sent once to find out")
	}
	tr.acknowledge(&req, &api.HeartbeatResponse{}) // still nothing: an older server
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now)
	if req.SoftwareHash != "" || req.Software != nil {
		t.Errorf("still sending to an older server: %q %v", req.SoftwareHash, req.Software != nil)
	}
}

func TestSoftwareTrackerNoPackageManager(t *testing.T) {
	tr := &softwareTracker{root: t.TempDir()}
	var req api.HeartbeatRequest
	tr.attach(context.Background(), &req, time.Now())
	if req.SoftwareHash != "" || req.Software != nil {
		t.Errorf("sent an inventory from an empty root: %q", req.SoftwareHash)
	}
}

// TestCollectSoftwareLive reads this machine's own package database, when
// it has one Armada reads.
func TestCollectSoftwareLive(t *testing.T) {
	inv, err := collectSoftware(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	if inv == nil {
		t.Skip("no dpkg, apk or rpm database here")
	}
	if len(inv.Packages) < 10 {
		t.Errorf("only %d packages", len(inv.Packages))
	}
	for _, p := range inv.Packages {
		if p.Name == "" || p.Version == "" {
			t.Fatalf("incomplete package %+v", p)
		}
	}
	t.Logf("%s (%s, %s): %d packages", inv.OS, inv.Ecosystem, inv.Format, len(inv.Packages))
}

func TestSoftwareTrackerTooLarge(t *testing.T) {
	ctx := context.Background()
	tr := &softwareTracker{root: softwareRoot(t, dpkgSample)}
	now := time.Now()
	var req api.HeartbeatRequest
	tr.attach(ctx, &req, now)
	tr.acknowledge(&req, &api.HeartbeatResponse{SoftwareHash: "none"})
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now)
	if req.Software == nil {
		t.Fatal("list not sent")
	}
	if tr.failed(&req, errors.New("connection refused")) {
		t.Error("a network error counted as too large")
	}
	if !tr.failed(&req, &HTTPError{Status: http.StatusRequestEntityTooLarge}) {
		t.Fatal("413 not noticed")
	}
	req = api.HeartbeatRequest{}
	tr.attach(ctx, &req, now)
	if req.Software != nil || req.SoftwareHash == "" {
		t.Errorf("after 413: list %v, hash %q", req.Software != nil, req.SoftwareHash)
	}
}
