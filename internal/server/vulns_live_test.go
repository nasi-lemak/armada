package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// liveExpect names, for inventories taken from older distribution images,
// a source package that certainly has a fixed vulnerability in that
// image (glibc: CVE-2023-4911 and later; Alpine's openssl 3.1.0: several).
var liveExpect = map[string]string{
	"debian-12.1":           "glibc",
	"ubuntu-jammy-20230425": "glibc",
	"alpine-3.18.0":         "openssl",
	"almalinux-9.2":         "glibc",
	"rockylinux-9.2":        "glibc",
}

// TestVulnLiveData imports complete OSV exports and matches package
// inventories taken by armada-agent inside real distribution images (the
// "Vulnerability data" workflow prepares both). ARMADA_OSV_LIVE is a
// folder with osv/*.zip and inventory/*.json; a summary is written to
// summary.md there.
func TestVulnLiveData(t *testing.T) {
	dir := os.Getenv("ARMADA_OSV_LIVE")
	if dir == "" {
		t.Skip("set ARMADA_OSV_LIVE (see .github/workflows/vulndata.yml)")
	}
	r := newVulnRig(t)
	var sum strings.Builder
	sum.WriteString("## OSV import\n\n| File | Size | Records | Skipped | Withdrawn | Time |\n|---|---|---|---|---|---|\n")
	zips, _ := filepath.Glob(filepath.Join(dir, "osv", "*.zip"))
	if len(zips) == 0 {
		t.Fatal("no osv/*.zip")
	}
	for _, z := range zips {
		f, err := os.Open(z)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := f.Stat()
		start := time.Now()
		req, _ := http.NewRequest("POST", r.ts.URL+"/api/v1/vulnerabilities/import?file="+filepath.Base(z), f)
		req.Header.Set("Authorization", "Bearer "+admin)
		req.ContentLength = st.Size()
		resp, err := http.DefaultClient.Do(req)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var im api.VulnImport
		if resp.StatusCode != 200 || json.Unmarshal(b, &im) != nil {
			t.Fatalf("%s: %d %s", z, resp.StatusCode, b)
		}
		took := time.Since(start)
		t.Logf("%s (%d MB): %+v in %s", filepath.Base(z), st.Size()>>20, im, took.Round(time.Millisecond))
		fmt.Fprintf(&sum, "| %s | %d MB | %d | %d | %d | %s |\n", filepath.Base(z), st.Size()>>20, im.Records, im.Skipped, im.Withdraw, took.Round(time.Second))
		if im.Records < 1000 {
			t.Errorf("%s: only %d records for supported ecosystems", z, im.Records)
		}
	}

	// What the imports cost: the process's peak memory so far, the heap
	// held now, and the database on disk.
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	start := time.Now()
	stats, _, err := r.s.vulnIndex(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	statsTook := time.Since(start)
	dbSize := int64(0)
	files, _ := filepath.Glob(filepath.Join(r.s.cfg.DataDir, "armada.db*"))
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			dbSize += fi.Size()
		}
	}
	ecos := stats.Ecosystems()
	fmt.Fprintf(&sum, "\nStored: %d records, %d releases; database %d MB. Counting them took %s. Peak memory of the test process during the imports %s; heap held afterwards %d MB.\n",
		stats.Records(), len(ecos), dbSize>>20, statsTook.Round(time.Millisecond), peakRSS(), ms.HeapAlloc>>20)
	t.Logf("stored: %d records, %d releases, database %d MB, counted in %s, peak RSS %s, heap %d MB", stats.Records(), len(ecos), dbSize>>20, statsTook, peakRSS(), ms.HeapAlloc>>20)

	sum.WriteString("\n## Distribution images\n\n| Image | Release | Packages | Findings | Critical | High | Fixable | Expected |\n|---|---|---|---|---|---|---|---|\n")
	invs, _ := filepath.Glob(filepath.Join(dir, "inventory", "*.json"))
	if len(invs) == 0 {
		t.Fatal("no inventory/*.json")
	}
	seen := map[string]bool{}
	for _, p := range invs {
		name := strings.TrimSuffix(filepath.Base(p), ".json")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Hash string `json:"hash"`
			api.SoftwareInventory
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		inv := got.SoftwareInventory
		if got.Hash != inv.Hash() {
			t.Errorf("%s: the agent's hash %s, recomputed %s", name, got.Hash, inv.Hash())
		}
		if inv.Ecosystem == "" || len(inv.Packages) < 10 {
			t.Errorf("%s: ecosystem %q, %d packages", name, inv.Ecosystem, len(inv.Packages))
			continue
		}
		dev := r.enroll(name, "live")
		if h := r.beat(dev, inv, true); h != inv.Hash() {
			t.Fatalf("%s: heartbeat answered %q", name, h)
		}
		var dv api.DeviceVulns
		start := time.Now()
		if c := call(t, r.ts, admin, "GET", "/api/v1/devices/"+dev+"/vulnerabilities", nil, &dv); c != 200 {
			t.Fatalf("%s: %d", name, c)
		}
		took := time.Since(start)
		if !dv.Covered || dv.Note != "" {
			t.Errorf("%s (%s): covered %v, note %q", name, inv.Ecosystem, dv.Covered, dv.Note)
		}
		by := map[string]int{}
		fixable := 0
		cmp := vuln.CompareFor(inv.Ecosystem)
		found := false
		for _, f := range dv.Findings {
			by[f.Severity]++
			if f.Fixed != "" {
				fixable++
				if cmp(f.Installed, f.Fixed) >= 0 {
					t.Errorf("%s: %s %s installed %s is not before the fix %s", name, f.ID, f.Package, f.Installed, f.Fixed)
				}
			}
			if f.Package == liveExpect[name] && f.Fixed != "" {
				found = true
			}
		}
		expect := "—"
		if pkg, ok := liveExpect[name]; ok {
			seen[name] = true
			expect = pkg + " ✓"
			if !found {
				expect = pkg + " ✗"
				t.Errorf("%s: no fixed finding for %s among %d", name, pkg, len(dv.Findings))
			}
		}
		// Red Hat style advisories carry their rating in a field or in
		// their title; most findings must have one.
		if fam, _, _ := strings.Cut(inv.Ecosystem, ":"); (fam == "AlmaLinux" || fam == "Rocky Linux") && by["unknown"]*2 > len(dv.Findings) {
			t.Errorf("%s: %d of %d findings without a severity", name, by["unknown"], len(dv.Findings))
		}
		t.Logf("%s (%s, %d packages): %d findings %v, %d fixable, in %s", name, inv.Ecosystem, len(inv.Packages), len(dv.Findings), by, fixable, took.Round(time.Millisecond))
		for i, f := range dv.Findings {
			if i == 5 {
				break
			}
			t.Logf("  %s %s %s %s → %s: %s", f.ID, f.Severity, f.Package, f.Installed, f.Fixed, f.Summary)
		}
		fmt.Fprintf(&sum, "| %s | %s | %d | %d | %d | %d | %d | %s |\n", name, inv.Ecosystem, len(inv.Packages), len(dv.Findings), by["critical"], by["high"], fixable, expect)
	}
	for name := range liveExpect {
		if !seen[name] {
			t.Errorf("no inventory from %s", name)
		}
	}
	var fv api.FleetVulns
	start = time.Now()
	call(t, r.ts, admin, "GET", "/api/v1/vulnerabilities?limit=20", nil, &fv)
	fmt.Fprintf(&sum, "\nFleet view: %d devices, %d affected, answered in %s.\n", fv.Devices, fv.DevicesAffected, time.Since(start).Round(time.Millisecond))
	runtime.GC()
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(&sum, "Peak memory of the test process overall %s; heap held at the end %d MB.\n", peakRSS(), ms.HeapAlloc>>20)
	t.Logf("end: peak RSS %s, heap %d MB", peakRSS(), ms.HeapAlloc>>20)
	os.WriteFile(filepath.Join(dir, "summary.md"), []byte(sum.String()), 0o644)
}

// peakRSS is the process's peak resident memory (Linux), or "?".
func peakRSS() string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "?"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "?"
}
