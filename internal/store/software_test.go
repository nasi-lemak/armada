package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/vuln"
)

func testVuln(id string, mod time.Time, targets ...vuln.Target) *vuln.Vuln {
	return &vuln.Vuln{ID: id, Modified: mod, Summary: "s " + id, Severity: vuln.SeverityHigh, Affected: targets}
}

func target(eco, name, fixed string) vuln.Target {
	return vuln.Target{Ecosystem: eco, Name: name, Ranges: []vuln.Range{{Type: "ECOSYSTEM", Events: []vuln.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
}

// Records are read back per package, newer copies win, withdrawn ones go,
// and a lookup of many packages is batched.
func TestVulnRecordsByPackage(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var vs []*vuln.Vuln
	for i := range 1000 {
		vs = append(vs, testVuln(fmt.Sprintf("V-%04d", i), t0, target("Debian:12", fmt.Sprintf("pkg%04d", i), "2.0"), target("Debian:11", fmt.Sprintf("pkg%04d", i), "1.5")))
	}
	res, err := s.PutVulns(ctx, vs, nil)
	if err != nil || res.Added != 1000 {
		t.Fatalf("put: %+v %v", res, err)
	}
	names := []string{}
	for i := range 1000 {
		names = append(names, fmt.Sprintf("pkg%04d", i))
	}
	cands, err := s.VulnCandidates(ctx, "Debian:12", append(names, "absent"))
	if err != nil || len(cands) != 1000 {
		t.Fatalf("candidates: %d %v", len(cands), err)
	}
	for _, c := range cands {
		if c.Target.Ecosystem != "Debian:12" || c.Vuln.Summary != "s "+c.Vuln.ID || len(c.Vuln.Affected) != 0 {
			t.Fatalf("candidate %+v", c)
		}
	}
	total, ecos, err := s.VulnStats(ctx)
	if err != nil || total != 1000 || ecos["Debian:12"] != 1000 || ecos["Debian:11"] != 1000 {
		t.Fatalf("stats %d %v %v", total, ecos, err)
	}

	// An older copy is ignored; a newer one replaces the packages.
	res, err = s.PutVulns(ctx, []*vuln.Vuln{
		testVuln("V-0000", t0.Add(-time.Hour), target("Debian:12", "other", "9")),
		testVuln("V-0001", t0.Add(time.Hour), target("Debian:12", "moved", "3.0")),
	}, []string{"V-0002", "NOT-THERE"})
	if err != nil || res.Unchanged != 1 || res.Updated != 1 || res.Withdrawn != 1 {
		t.Fatalf("second put: %+v %v", res, err)
	}
	got := func(eco string, names ...string) []string {
		cs, err := s.VulnCandidates(ctx, eco, names)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range cs {
			ids = append(ids, c.Vuln.ID+"/"+c.Target.Name)
		}
		sort.Strings(ids)
		return ids
	}
	if ids := got("Debian:12", "pkg0000", "other", "pkg0001", "moved", "pkg0002"); fmt.Sprint(ids) != "[V-0000/pkg0000 V-0001/moved]" {
		t.Fatalf("after update: %v", ids)
	}
	if ids := got("Debian:11", "pkg0001", "pkg0002"); len(ids) != 0 {
		t.Fatalf("the updated record lost its Debian 11 entry and the withdrawn one is gone: %v", ids)
	}
	if total, _, _ := s.VulnStats(ctx); total != 999 {
		t.Fatalf("total after withdrawal %d", total)
	}
}

// Records stored whole by an earlier build are split by package when the
// database is upgraded.
func TestVulnRecordsMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "armada.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// As migration 34 stored them: the whole record in vulns.data.
	for _, v := range []*vuln.Vuln{
		testVuln("OLD-1", t0, target("Ubuntu:22.04", "openssl", "3.0.2-0ubuntu1.10"), target("Ubuntu:24.04", "openssl", "3.0.13-0ubuntu3.1")),
		testVuln("OLD-2", t0, target("Alpine:v3.19", "musl", "1.2.4-r3")),
		{ID: "ALSA-2023:1", Modified: t0, Summary: "Important: openssl security update", Severity: vuln.SeverityUnknown,
			Affected: []vuln.Target{target("AlmaLinux:9", "openssl", "1:3.0.7-17.el9_2")}},
	} {
		data, err := gzipJSON(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO vulns (id, modified, data) VALUES (?,?,?)`, v.ID, ts(v.Modified), data); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{`DROP TABLE vuln_targets`, `ALTER TABLE devices DROP COLUMN bound_key`,
		`DROP INDEX devices_enroll_attempt`, `ALTER TABLE devices DROP COLUMN enroll_attempt`, `DELETE FROM schema_migrations WHERE version >= 36`, `DELETE FROM schema_migrations WHERE version >= 37`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cs, err := s.VulnCandidates(ctx, "Ubuntu:24.04", []string{"openssl"})
	if err != nil || len(cs) != 1 || cs[0].Vuln.ID != "OLD-1" || cs[0].Target.Ranges[0].Events[1].Fixed != "3.0.13-0ubuntu3.1" {
		t.Fatalf("after upgrade: %+v %v", cs, err)
	}
	total, ecos, err := s.VulnStats(ctx)
	if err != nil || total != 3 || len(ecos) != 4 {
		t.Fatalf("stats %d %v %v", total, ecos, err)
	}
	// The details row no longer carries the packages.
	var data []byte
	if err := s.db.QueryRowContext(ctx, `SELECT data FROM vulns WHERE id='OLD-1'`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var v vuln.Vuln
	if err := gunzipJSON(data, &v); err != nil || len(v.Affected) != 0 || v.Summary != "s OLD-1" {
		t.Fatalf("details %+v %v", v, err)
	}
	// The AlmaLinux advisory got the rating in its title (migration 37);
	// the others kept theirs.
	cs, err = s.VulnCandidates(ctx, "AlmaLinux:9", []string{"openssl"})
	if err != nil || len(cs) != 1 || cs[0].Vuln.Severity != vuln.SeverityHigh {
		t.Fatalf("alma after upgrade: %+v %v", cs, err)
	}
	if cs, _ := s.VulnCandidates(ctx, "Alpine:v3.19", []string{"musl"}); len(cs) != 1 || cs[0].Vuln.Severity != vuln.SeverityHigh {
		t.Fatalf("alpine after upgrade: %+v", cs)
	}
}
