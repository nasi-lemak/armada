package vuln

import (
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Record is the part of an OSV record (schema 1.x) Armada uses.
type Record struct {
	ID               string          `json:"id"`
	Modified         time.Time       `json:"modified"`
	Withdrawn        *time.Time      `json:"withdrawn,omitempty"`
	Summary          string          `json:"summary,omitempty"`
	Details          string          `json:"details,omitempty"`
	Aliases          []string        `json:"aliases,omitempty"`
	Upstream         []string        `json:"upstream,omitempty"`
	Severity         []SeverityEntry `json:"severity,omitempty"`
	Affected         []Affected      `json:"affected,omitempty"`
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
}

// SeverityEntry is an OSV severity: a CVSS vector or a vendor rating.
type SeverityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected is one package a record affects, in one ecosystem.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Severity         []SeverityEntry `json:"severity,omitempty"`
	Ranges           []Range         `json:"ranges,omitempty"`
	Versions         []string        `json:"versions,omitempty"`
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
}

// Range is a list of events in one ordering.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Event is one point in a range: exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Vuln is a record reduced to what matching and reports need, as stored.
type Vuln struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
	Summary  string    `json:"summary,omitempty"`
	Aliases  []string  `json:"aliases,omitempty"`
	Severity string    `json:"severity"`
	Score    float64   `json:"score,omitempty"`
	Affected []Target  `json:"affected"`
}

// Target is one affected package in a supported ecosystem.
type Target struct {
	Ecosystem string   `json:"ecosystem"` // normalised, e.g. "Ubuntu:22.04"
	Name      string   `json:"name"`
	Ranges    []Range  `json:"ranges,omitempty"`
	Versions  []string `json:"versions,omitempty"`
}

// NormalizeEcosystem maps an OSV ecosystem to the form agents report, and
// reports whether Armada can match it. Ubuntu's ":LTS" marker is dropped;
// Ubuntu Pro and FIPS streams are skipped (they need a subscription the
// device's own packages don't come from).
func NormalizeEcosystem(eco string) (string, bool) {
	fam, rest, ok := strings.Cut(eco, ":")
	if !ok || rest == "" {
		return "", false
	}
	switch fam {
	case "Debian", "Alpine", "AlmaLinux", "Rocky Linux":
		return eco, true
	case "Ubuntu":
		if strings.Contains(rest, "Pro") || strings.Contains(rest, "FIPS") {
			return "", false
		}
		return "Ubuntu:" + strings.TrimSuffix(rest, ":LTS"), true
	}
	return "", false
}

// CompareFor returns the version ordering of an ecosystem.
func CompareFor(ecosystem string) func(a, b string) int {
	fam, _, _ := strings.Cut(ecosystem, ":")
	switch fam {
	case "Debian", "Ubuntu":
		return CompareDpkg
	case "Alpine":
		return CompareAPK
	case "AlmaLinux", "Rocky Linux":
		return CompareRPM
	}
	return nil
}

// Reduce keeps what Armada needs of a record: its supported ecosystems'
// affected packages and one severity. ok is false if nothing is left.
func Reduce(r *Record) (v Vuln, ok bool) {
	v = Vuln{ID: r.ID, Modified: r.Modified, Summary: summarize(r), Aliases: r.Aliases}
	if len(v.Aliases) == 0 {
		v.Aliases = r.Upstream
	}
	sev, score := severityOf(r.Severity, r.DatabaseSpecific)
	for _, a := range r.Affected {
		eco, supported := NormalizeEcosystem(a.Package.Ecosystem)
		if !supported || a.Package.Name == "" {
			continue
		}
		t := Target{Ecosystem: eco, Name: a.Package.Name, Versions: a.Versions}
		for _, rg := range a.Ranges {
			if rg.Type == "ECOSYSTEM" {
				t.Ranges = append(t.Ranges, rg)
			}
		}
		if len(t.Ranges) == 0 && len(t.Versions) == 0 {
			continue
		}
		v.Affected = append(v.Affected, t)
		if s, sc := severityOf(a.Severity, a.DatabaseSpecific); SeverityRank(s) > SeverityRank(sev) || (s == sev && sc > score) {
			sev, score = s, sc
		}
	}
	v.Severity = sev
	v.Score = score
	RateBySummary(&v)
	return v, len(v.Affected) > 0
}

// RateBySummary gives a record without a rating the one in its title, as
// Red Hat style advisories (AlmaLinux) carry it: "Important: openssl
// security update". It reports whether it changed the severity.
func RateBySummary(v *Vuln) bool {
	if v.Severity != SeverityUnknown {
		return false
	}
	word, _, ok := strings.Cut(v.Summary, ":")
	if !ok || len(word) > 12 {
		return false
	}
	if s := vendorRating(word); s != SeverityUnknown {
		v.Severity = s
		return true
	}
	return false
}

func summarize(r *Record) string {
	s := r.Summary
	if s == "" {
		s, _, _ = strings.Cut(strings.TrimSpace(r.Details), "\n")
	}
	if len(s) > 300 {
		s = s[:297] + "..."
	}
	return s
}

// severityOf picks the worst rating among CVSS v3 vectors and vendor
// ratings (Ubuntu's priorities; "severity" in database_specific, as
// AlmaLinux and others publish it).
func severityOf(entries []SeverityEntry, dbSpecific json.RawMessage) (string, float64) {
	best, bestScore := SeverityUnknown, 0.0
	consider := func(s string, sc float64) {
		if s == SeverityUnknown {
			return
		}
		if best == SeverityUnknown || SeverityRank(s) > SeverityRank(best) || (s == best && sc > bestScore) {
			best, bestScore = s, sc
		}
	}
	for _, e := range entries {
		switch e.Type {
		case "CVSS_V3":
			if sc, err := CVSS3BaseScore(e.Score); err == nil {
				consider(RatingForScore(sc), sc)
			}
		case "Ubuntu":
			consider(vendorRating(e.Score), 0)
		}
	}
	if len(dbSpecific) > 0 {
		var ds struct {
			Severity any `json:"severity"`
		}
		if json.Unmarshal(dbSpecific, &ds) == nil {
			if s, ok := ds.Severity.(string); ok {
				consider(vendorRating(s), 0)
			}
		}
	}
	return best, bestScore
}

func vendorRating(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high", "important":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low", "negligible":
		return SeverityLow
	}
	return SeverityUnknown
}

// Affects reports whether version is affected, and the first version that
// fixes it (empty if none is published).
func (t *Target) Affects(version string) (affected bool, fixed string) {
	cmp := CompareFor(t.Ecosystem)
	if cmp == nil || version == "" {
		return false, ""
	}
	for _, v := range t.Versions {
		if cmp(v, version) == 0 {
			affected = true
		}
	}
	for _, rg := range t.Ranges {
		in, fix := inRange(rg.Events, version, cmp)
		if in {
			if !affected || fixed == "" || (fix != "" && cmp(fix, fixed) < 0) {
				fixed = fix
			}
			affected = true
		}
	}
	if affected && fixed == "" {
		// Listed by version: a fix may still be in a range.
		for _, rg := range t.Ranges {
			for _, e := range rg.Events {
				if e.Fixed != "" && cmp(e.Fixed, version) > 0 && (fixed == "" || cmp(e.Fixed, fixed) < 0) {
					fixed = e.Fixed
				}
			}
		}
	}
	return affected, fixed
}

// inRange evaluates one OSV range: sorted by version, an "introduced"
// at or below the version makes it affected, a "fixed" at or below it (or
// a "last_affected" below it) makes it not affected again.
func inRange(events []Event, version string, cmp func(a, b string) int) (bool, string) {
	type ev struct {
		v    string
		kind int // 0 introduced, 1 fixed, 2 last_affected, 3 limit
	}
	var es []ev
	for _, e := range events {
		switch {
		case e.Introduced != "":
			es = append(es, ev{e.Introduced, 0})
		case e.Fixed != "":
			es = append(es, ev{e.Fixed, 1})
		case e.LastAffected != "":
			es = append(es, ev{e.LastAffected, 2})
		case e.Limit != "":
			es = append(es, ev{e.Limit, 3})
		}
	}
	vcmp := func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == "0":
			return -1 // "introduced: 0" means from the beginning
		case b == "0":
			return 1
		}
		return cmp(a, b)
	}
	sort.SliceStable(es, func(i, j int) bool { return vcmp(es[i].v, es[j].v) < 0 })
	affected, fixed := false, ""
	for _, e := range es {
		c := vcmp(version, e.v)
		switch e.kind {
		case 0:
			if c >= 0 {
				affected = true
			}
		case 1:
			if c >= 0 {
				affected = false
			}
		case 2:
			if c > 0 {
				affected = false
			}
		case 3:
			if c >= 0 {
				affected = false
			}
		}
	}
	if affected {
		for _, e := range es {
			if e.kind == 1 && vcmp(e.v, version) > 0 {
				fixed = e.v
				break
			}
		}
	}
	return affected, fixed
}

// ParseRecord decodes one OSV JSON record.
func ParseRecord(b []byte) (*Record, error) {
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.ID == "" {
		return nil, errors.New("no id")
	}
	return &r, nil
}

// ---- matching ----

// Index finds the records that name a package in an ecosystem.
type Index struct {
	byKey      map[string][]indexed
	ecosystems map[string]int
	records    int
}

type indexed struct {
	v *Vuln
	t int // index into v.Affected
}

// NewIndex indexes records.
func NewIndex(vs []*Vuln) *Index {
	ix := &Index{byKey: map[string][]indexed{}, ecosystems: map[string]int{}, records: len(vs)}
	for _, v := range vs {
		seen := map[string]bool{}
		for i, t := range v.Affected {
			k := t.Ecosystem + "\x00" + t.Name
			ix.byKey[k] = append(ix.byKey[k], indexed{v, i})
			if !seen[t.Ecosystem] {
				seen[t.Ecosystem] = true
				ix.ecosystems[t.Ecosystem]++
			}
		}
	}
	return ix
}

// Records is the number of records indexed.
func (ix *Index) Records() int { return ix.records }

// Ecosystems counts records per ecosystem.
func (ix *Index) Ecosystems() map[string]int {
	out := make(map[string]int, len(ix.ecosystems))
	for k, v := range ix.ecosystems {
		out[k] = v
	}
	return out
}

// Covers reports whether any record is for the ecosystem.
func (ix *Index) Covers(ecosystem string) bool { return ix.ecosystems[ecosystem] > 0 }

// Candidate is one record's entry for one package: what to check a
// version against.
type Candidate struct {
	Vuln   *Vuln // the record (its Affected may be empty: only Target is needed)
	Target Target
}

// Source finds the candidates for packages in an ecosystem. The server's
// is the database, so only the records that name a device's packages are
// read; Index is an in-memory one.
type Source interface {
	Candidates(ecosystem string, names []string) ([]Candidate, error)
}

// Candidates implements Source.
func (ix *Index) Candidates(ecosystem string, names []string) ([]Candidate, error) {
	var out []Candidate
	for _, n := range names {
		for _, e := range ix.byKey[ecosystem+"\x00"+n] {
			out = append(out, Candidate{Vuln: e.v, Target: e.v.Affected[e.t]})
		}
	}
	return out, nil
}

// Match lists the vulnerabilities affecting an inventory, worst first.
func (ix *Index) Match(inv *api.SoftwareInventory) []api.VulnFinding {
	if ix == nil {
		return nil
	}
	fs, _ := Match(ix, inv)
	return fs
}

// Lookup is a package to look up in the records, and the version installed.
type Lookup struct{ Name, Version string }

// Lookups lists what to look up for an inventory, each once: packages by
// their source name (records name source packages) and, for rpm, also by
// their binary name.
func Lookups(inv *api.SoftwareInventory) []Lookup {
	var out []Lookup
	asked := make(map[Lookup]bool, len(inv.Packages))
	ask := func(name, version string) {
		if q := (Lookup{name, version}); !asked[q] {
			asked[q] = true
			out = append(out, q)
		}
	}
	for _, p := range inv.Packages {
		src, srcVer := p.Source, p.SourceVersion
		if src == "" {
			src = p.Name
		}
		if srcVer == "" {
			srcVer = p.Version
		}
		ask(src, srcVer)
		if inv.Format == "rpm" && src != p.Name {
			ask(p.Name, p.Version)
		}
	}
	return out
}

// Finding checks a version against the candidate.
func (c *Candidate) Finding(version string) (f api.VulnFinding, affected bool) {
	ok, fixed := c.Target.Affects(version)
	if !ok {
		return f, false
	}
	return api.VulnFinding{ID: c.Vuln.ID, Aliases: c.Vuln.Aliases, Summary: c.Vuln.Summary, Severity: c.Vuln.Severity,
		Score: c.Vuln.Score, Package: c.Target.Name, Installed: version, Fixed: fixed}, true
}

// Fixable lists the installed packages, by name, that an update fixes one
// of the findings for. Findings name source packages; several installed
// packages can come from one.
func Fixable(inv *api.SoftwareInventory, findings []api.VulnFinding) []string {
	fixed := map[Lookup]bool{}
	for _, f := range findings {
		if f.Fixed != "" {
			fixed[Lookup{f.Package, f.Installed}] = true
		}
	}
	var out []string
	for i, p := range inv.Packages {
		for _, q := range Lookups(&api.SoftwareInventory{Format: inv.Format, Packages: inv.Packages[i : i+1]}) {
			if fixed[q] {
				out = append(out, p.Name)
				break
			}
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Match lists the vulnerabilities affecting an inventory, worst first.
func Match(src Source, inv *api.SoftwareInventory) ([]api.VulnFinding, error) {
	if src == nil || inv == nil || inv.Ecosystem == "" {
		return nil, nil
	}
	queries := Lookups(inv)
	names := map[string]bool{}
	for _, q := range queries {
		names[q.Name] = true
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	cands, err := src.Candidates(inv.Ecosystem, list)
	if err != nil {
		return nil, err
	}
	byName := map[string][]*Candidate{}
	for i := range cands {
		c := &cands[i]
		byName[c.Target.Name] = append(byName[c.Target.Name], c)
	}
	type key struct{ id, pkg string }
	found := map[key]api.VulnFinding{}
	cmp := CompareFor(inv.Ecosystem)
	for _, q := range queries {
		for _, c := range byName[q.Name] {
			f, ok := c.Finding(q.Version)
			if !ok {
				continue
			}
			k := key{f.ID, f.Package}
			if prev, dup := found[k]; dup && (prev.Fixed == "" || f.Fixed == "" || cmp(prev.Fixed, f.Fixed) <= 0) {
				continue
			}
			found[k] = f
		}
	}
	out := make([]api.VulnFinding, 0, len(found))
	for _, f := range found {
		out = append(out, f)
	}
	SortFindings(out)
	return out, nil
}

// SortFindings orders findings worst first, then fixable first, then by ID.
func SortFindings(fs []api.VulnFinding) {
	sort.Slice(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if (a.Fixed != "") != (b.Fixed != "") {
			return a.Fixed != ""
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Package < b.Package
	})
}
