package server

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// Alerts for serious vulnerabilities (the "vulnerability" condition). After
// new data is imported, matching every device's packages can take minutes,
// so a background scan does it and the alert engine reads its result.
//
// What is found at the same time makes one alert per rule, so a day's new
// vulnerabilities notify once, whatever the number of devices, and the next
// day's notify again even while the first are still being fixed. When each
// one was first found is kept in the database (vuln_seen).

// vulnScanEvery is how often devices' changed package lists are looked at
// (new vulnerability data: right away).
const vulnScanEvery = 5 * time.Minute

// seriousVuln is a finding worth an alert: critical or high, with a fix.
type seriousVuln struct {
	id   string // the record's
	name string // for people: the CVE, if there is one
	pkg  string
	rank int // vuln.SeverityRank
}

// vulnScan is the result of one scan; it isn't changed once published.
type vulnScan struct {
	gen   int // of the vulnerability data
	at    time.Time
	refs  map[string]string         // device ID → package list
	sets  map[string][]*seriousVuln // package list → findings
	found map[store.VulnSeen]time.Time
}

type vulnScanState struct {
	mu      sync.Mutex
	running bool
	last    *vulnScan
}

func (s *Server) lastVulnScan() *vulnScan {
	s.vulnScan.mu.Lock()
	defer s.vulnScan.mu.Unlock()
	return s.vulnScan.last
}

// vulnScanTick scans in the background when an alert rule needs it and the
// last scan is out of date.
func (s *Server) vulnScanTick(ctx context.Context, now time.Time) error {
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(rules, func(r *api.AlertRule) bool {
		return r.Enabled && r.Condition == api.ConditionVulnerability
	}) {
		return nil
	}
	s.vulns.mu.Lock()
	gen := s.vulns.gen
	s.vulns.mu.Unlock()
	st := &s.vulnScan
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.running || (st.last != nil && st.last.gen == gen && now.Sub(st.last.at) < vulnScanEvery && !now.Before(st.last.at)) {
		return nil
	}
	st.running = true
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		err := s.scanVulns(s.bgCtx)
		st.mu.Lock()
		st.running = false
		st.mu.Unlock()
		if err != nil && s.bgCtx.Err() == nil {
			s.log.Error("scan for vulnerabilities to alert on", "err", err)
		}
	}()
	return nil
}

// scanVulns works out the serious findings of every device.
func (s *Server) scanVulns(ctx context.Context) error {
	now := s.now()
	ix, gen, err := s.vulnIndex(ctx)
	if err != nil {
		return err
	}
	refs, err := s.store.SoftwareRefs(ctx)
	if err != nil {
		return err
	}
	devices, err := s.store.ListDevices(ctx)
	if err != nil {
		return err
	}
	alerting := make(map[string]bool, len(devices))
	for _, d := range devices {
		alerting[d.ID] = d.Alerting()
	}
	scan := &vulnScan{gen: gen, at: now, refs: make(map[string]string, len(refs)), sets: map[string][]*seriousVuln{}}
	// Lists matched against the same data before needn't be again.
	var known map[string][]*seriousVuln
	if last := s.lastVulnScan(); last != nil && last.gen == gen {
		known = last.sets
	}
	m := &vulnMatcher{s: s, ix: ix, byPkg: map[matchKey][]*seriousVuln{}, shared: map[seriousVuln]*seriousVuln{}}
	found := map[store.VulnSeen]bool{}
	for _, ref := range refs {
		if !alerting[ref.DeviceID] {
			continue
		}
		scan.refs[ref.DeviceID] = ref.Hash
		if _, done := scan.sets[ref.Hash]; done {
			continue
		}
		serious, ok := known[ref.Hash]
		if !ok {
			if err := ctx.Err(); err != nil {
				return err
			}
			if serious, err = m.match(ctx, ref.Hash); err != nil {
				return err
			}
		}
		scan.sets[ref.Hash] = serious
		for _, v := range serious {
			for _, level := range vulnLevels(v.rank) {
				found[store.VulnSeen{ID: v.id, Level: level}] = true
			}
		}
	}
	if scan.found, err = s.store.MarkVulnsSeen(ctx, found, now); err != nil {
		return err
	}
	s.vulnScan.mu.Lock()
	s.vulnScan.last = scan
	s.vulnScan.mu.Unlock()
	return nil
}

// vulnLevels are the rule levels a vulnerability counts for. They are
// tracked apart: one raised from high to critical is new to a rule for
// critical ones.
func vulnLevels(rank int) []string {
	if rank >= vuln.SeverityRank(vuln.SeverityCritical) {
		return []string{vuln.SeverityHigh, vuln.SeverityCritical}
	}
	return []string{vuln.SeverityHigh}
}

// vulnMatcher finds the serious vulnerabilities of many package lists. The
// lists differ, but the same package versions turn up again and again, so
// each is looked up once.
type vulnMatcher struct {
	s      *Server
	ix     *vulnStats
	byPkg  map[matchKey][]*seriousVuln
	shared map[seriousVuln]*seriousVuln // each once, however many packages and lists have it
}

type matchKey struct {
	ecosystem string
	vuln.Lookup
}

func (m *vulnMatcher) match(ctx context.Context, hash string) ([]*seriousVuln, error) {
	inv, err := m.s.store.SoftwareSet(ctx, hash)
	if err != nil || inv == nil || !m.ix.Covers(inv.Ecosystem) {
		return nil, err
	}
	lookups := vuln.Lookups(inv)
	newByName := map[string][]matchKey{}
	var names []string
	for _, l := range lookups {
		k := matchKey{inv.Ecosystem, l}
		if _, done := m.byPkg[k]; done {
			continue
		}
		m.byPkg[k] = nil
		if newByName[l.Name] == nil {
			names = append(names, l.Name)
		}
		newByName[l.Name] = append(newByName[l.Name], k)
	}
	cands, err := m.s.store.VulnCandidates(ctx, inv.Ecosystem, names)
	if err != nil {
		return nil, err
	}
	for i := range cands {
		c := &cands[i]
		if vuln.SeverityRank(c.Vuln.Severity) < vuln.SeverityRank(vuln.SeverityHigh) {
			continue
		}
		for _, k := range newByName[c.Target.Name] {
			if f, ok := c.Finding(k.Version); ok && f.Fixed != "" {
				m.byPkg[k] = append(m.byPkg[k], m.share(f))
			}
		}
	}
	var out []*seriousVuln
	seen := map[*seriousVuln]bool{}
	for _, l := range lookups {
		for _, v := range m.byPkg[matchKey{inv.Ecosystem, l}] {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out, nil
}

func (m *vulnMatcher) share(f api.VulnFinding) *seriousVuln {
	v := seriousVuln{id: f.ID, name: vulnName(f), pkg: f.Package, rank: vuln.SeverityRank(f.Severity)}
	if p := m.shared[v]; p != nil {
		return p
	}
	m.shared[v] = &v
	return &v
}

// vulnName is what people call it: the CVE a record is for, or the
// advisory's own ID if it covers several.
func vulnName(f api.VulnFinding) string {
	if i := strings.Index(f.ID, "CVE-"); i >= 0 {
		return f.ID[i:]
	}
	cve := ""
	for _, a := range f.Aliases {
		i := strings.Index(a, "CVE-")
		if i < 0 || a[i:] == cve {
			continue
		}
		if cve != "" {
			return f.ID
		}
		cve = a[i:]
	}
	if cve != "" {
		return cve
	}
	return f.ID
}

// vulnCandidates makes one alert of the vulnerabilities found at the same
// time on the devices the rule covers. Maintenance doesn't hold it: the
// packages are as vulnerable then.
func (s *Server) vulnCandidates(r *api.AlertRule, devices []*api.Device, scan *vulnScan, want map[string]candidate) {
	level := vuln.SeverityCritical
	if r.MinSeverity == api.HealthWarning {
		level = vuln.SeverityHigh
	}
	type entry struct {
		name, pkg string
		rank      int
		devices   int
		last      string // the package list last counted
	}
	type batch struct {
		at      time.Time
		first   *api.Device
		devices int
		last    string
		vulns   map[string]*entry
	}
	type group struct {
		first *api.Device
		n     int
	}
	// Devices with the same packages count together.
	byList := map[string]*group{}
	for _, d := range devices {
		h := scan.refs[d.ID]
		if h == "" || len(scan.sets[h]) == 0 || !d.Alerting() || !ruleCovers(r, d) {
			continue
		}
		g := byList[h]
		if g == nil {
			g = &group{first: d}
			byList[h] = g
		}
		g.n++
		if d.Name < g.first.Name {
			g.first = d
		}
	}
	batches := map[int64]*batch{}
	for h, g := range byList {
		for _, v := range scan.sets[h] {
			at, ok := scan.found[store.VulnSeen{ID: v.id, Level: level}]
			if !ok {
				continue // rated lower
			}
			b := batches[at.UnixMilli()]
			if b == nil {
				b = &batch{at: at, first: g.first, vulns: map[string]*entry{}}
				batches[at.UnixMilli()] = b
			}
			if b.last != h {
				b.last = h
				b.devices += g.n
				if g.first.Name < b.first.Name {
					b.first = g.first
				}
			}
			e := b.vulns[v.name]
			if e == nil {
				e = &entry{name: v.name, pkg: v.pkg}
				b.vulns[v.name] = e
			}
			if v.pkg < e.pkg {
				e.pkg = v.pkg
			}
			e.rank = max(e.rank, v.rank)
			if e.last != h {
				e.last = h
				e.devices += g.n
			}
		}
	}
	for at, b := range batches {
		list := make([]*entry, 0, len(b.vulns))
		critical := 0
		for _, e := range b.vulns {
			list = append(list, e)
			if e.rank >= vuln.SeverityRank(vuln.SeverityCritical) {
				critical++
			}
		}
		slices.SortFunc(list, func(x, y *entry) int {
			if x.rank != y.rank {
				return y.rank - x.rank
			}
			if x.devices != y.devices {
				return y.devices - x.devices
			}
			return strings.Compare(x.name, y.name)
		})
		names := make([]string, 0, 6)
		for _, e := range list[:min(5, len(list))] {
			names = append(names, fmt.Sprintf("%s (%s, %s)", e.name, e.pkg, plural(e.devices, "device")))
		}
		more := ""
		if n := len(list) - len(names); n > 0 {
			more = fmt.Sprintf(" and %d more", n)
		}
		var kinds []string
		if critical > 0 {
			kinds = append(kinds, fmt.Sprintf("%d critical", critical))
		}
		if n := len(list) - critical; n > 0 {
			kinds = append(kinds, fmt.Sprintf("%d high", n))
		}
		summary := fmt.Sprintf("%s %s that an update fixes on %s: %s%s; found %s", strings.Join(kinds, " and "),
			verb(len(list), "vulnerability", "vulnerabilities"), plural(b.devices, "device"), strings.Join(names, ", "), more, b.at.Format("2 Jan 2006"))
		sev := api.HealthWarning
		if critical > 0 {
			sev = api.HealthCritical
		}
		// A vendor rule's counts may take in devices an account can't see,
		// so its alert isn't hung off one of them.
		dev := b.first
		if scopeEmpty(r.ClientScope) {
			dev = nil
		}
		k := r.ID + "/" + strconv.FormatInt(at, 10)
		want[k] = candidate{rule: r, key: k, severity: sev, device: dev, summary: summary}
	}
}
