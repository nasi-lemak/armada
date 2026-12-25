package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// Vulnerability inventory: agents report the OS packages installed; an
// admin imports OSV records offline (a zip from the OSV bucket, or JSON);
// the server matches the two. Records are read from the database per
// package, so memory doesn't grow with the imported data. The server
// fetches nothing from the internet unless automatic updates are turned on
// (vulnfeed.go).

const (
	// heartbeatMaxBody bounds a heartbeat (compressed and uncompressed): a
	// full package list can be a few MB.
	heartbeatMaxBody = 4 << 20
	// vulnImportMaxBytes bounds an import, uploaded or downloaded (Ubuntu's
	// export was 956 MB in December 2026, and grows by the week).
	vulnImportMaxBytes = 4 << 30
	// vulnRecordMaxBytes bounds one record in an import.
	vulnRecordMaxBytes = 8 << 20
	// vulnImportMaxEntries bounds the files in an import zip.
	vulnImportMaxEntries = 1_000_000
	// vulnImportTemp names the temporary files imports are read from.
	vulnImportTemp = ".vulnimport-*"
	// vulnDBStaleAfter is when the setup check calls the database old.
	vulnDBStaleAfter = 30 * 24 * time.Hour
	// fleetVulnDeviceIDs caps the device IDs listed per fleet finding.
	fleetVulnDeviceIDs = 50
)

// vulnState is the in-memory side: counts of imported records (loaded on
// first use) and findings per inventory set, both until the next import.
type vulnState struct {
	mu    sync.Mutex
	stats *vulnStats
	gen   int                      // bumped by every import
	cache map[string]vulnCacheItem // by inventory hash
	held  map[string]string        // device → inventory hash held, for heartbeats
}

type vulnCacheItem struct {
	gen      int
	findings []api.VulnFinding
}

// vulnStats counts the imported records.
type vulnStats struct {
	records    int
	ecosystems map[string]int
}

// Records is the number of records.
func (v *vulnStats) Records() int { return v.records }

// Covers reports whether any record is for the ecosystem.
func (v *vulnStats) Covers(eco string) bool { return v.ecosystems[eco] > 0 }

// Ecosystems counts records per ecosystem (a copy).
func (v *vulnStats) Ecosystems() map[string]int {
	out := make(map[string]int, len(v.ecosystems))
	for k, n := range v.ecosystems {
		out[k] = n
	}
	return out
}

// vulnIndex returns the record counts, read from the database once per
// import, and the import generation.
func (s *Server) vulnIndex(ctx context.Context) (*vulnStats, int, error) {
	v := &s.vulns
	v.mu.Lock()
	st, gen := v.stats, v.gen
	v.mu.Unlock()
	if st != nil {
		return st, gen, nil
	}
	// Counted without the lock held: heartbeats and other pages go on.
	total, ecos, err := s.store.VulnStats(ctx)
	if err != nil {
		return nil, 0, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.stats == nil && v.gen == gen {
		v.stats = &vulnStats{records: total, ecosystems: ecos}
		v.gen++
	}
	if v.stats == nil {
		// An import finished meanwhile and couldn't count: use ours once.
		return &vulnStats{records: total, ecosystems: ecos}, v.gen, nil
	}
	return v.stats, v.gen, nil
}

// vulnSource reads candidate records from the database.
type vulnSource struct {
	ctx context.Context
	s   *Server
}

func (v vulnSource) Candidates(eco string, names []string) ([]vuln.Candidate, error) {
	return v.s.store.VulnCandidates(v.ctx, eco, names)
}

// findingsFor matches one inventory set, cached until the next import.
func (s *Server) findingsFor(ctx context.Context, hash string) ([]api.VulnFinding, *api.SoftwareInventory, error) {
	ix, gen, err := s.vulnIndex(ctx)
	if err != nil {
		return nil, nil, err
	}
	s.vulns.mu.Lock()
	c, ok := s.vulns.cache[hash]
	s.vulns.mu.Unlock()
	if ok && c.gen == gen {
		return c.findings, nil, nil
	}
	inv, err := s.store.SoftwareSet(ctx, hash)
	if err != nil || inv == nil {
		return nil, inv, err
	}
	if !ix.Covers(inv.Ecosystem) {
		fs := []api.VulnFinding{}
		return fs, inv, nil
	}
	fs, err := vuln.Match(vulnSource{ctx, s}, inv)
	if err != nil {
		return nil, nil, err
	}
	s.vulns.mu.Lock()
	if s.vulns.cache == nil || len(s.vulns.cache) > 10000 {
		s.vulns.cache = map[string]vulnCacheItem{}
	}
	s.vulns.cache[hash] = vulnCacheItem{gen, fs}
	s.vulns.mu.Unlock()
	return fs, inv, nil
}

// ---- heartbeats ----

// syncSoftware stores the inventory a heartbeat carries, if any, and
// returns the hash the server holds for the device ("none" if nothing).
func (s *Server) syncSoftware(ctx context.Context, dev *api.Device, req *api.HeartbeatRequest, now time.Time) string {
	if req.Software != nil {
		if msg := checkInventory(req.Software); msg != "" {
			// Not stored, and the list held before is no longer what the
			// device has: drop it. Answer the device's own hash so it
			// doesn't resend the same list at every check-in.
			s.log.Warn("ignoring an invalid software inventory", "device", dev.ID, "problem", msg)
			if err := s.store.DeleteDeviceSoftware(ctx, dev.ID); err != nil {
				s.log.Error("drop software inventory", "device", dev.ID, "err", err)
			}
			s.setHeldSoftware(dev.ID, req.SoftwareHash)
			return req.SoftwareHash
		}
		req.Software.Normalize()
		hash := req.Software.Hash()
		if hash != req.SoftwareHash {
			s.log.Warn("software inventory hash mismatch; storing the server's", "device", dev.ID)
		}
		if err := s.store.PutDeviceSoftware(ctx, dev.ID, hash, req.Software, now); err != nil {
			s.log.Error("store software inventory", "device", dev.ID, "err", err)
			return "none"
		}
		// Stored under the hash computed here (a device can't claim another
		// list's hash), but answered with the device's own, so an agent
		// that hashes differently doesn't resend at every check-in.
		s.setHeldSoftware(dev.ID, req.SoftwareHash)
		return req.SoftwareHash
	}
	s.vulns.mu.Lock()
	h, ok := s.vulns.held[dev.ID]
	s.vulns.mu.Unlock()
	if !ok {
		var err error
		if h, err = s.store.DeviceSoftwareHash(ctx, dev.ID); err != nil {
			s.log.Error("load software hash", "device", dev.ID, "err", err)
			return "" // say nothing: the agent tries again next time
		}
		s.setHeldSoftware(dev.ID, h)
	}
	if h == "" {
		return "none"
	}
	return h
}

func (s *Server) setHeldSoftware(deviceID, hash string) {
	s.vulns.mu.Lock()
	if s.vulns.held == nil {
		s.vulns.held = map[string]string{}
	}
	s.vulns.held[deviceID] = hash
	s.vulns.mu.Unlock()
}

// forgetSoftware drops a device's cached hash (the device was deleted).
func (s *Server) forgetSoftware(deviceID string) {
	s.vulns.mu.Lock()
	delete(s.vulns.held, deviceID)
	s.vulns.mu.Unlock()
}

// checkInventory bounds what a device may store.
func checkInventory(inv *api.SoftwareInventory) string {
	switch {
	case len(inv.Packages) > api.MaxSoftwarePackages:
		return fmt.Sprintf("%d packages (at most %d)", len(inv.Packages), api.MaxSoftwarePackages)
	case inv.Format != "dpkg" && inv.Format != "apk" && inv.Format != "rpm":
		return "unknown format " + strconv.Quote(truncate(inv.Format, 20))
	case len(inv.Ecosystem) > 64 || len(inv.OS) > 200:
		return "ecosystem or OS name too long"
	}
	for _, p := range inv.Packages {
		if p.Name == "" || p.Version == "" || len(p.Name) > 200 || len(p.Version) > 200 ||
			len(p.Source) > 200 || len(p.SourceVersion) > 200 || len(p.Arch) > 32 {
			return "a package with a missing or overlong field"
		}
	}
	return ""
}

// ---- reports ----

func (s *Server) handleDeviceSoftware(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	ref, err := s.store.DeviceSoftwareRef(r.Context(), d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if ref == nil {
		writeError(w, http.StatusNotFound, "no software inventory from this device yet")
		return
	}
	inv, err := s.store.SoftwareSet(r.Context(), ref.Hash)
	if err != nil || inv == nil {
		s.internalError(w, fmt.Errorf("software set %s: %v", ref.Hash, err))
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceSoftware{DeviceID: d.ID, Hash: ref.Hash, UpdatedAt: ref.UpdatedAt, SoftwareInventory: *inv})
}

func (s *Server) handleDeviceVulns(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	out := api.DeviceVulns{DeviceID: d.ID, Findings: []api.VulnFinding{}}
	ref, err := s.store.DeviceSoftwareRef(ctx, d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if ref == nil {
		out.Note = noInventoryNote(d)
		writeJSON(w, http.StatusOK, out)
		return
	}
	ix, _, err := s.vulnIndex(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	infos, err := s.store.SoftwareSetInfos(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	info := infos[ref.Hash]
	at := ref.UpdatedAt
	out.Ecosystem, out.Packages, out.ScannedAt = info.Ecosystem, info.Packages, &at
	out.Covered = ix.Covers(info.Ecosystem)
	switch {
	case info.Ecosystem == "":
		out.Note = "the agent couldn't tell which distribution release this is (" + orDash(info.OS) + "), so packages can't be matched"
	case ix.Records() == 0:
		out.Note = "no vulnerability data imported yet; see docs/vulnerabilities.md"
	case !out.Covered:
		out.Note = "the imported vulnerability data has no records for " + info.Ecosystem
	}
	fs, _, err := s.findingsFor(ctx, ref.Hash)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out.Findings = filterFindings(fs, r)
	writeJSON(w, http.StatusOK, out)
}

func noInventoryNote(d *api.Device) string {
	switch strings.ToLower(d.Info.OS) {
	case "linux", "":
		return "no package inventory from this device yet (agents before this release, or software_inventory turned off)"
	}
	return "package inventories come from Linux devices (dpkg, apk or rpm) only"
}

// filterFindings applies ?severity= (minimum) and ?fixable=1.
func filterFindings(fs []api.VulnFinding, r *http.Request) []api.VulnFinding {
	q := r.URL.Query()
	min := vuln.SeverityRank(q.Get("severity"))
	if q.Get("severity") == "" {
		min = 0
	}
	fixable := q.Get("fixable") == "1" || q.Get("fixable") == "true"
	out := []api.VulnFinding{}
	for _, f := range fs {
		if vuln.SeverityRank(f.Severity) < min || (fixable && f.Fixed == "") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (s *Server) handleFleetVulns(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	visible, err := s.visibleDeviceIDs(ctx, p)
	if err != nil {
		s.internalError(w, err)
		return
	}
	refs, err := s.store.SoftwareRefs(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	ix, _, err := s.vulnIndex(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	infos, err := s.store.SoftwareSetInfos(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := api.FleetVulns{BySeverity: map[string]int{}, Vulns: []api.FleetVuln{}}
	type key struct{ id, pkg string }
	agg := map[key]*api.FleetVuln{}
	affected := map[string]bool{}
	uncovered := map[string]bool{}
	sort.Slice(refs, func(i, j int) bool { return refs[i].DeviceID < refs[j].DeviceID })
	for _, ref := range refs {
		if !visible[ref.DeviceID] {
			continue
		}
		out.Devices++
		eco := infos[ref.Hash].Ecosystem
		if eco != "" && !ix.Covers(eco) {
			uncovered[eco] = true
		}
		fs, _, err := s.findingsFor(ctx, ref.Hash)
		if err != nil {
			s.internalError(w, err)
			return
		}
		fs = filterFindings(fs, r)
		for _, f := range fs {
			affected[ref.DeviceID] = true
			k := key{f.ID, f.Package}
			fv := agg[k]
			if fv == nil {
				fv = &api.FleetVuln{VulnFinding: f}
				agg[k] = fv
			} else if fv.Installed != f.Installed {
				fv.Installed = "" // varies by device
			}
			fv.Devices++
			if len(fv.DeviceIDs) < fleetVulnDeviceIDs {
				fv.DeviceIDs = append(fv.DeviceIDs, ref.DeviceID)
			}
			if !containsStr(fv.Ecosystems, eco) {
				fv.Ecosystems = append(fv.Ecosystems, eco)
			}
		}
	}
	out.DevicesAffected = len(affected)
	for _, fv := range agg {
		out.Vulns = append(out.Vulns, *fv)
		out.BySeverity[fv.Severity]++
		if fv.Fixed != "" {
			out.Fixable++
		}
	}
	sort.Slice(out.Vulns, func(i, j int) bool {
		a, b := out.Vulns[i], out.Vulns[j]
		if ra, rb := vuln.SeverityRank(a.Severity), vuln.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Package < b.Package
	})
	if limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); limit > 0 && limit < len(out.Vulns) {
		out.Vulns = out.Vulns[:limit]
	}
	for e := range uncovered {
		out.Uncovered = append(out.Uncovered, e)
	}
	sort.Strings(out.Uncovered)
	if out.Database, err = s.vulnDBStatus(ctx, 1); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// vulnDBStatus describes the data held. An account limited to some devices
// doesn't see which distributions the others run, or the server's errors.
func (s *Server) vulnDBStatus(ctx context.Context, imports int) (api.VulnDBStatus, error) {
	ix, _, err := s.vulnIndex(ctx)
	if err != nil {
		return api.VulnDBStatus{}, err
	}
	st := api.VulnDBStatus{Records: ix.Records(), Ecosystems: ix.Ecosystems()}
	if st.Imports, err = s.store.VulnImports(ctx, imports); err != nil {
		return st, err
	}
	if len(st.Imports) > 0 {
		at := st.Imports[0].At
		st.ImportedAt = &at
	}
	up, checked, err := s.vulnUpdates(ctx)
	if err != nil {
		return st, err
	}
	st.Updates, st.CurrentAt = up, checked
	if !up.Enabled && st.ImportedAt != nil && (checked == nil || checked.Before(*st.ImportedAt)) {
		st.CurrentAt = st.ImportedAt
	}
	if p := principalFrom(ctx); p != nil && p.scoped() {
		st.Updates = api.VulnUpdates{Enabled: up.Enabled}
	}
	return st, nil
}

func (s *Server) handleVulnStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.vulnDBStatus(r.Context(), 20)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// ---- import ----

// handleVulnImport takes OSV records: a zip of JSON files (as the OSV
// bucket publishes per ecosystem, e.g. Debian/all.zip), a JSON array of
// records, or one record. Records for ecosystems Armada doesn't match are
// skipped; withdrawn records are removed; a record replaces the copy held
// only if it is newer.
func (s *Server) handleVulnImport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := path.Base(strings.TrimSpace(r.URL.Query().Get("file")))
	if name == "." || name == "/" || name == "" {
		name = "upload"
	}
	name = truncate(name, 200)
	f, err := os.CreateTemp(s.cfg.DataDir, vulnImportTemp)
	if err != nil {
		s.internalError(w, err)
		return
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, http.MaxBytesReader(w, r.Body, vulnImportMaxBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the file is larger than %d MB", vulnImportMaxBytes>>20))
			return
		}
		writeError(w, http.StatusBadRequest, "reading the upload: "+err.Error())
		return
	}
	im := api.VulnImport{At: s.now(), Actor: principalFrom(ctx).name, File: name}
	imp := &vulnImporter{s: s, ctx: ctx, im: &im}
	done := false
	defer func() {
		if imp.stored && !done { // refused part-way: what it stored counts
			s.vulnDataChanged(ctx)
		}
	}()
	head := make([]byte, 4)
	f.ReadAt(head, 0)
	if bytes.HasPrefix(head, []byte("PK")) {
		zr, err := zip.NewReader(f, n)
		if err != nil {
			writeError(w, http.StatusBadRequest, "not a valid zip: "+err.Error())
			return
		}
		if err := imp.addZip(zr); err != nil {
			if errors.As(err, new(badImport)) {
				writeError(w, http.StatusBadRequest, err.Error())
			} else {
				s.internalError(w, err)
			}
			return
		}
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			s.internalError(w, err)
			return
		}
		dec := json.NewDecoder(f)
		tok, err := dec.Token()
		if err != nil {
			writeError(w, http.StatusBadRequest, "expected a zip of OSV records, a JSON array of records or one record")
			return
		}
		switch tok {
		case json.Delim('['):
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
					return
				}
				if err := imp.add(raw); err != nil {
					writeError(w, http.StatusBadRequest, err.Error())
					return
				}
				if err := imp.flushIfFull(); err != nil {
					s.internalError(w, err)
					return
				}
			}
		case json.Delim('{'):
			f.Seek(0, io.SeekStart)
			b, err := io.ReadAll(io.LimitReader(f, vulnRecordMaxBytes+1))
			if err != nil || len(b) > vulnRecordMaxBytes {
				writeError(w, http.StatusBadRequest, "one record larger than 8 MB")
				return
			}
			if err := imp.add(b); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		default:
			writeError(w, http.StatusBadRequest, "expected a zip of OSV records, a JSON array of records or one record")
			return
		}
	}
	if err := imp.flush(); err != nil {
		s.internalError(w, err)
		return
	}
	if imp.seen == 0 {
		writeError(w, http.StatusBadRequest, "no OSV records in the file")
		return
	}
	if err := s.finishVulnImport(ctx, &im); err != nil {
		s.internalError(w, err)
		return
	}
	done = true
	writeJSON(w, http.StatusOK, im)
}

// finishVulnImport records an import once its records are stored.
func (s *Server) finishVulnImport(ctx context.Context, im *api.VulnImport) error {
	s.vulnDataChanged(ctx)
	if err := s.store.AddVulnImport(ctx, *im); err != nil {
		return err
	}
	s.event(ctx, "vulns.imported", "", "", fmt.Sprintf("imported vulnerability data from %s: %d records (%d new, %d updated, %d withdrawn removed, %d for other ecosystems skipped)",
		im.File, im.Records, im.Added, im.Updated, im.Withdraw, im.Skipped))
	return nil
}

// vulnDataChanged forgets what was worked out from the records held before,
// and counts them now (seconds for a full export) rather than on the next
// page view.
func (s *Server) vulnDataChanged(ctx context.Context) {
	total, ecos, err := s.store.VulnStats(ctx)
	s.vulns.mu.Lock()
	defer s.vulns.mu.Unlock()
	s.vulns.stats, s.vulns.cache = nil, nil
	if err == nil {
		s.vulns.stats = &vulnStats{records: total, ecosystems: ecos}
	}
	s.vulns.gen++
}

// badImport is an error in the file, not in the server.
type badImport struct{ error }

func (e badImport) Unwrap() error { return e.error }

func readZipEntry(zf *zip.File) ([]byte, error) {
	if zf.UncompressedSize64 > vulnRecordMaxBytes {
		return nil, errors.New("record larger than 8 MB")
	}
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, vulnRecordMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > vulnRecordMaxBytes {
		return nil, errors.New("record larger than 8 MB")
	}
	return b, nil
}

// vulnImporter batches records into the store.
type vulnImporter struct {
	s         *Server
	ctx       context.Context
	im        *api.VulnImport
	seen      int
	batch     []*vuln.Vuln
	withdrawn []string
	stored    bool // something was
	// lenient leaves out records that can't be read instead of failing:
	// one bad record at the source mustn't stop automatic updates.
	lenient  bool
	bad      int
	firstBad error
}

const vulnImportBatch = 2000

// addZip adds the records in a zip of JSON files.
func (v *vulnImporter) addZip(zr *zip.Reader) error {
	if len(zr.File) > vulnImportMaxEntries {
		return badImport{fmt.Errorf("the zip has %d files (at most %d)", len(zr.File), vulnImportMaxEntries)}
	}
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(zf.Name), ".json") {
			continue
		}
		b, err := readZipEntry(zf)
		if err == nil {
			err = v.add(b)
		}
		if err != nil && !v.skipBad(zf.Name, err) {
			return badImport{fmt.Errorf("%s: %w", zf.Name, err)}
		}
		if err := v.flushIfFull(); err != nil {
			return err
		}
	}
	return nil
}

// addNamed adds the record that was asked for by its ID.
func (v *vulnImporter) addNamed(id string, b []byte) error {
	rec, err := vuln.ParseRecord(b)
	if err == nil && rec.ID != id {
		err = fmt.Errorf("the record is %s", rec.ID)
	}
	if err != nil {
		if v.skipBad(id, err) {
			return nil
		}
		return badImport{fmt.Errorf("%s: %w", id, err)}
	}
	v.addRecord(rec)
	return nil
}

func (v *vulnImporter) skipBad(name string, err error) bool {
	if !v.lenient {
		return false
	}
	if v.bad++; v.firstBad == nil {
		v.firstBad = fmt.Errorf("%s: %w", name, err)
	}
	return true
}

func (v *vulnImporter) logBad(name string) {
	if v.bad > 0 {
		v.s.log.Warn("left out vulnerability records that can't be read", "distribution", name, "records", v.bad, "first", v.firstBad)
	}
}

func (v *vulnImporter) add(b []byte) error {
	rec, err := vuln.ParseRecord(b)
	if err != nil {
		return fmt.Errorf("not an OSV record: %w", err)
	}
	v.addRecord(rec)
	return nil
}

func (v *vulnImporter) addRecord(rec *vuln.Record) {
	v.seen++
	if rec.Withdrawn != nil {
		v.withdrawn = append(v.withdrawn, rec.ID)
		return
	}
	red, ok := vuln.Reduce(rec)
	if !ok {
		v.im.Skipped++
		return
	}
	v.im.Records++
	v.batch = append(v.batch, &red)
}

func (v *vulnImporter) flushIfFull() error {
	if len(v.batch)+len(v.withdrawn) < vulnImportBatch {
		return nil
	}
	return v.flush()
}

func (v *vulnImporter) flush() error {
	if len(v.batch) == 0 && len(v.withdrawn) == 0 {
		return nil
	}
	res, err := v.s.store.PutVulns(v.ctx, v.batch, v.withdrawn)
	if err != nil {
		return err
	}
	v.stored = true
	v.im.Added += res.Added
	v.im.Updated += res.Updated
	v.im.Withdraw += res.Withdrawn
	v.batch, v.withdrawn = v.batch[:0], v.withdrawn[:0]
	return nil
}

// checkVulnData is the setup check for the vulnerability data.
func (s *Server) checkVulnData(ctx context.Context) api.SetupCheck {
	const id, title = "vulnerabilities", "Vulnerability data"
	const fix = "Download the OSV data for the distributions you run and import it: armadactl vulns import Debian.zip (see docs/vulnerabilities.md)."
	refs, err := s.store.SoftwareRefs(ctx)
	if err != nil {
		return setupCheck(id, title, api.SetupWarn, "Couldn't read the package inventories: "+err.Error(), "", "")
	}
	if len(refs) == 0 {
		return setupCheck(id, title, api.SetupInfo, "No device has reported its packages yet (Linux agents from this release do).", "", "")
	}
	st, err := s.vulnDBStatus(ctx, 1)
	if err != nil {
		return setupCheck(id, title, api.SetupWarn, "Couldn't read the vulnerability data: "+err.Error(), "", "")
	}
	if up := st.Updates; up.Enabled {
		return s.checkVulnUpdates(id, title, st)
	}
	switch {
	case st.Records == 0:
		return setupCheck(id, title, api.SetupWarn, fmt.Sprintf("%s report their packages, but no vulnerability data is imported, so nothing is matched.", verb(len(refs), "1 device", strconv.Itoa(len(refs))+" devices")), fix, "")
	case st.CurrentAt != nil && s.now().Sub(*st.CurrentAt) > vulnDBStaleAfter:
		return setupCheck(id, title, api.SetupWarn, "The vulnerability data was last imported "+ago(s.now(), *st.CurrentAt)+"; newer advisories are missing.", fix, "")
	}
	detail := fmt.Sprintf("%d records for %d distribution releases", st.Records, len(st.Ecosystems))
	if st.CurrentAt != nil {
		detail += ", imported " + ago(s.now(), *st.CurrentAt)
	}
	return setupCheck(id, title, api.SetupOK, detail+".", "", "")
}

// checkVulnUpdates is the setup check with automatic updates on.
func (s *Server) checkVulnUpdates(id, title string, st api.VulnDBStatus) api.SetupCheck {
	const fix = "Check that the server can reach the address over HTTPS (or its proxy, HTTPS_PROXY), and that there is room on its disk. It tries again every hour. To import a file instead, see docs/vulnerabilities.md."
	late := 2*s.cfg.VulnUpdates.every() + vulnFeedRetry
	var failing, waiting []string
	for _, f := range st.Updates.Feeds {
		switch {
		case f.Error != "" && (f.OKAt == nil || s.now().Sub(*f.OKAt) > late):
			since := "never updated"
			if f.OKAt != nil {
				since = "last updated " + ago(s.now(), *f.OKAt)
			}
			failing = append(failing, fmt.Sprintf("%s (%s): %s", f.Name, since, f.Error))
		case f.OKAt == nil:
			waiting = append(waiting, f.Name)
		case s.now().Sub(*f.OKAt) > late:
			failing = append(failing, fmt.Sprintf("%s (last updated %s)", f.Name, ago(s.now(), *f.OKAt)))
		}
	}
	switch {
	case len(failing) > 0:
		return setupCheck(id, title, api.SetupWarn, "Automatic updates of the vulnerability data are failing: "+strings.Join(failing, "; "), fix, "")
	case len(waiting) > 0:
		return setupCheck(id, title, api.SetupInfo, "Downloading the vulnerability data for "+strings.Join(waiting, ", ")+" for the first time.", "", "")
	case len(st.Updates.Feeds) == 0:
		return setupCheck(id, title, api.SetupInfo, "Automatic updates are on, but no device runs a distribution there is data for.", "", "")
	}
	return setupCheck(id, title, api.SetupOK, fmt.Sprintf("%d records for %d distribution releases, updated automatically; last checked %s.", st.Records, len(st.Ecosystems), ago(s.now(), *st.CurrentAt)), "", "")
}
