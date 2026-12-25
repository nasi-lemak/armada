package server

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// Automatic updates of the vulnerability data (off by default; see
// docs/vulnerabilities.md). The server downloads what osv.dev publishes,
// or a mirror of it, for the distributions its devices run: the complete
// export (<distribution>/all.zip) the first time, and after that only the
// records listed as changed (<distribution>/modified_id.csv, newest first)
// since the last successful update.

// DefaultVulnUpdatesURL is where osv.dev publishes its exports.
const DefaultVulnUpdatesURL = "https://osv-vulnerabilities.storage.googleapis.com"

const (
	// vulnFeedRetry is how long after a failure to try again.
	vulnFeedRetry = time.Hour
	// vulnFeedOverlap is how far before the newest change seen the list is
	// read again: the complete export can be older than the list.
	vulnFeedOverlap = 72 * time.Hour
	// vulnFeedMaxSingle is how many changed records are fetched one by
	// one; with more, the complete export is downloaded.
	vulnFeedMaxSingle = 2000
	vulnFeedWorkers   = 8
	// Limits on what is downloaded, and on how long a transfer may stall.
	vulnFeedMaxZip   = 4 << 30
	vulnFeedMaxList  = 512 << 20
	vulnFeedStall    = 2 * time.Minute
	vulnFeedMaxTime  = 12 * time.Hour
	vulnFeedAttempts = 3
	// vulnFeedActor is who the import history names.
	vulnFeedActor = "automatic update"
)

// VulnUpdatesConfig turns on automatic updates of the vulnerability data.
type VulnUpdatesConfig struct {
	Enabled bool
	Every   time.Duration // how often to check (default 24h, at least 1h)
	URL     string        // default DefaultVulnUpdatesURL; a mirror has the same layout
}

func (c VulnUpdatesConfig) every() time.Duration {
	if c.Every <= 0 {
		return 24 * time.Hour
	}
	return max(c.Every, time.Hour)
}

func (c VulnUpdatesConfig) base() string {
	if c.URL == "" {
		return DefaultVulnUpdatesURL
	}
	return strings.TrimRight(c.URL, "/")
}

// source is the URL to show (without a password in it).
func (c VulnUpdatesConfig) source() string {
	u, err := url.Parse(c.base())
	if err != nil {
		return ""
	}
	return u.Redacted()
}

// vulnFeeds is the in-memory side of the updates.
type vulnFeeds struct {
	mu        sync.Mutex
	running   bool
	nextCheck time.Time // when the tick next looks for updates that are due
}

// vulnFeed is where one distribution's updates stand, kept in the store's
// settings so that a restart neither loses nor repeats them.
type vulnFeed struct {
	TriedAt time.Time `json:"tried_at,omitzero"`
	OKAt    time.Time `json:"ok_at,omitzero"`
	Error   string    `json:"error,omitempty"`
	// Newest is the newest change taken in; FullAt is when the complete
	// export was last imported.
	Newest time.Time `json:"newest,omitzero"`
	FullAt time.Time `json:"full_at,omitzero"`
}

func (f vulnFeed) due(now time.Time, every time.Duration) bool {
	if f.TriedAt.IsZero() {
		return true
	}
	if f.Error != "" {
		return now.Sub(f.TriedAt) >= vulnFeedRetry
	}
	return now.Sub(f.TriedAt) >= every
}

func (s *Server) loadVulnFeeds(ctx context.Context) (map[string]vulnFeed, error) {
	out := map[string]vulnFeed{}
	v, err := s.store.GetMeta(ctx, "vuln_feeds")
	if err != nil || v == "" {
		return out, err
	}
	return out, json.Unmarshal([]byte(v), &out)
}

func (s *Server) saveVulnFeed(ctx context.Context, name string, f vulnFeed) error {
	all, err := s.loadVulnFeeds(ctx)
	if err != nil {
		return err
	}
	all[name] = f
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return s.store.SetMeta(ctx, "vuln_feeds", string(b))
}

// vulnFeedNames lists the distributions devices run that there is data for,
// as osv.dev names them.
func (s *Server) vulnFeedNames(ctx context.Context) ([]string, error) {
	ecos, err := s.store.SoftwareEcosystems(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ecos {
		if _, ok := vuln.NormalizeEcosystem(e); !ok {
			continue
		}
		if fam, _, _ := strings.Cut(e, ":"); !slices.Contains(out, fam) {
			out = append(out, fam)
		}
	}
	slices.Sort(out)
	return out, nil
}

// vulnFeedTick starts the updates that are due, in the background.
func (s *Server) vulnFeedTick(ctx context.Context, now time.Time) {
	c := s.cfg.VulnUpdates
	if !c.Enabled {
		return
	}
	fd := &s.vulnFeeds
	fd.mu.Lock()
	skip := fd.running || now.Before(fd.nextCheck)
	if !skip {
		fd.nextCheck = now.Add(time.Minute)
	}
	fd.mu.Unlock()
	if skip {
		return
	}
	names, err := s.vulnFeedNames(ctx)
	if err != nil {
		s.log.Error("vulnerability data updates", "err", err)
		return
	}
	feeds, err := s.loadVulnFeeds(ctx)
	if err != nil {
		s.log.Error("vulnerability data updates", "err", err)
		return
	}
	names = slices.DeleteFunc(names, func(n string) bool { return !feeds[n].due(now, c.every()) })
	s.startVulnUpdate(names)
}

// startVulnUpdate updates some distributions' data in the background; false
// if an update is running already.
func (s *Server) startVulnUpdate(names []string) bool {
	if len(names) == 0 {
		return true
	}
	fd := &s.vulnFeeds
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if fd.running {
		return false
	}
	fd.running = true
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		defer func() {
			fd.mu.Lock()
			fd.running = false
			fd.mu.Unlock()
		}()
		for _, n := range names {
			if s.bgCtx.Err() != nil {
				return
			}
			s.updateVulnFeed(s.bgCtx, n)
		}
	}()
	return true
}

// updateVulnFeed updates one distribution's data and records how it went.
func (s *Server) updateVulnFeed(ctx context.Context, name string) {
	feeds, err := s.loadVulnFeeds(ctx)
	if err != nil {
		s.log.Error("vulnerability data updates", "err", err)
		return
	}
	f := feeds[name]
	started := s.now()
	err = s.fetchVulnFeed(ctx, name, &f)
	if ctx.Err() != nil {
		return // the server is stopping: starts over next time
	}
	f.TriedAt = started
	if err != nil {
		if f.Error == "" { // once, not at every retry
			s.logEvent(ctx, "vulns.update_failed", "", "", "updating the "+name+" vulnerability data failed: "+err.Error())
		}
		f.Error = err.Error()
		s.log.Warn("updating the vulnerability data failed; will retry", "distribution", name, "err", err)
	} else {
		f.Error, f.OKAt = "", started
	}
	if err := s.saveVulnFeed(ctx, name, f); err != nil {
		s.log.Error("save the state of vulnerability data updates", "err", err)
	}
}

// vulnChanges is what a list of changed records asks for.
type vulnChanges struct {
	newest time.Time
	// changed are the records newer than those held, or changed since the
	// last update; unsure are the ones listed before that and not held,
	// which are mostly withdrawn or for releases Armada doesn't match.
	changed, unsure []string
}

func (s *Server) fetchVulnFeed(ctx context.Context, name string, f *vulnFeed) error {
	base := s.cfg.VulnUpdates.base() + "/" + url.PathEscape(name)
	full := f.Newest.IsZero()
	var ch vulnChanges
	var err error
	if !full {
		if ch, err = s.listVulnChanges(ctx, base, f.Newest); err != nil {
			return err
		}
		full = len(ch.changed) > vulnFeedMaxSingle
	}
	if full {
		// The newest change is read before the export, so whatever changes
		// while it downloads is still new next time.
		if ch, err = s.listVulnChanges(ctx, base, time.Time{}); err != nil {
			return err
		}
		newest := ch.newest
		if err := s.fetchVulnExport(ctx, base, name); err != nil {
			return err
		}
		f.FullAt = s.now()
		if ch, err = s.listVulnChanges(ctx, base, newest); err != nil {
			return err
		}
	}
	ids := ch.changed
	if s.now().Sub(f.FullAt) <= vulnFeedOverlap {
		ids = append(ids, ch.unsure...)
	}
	if len(ids) > vulnFeedMaxSingle {
		// Only after a complete export older than its list: the rest stays
		// listed as changed.
		s.log.Info("more changed vulnerability records than one update takes", "distribution", name, "records", len(ids))
		ids = ids[:vulnFeedMaxSingle]
	}
	if err := s.fetchVulnRecords(ctx, base, name, ids); err != nil {
		return err
	}
	// A date in the future would hide every change until then.
	if now := s.now(); ch.newest.After(now) {
		ch.newest = now
	}
	f.Newest = ch.newest
	return nil
}

// osvIDRe is what a record ID in a list may look like: it becomes part of
// a URL.
var osvIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}$`)

// listVulnChanges reads the list of changed records back to vulnFeedOverlap
// before since; with a zero since, only the newest change.
func (s *Server) listVulnChanges(ctx context.Context, base string, since time.Time) (vulnChanges, error) {
	var ch vulnChanges
	body, err := s.vulnGet(ctx, base+"/modified_id.csv")
	if err != nil {
		return ch, err
	}
	defer body.Close()
	at := map[string]time.Time{}
	var ids []string
	sc := bufio.NewScanner(io.LimitReader(body, vulnFeedMaxList))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		date, id, ok := strings.Cut(line, ",")
		t, err := time.Parse(time.RFC3339Nano, date)
		if !ok || err != nil || !osvIDRe.MatchString(id) {
			return ch, fmt.Errorf("%s/modified_id.csv: expected lines of a date and a record ID, not %q", base, truncate(line, 100))
		}
		if t.After(ch.newest) {
			ch.newest = t
		}
		if since.IsZero() || t.Before(since.Add(-vulnFeedOverlap)) {
			break // newest first, so the rest is older
		}
		if _, dup := at[id]; !dup {
			ids = append(ids, id)
			at[id] = t
		}
	}
	if err := sc.Err(); err != nil {
		return ch, fmt.Errorf("%s/modified_id.csv: %w", base, err)
	}
	if ch.newest.IsZero() {
		return ch, fmt.Errorf("%s/modified_id.csv is empty", base)
	}
	held, err := s.store.VulnsModified(ctx, ids)
	if err != nil {
		return ch, err
	}
	for _, id := range ids {
		h, ok := held[id]
		switch {
		case ok && !h.Before(at[id].Truncate(time.Millisecond)): // the store keeps milliseconds
		case ok || at[id].After(since):
			ch.changed = append(ch.changed, id)
		default:
			ch.unsure = append(ch.unsure, id)
		}
	}
	return ch, nil
}

// fetchVulnExport downloads and imports a distribution's complete export.
func (s *Server) fetchVulnExport(ctx context.Context, base, name string) error {
	body, err := s.vulnGet(ctx, base+"/all.zip")
	if err != nil {
		return err
	}
	defer body.Close()
	f, err := os.CreateTemp(s.cfg.DataDir, vulnImportTemp)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(body, vulnFeedMaxZip+1))
	if err != nil {
		return fmt.Errorf("%s/all.zip: %w", base, err)
	}
	if n > vulnFeedMaxZip {
		return fmt.Errorf("%s/all.zip is larger than %d GB", base, vulnFeedMaxZip>>30)
	}
	zr, err := zip.NewReader(f, n)
	if err != nil {
		return fmt.Errorf("%s/all.zip: not a valid zip: %w", base, err)
	}
	im := &api.VulnImport{At: s.now(), Actor: vulnFeedActor, File: name + "/all.zip"}
	imp := &vulnImporter{s: s, ctx: ctx, im: im, lenient: true}
	err = imp.addZip(zr)
	if err == nil {
		err = imp.flush()
	}
	if err == nil && im.Records == 0 {
		err = errors.New("no records Armada can match")
	}
	if err != nil {
		if imp.stored {
			s.vulnDataChanged(ctx)
		}
		return fmt.Errorf("%s/all.zip: %w", base, err)
	}
	imp.logBad(name)
	return s.finishVulnImport(ctx, im)
}

// fetchVulnRecords downloads and imports single records.
func (s *Server) fetchVulnRecords(ctx context.Context, base, name string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		id   string
		body []byte
		err  error
	}
	todo, results := make(chan string), make(chan result)
	var wg sync.WaitGroup
	for range min(vulnFeedWorkers, len(ids)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range todo {
				b, err := s.vulnGetRecord(ctx, base+"/"+url.PathEscape(id)+".json")
				select {
				case results <- result{id, b, err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(results)
		defer wg.Wait()
		defer close(todo)
		for _, id := range ids {
			select {
			case todo <- id:
			case <-ctx.Done():
				return
			}
		}
	}()
	im := &api.VulnImport{At: s.now(), Actor: vulnFeedActor, File: name + " changes"}
	imp := &vulnImporter{s: s, ctx: ctx, im: im, lenient: true}
	var err error
	for r := range results {
		switch {
		case err != nil:
		case errors.Is(r.err, errVulnNotFound): // listed, but gone
		case r.err != nil:
			err = r.err
		default:
			if err = imp.addNamed(r.id, r.body); err == nil {
				err = imp.flushIfFull()
			}
		}
		if err != nil {
			cancel()
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = imp.flush()
	}
	if err != nil {
		if imp.stored {
			s.vulnDataChanged(context.WithoutCancel(ctx))
		}
		return err
	}
	imp.logBad(name)
	if im.Added+im.Updated+im.Withdraw == 0 {
		return nil // nothing worth a line in the import history
	}
	return s.finishVulnImport(ctx, im)
}

var errVulnNotFound = errors.New("not found")

// vulnGetRecord fetches one record, trying again on a passing failure.
func (s *Server) vulnGetRecord(ctx context.Context, u string) ([]byte, error) {
	for try := 1; ; try++ {
		b, err := s.vulnGetSmall(ctx, u)
		if err == nil || try == vulnFeedAttempts || errors.Is(err, errVulnNotFound) || ctx.Err() != nil {
			return b, err
		}
		select {
		case <-time.After(time.Duration(try) * s.vulnFeedBackoff):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *Server) vulnGetSmall(ctx context.Context, u string) ([]byte, error) {
	body, err := s.vulnGet(ctx, u)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, vulnRecordMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if len(b) > vulnRecordMaxBytes {
		return nil, fmt.Errorf("%s: record larger than 8 MB", u)
	}
	return b, nil
}

// vulnGet starts a download, which fails if it stalls.
func (s *Server) vulnGet(ctx context.Context, u string) (io.ReadCloser, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, vulnFeedMaxTime, errors.New("the download took too long"))
	ctx, stop := context.WithCancelCause(ctx)
	end := func() { stop(nil); cancel() }
	stall := time.AfterFunc(vulnFeedStall, func() { stop(errors.New("the download stalled")) })
	fail := func(err error) (io.ReadCloser, error) {
		stall.Stop()
		end()
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fail(err)
	}
	resp, err := s.vulnFeedClient.Do(req)
	if err != nil {
		if c := context.Cause(ctx); c != nil && ctx.Err() != nil {
			err = fmt.Errorf("%s: %w", req.URL.Redacted(), c)
		}
		return fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return fail(fmt.Errorf("%s: %w", req.URL.Redacted(), errVulnNotFound))
		}
		return fail(fmt.Errorf("%s: the server answered %s", req.URL.Redacted(), resp.Status))
	}
	return &stallReader{ctx: ctx, body: resp.Body, timer: stall, end: end}, nil
}

// stallReader puts off its timer whenever data arrives.
type stallReader struct {
	ctx   context.Context
	body  io.ReadCloser
	timer *time.Timer
	end   func()
}

func (r *stallReader) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	if n > 0 {
		r.timer.Reset(vulnFeedStall)
	}
	if err != nil && err != io.EOF && r.ctx.Err() != nil {
		err = context.Cause(r.ctx)
	}
	return n, err
}

func (r *stallReader) Close() error {
	r.timer.Stop()
	err := r.body.Close()
	r.end()
	return err
}

// ---- status ----

// vulnUpdates reports how the updates stand, and since when the data is
// known to be current (nil if some distribution never was).
func (s *Server) vulnUpdates(ctx context.Context) (api.VulnUpdates, *time.Time, error) {
	c := s.cfg.VulnUpdates
	out := api.VulnUpdates{Enabled: c.Enabled}
	names, err := s.vulnFeedNames(ctx)
	if err != nil {
		return out, nil, err
	}
	feeds, err := s.loadVulnFeeds(ctx)
	if err != nil {
		return out, nil, err
	}
	var oldest *time.Time
	all := len(names) > 0
	for _, n := range names {
		f := feeds[n]
		if f.OKAt.IsZero() {
			all = false
		} else if oldest == nil || f.OKAt.Before(*oldest) {
			oldest = &f.OKAt
		}
		if c.Enabled {
			out.Feeds = append(out.Feeds, api.VulnFeedStatus{Name: n, Error: f.Error, TriedAt: timeOrNil(f.TriedAt), OKAt: timeOrNil(f.OKAt), NewestAt: timeOrNil(f.Newest)})
		}
	}
	if !all {
		oldest = nil
	}
	if c.Enabled {
		out.Source, out.EveryHours = c.source(), c.every().Hours()
		s.vulnFeeds.mu.Lock()
		out.Running = s.vulnFeeds.running
		s.vulnFeeds.mu.Unlock()
	}
	return out, oldest, nil
}

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// handleVulnUpdate checks for new vulnerability data now.
func (s *Server) handleVulnUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.cfg.VulnUpdates.Enabled {
		writeError(w, http.StatusBadRequest, "automatic updates of the vulnerability data are off: start the server with -vuln-updates, or import a file")
		return
	}
	names, err := s.vulnFeedNames(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(names) == 0 {
		writeError(w, http.StatusBadRequest, "no device has reported packages of a distribution there is data for yet")
		return
	}
	if !s.startVulnUpdate(names) {
		writeError(w, http.StatusConflict, "an update is already running")
		return
	}
	s.event(ctx, "vulns.update_started", "", "", "started an update of the vulnerability data for "+strings.Join(names, ", "))
	st, err := s.vulnDBStatus(ctx, 1)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, st)
}
