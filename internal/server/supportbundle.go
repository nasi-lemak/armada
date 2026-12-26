package server

import (
	"archive/zip"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// A support bundle is one download with what support needs to look into a
// device: its record, recent events and alerts, updates, configuration,
// outages, the last day of health history, its certificates, and the
// results of recent actions (logs, network checks, commands). Screenshot
// images are stored apart from actions and never included. Asking a connected agent for fresh logs first is up to the
// caller (the dashboard does), so this stays a plain read.

const (
	bundleEvents   = 1000
	bundleActions  = 50
	bundleLookback = 30 * 24 * time.Hour
)

func (s *Server) handleSupportBundle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok || !needDeviceRole(w, r, d, api.RoleSupport) || !needDevicePermission(w, r, d, api.PermLogs, api.RoleSupport) {
		return
	}
	s.decorate(d)
	s.annotateDevices(ctx, d)
	now := s.now()
	// For the device's customer, nothing from before it was theirs.
	since := principalFrom(ctx).historyFrom(d)
	after := func(t time.Time) time.Time {
		if since.After(t) {
			return since
		}
		return t
	}

	files := []struct {
		name  string
		about string
		load  func() (any, error)
	}{
		{"device.json", "the device record: info, labels, packages, current health, maintenance", func() (any, error) { return d, nil }},
		{"events.json", fmt.Sprintf("its latest %d activity log events, newest first", bundleEvents), func() (any, error) {
			evs, err := s.store.QueryEvents(ctx, store.EventFilter{DeviceID: d.ID}, bundleEvents)
			kept := []*api.Event{}
			for _, e := range evs {
				if since.IsZero() || e.Time.After(since) {
					kept = append(kept, e)
				}
			}
			return kept, err
		}},
		{"alerts.json", "alerts about it in the last 30 days", func() (any, error) {
			all, err := s.store.ListAlertsBetween(ctx, now.Add(-bundleLookback), now.Add(time.Minute))
			out := []*api.Alert{}
			for _, a := range all {
				if a.DeviceID == d.ID && (since.IsZero() || a.StartedAt.After(since)) {
					out = append(out, a)
				}
			}
			return out, err
		}},
		{"servicing.json", "service records: what was done to it, when and by whom", func() (any, error) {
			return s.store.DeviceServiceRecords(ctx, d.ID, since, deviceServiceRecords)
		}},
		{"updates.json", "its progress in every deployment", func() (any, error) { return s.store.ListDeviceUpdates(ctx, "", d.ID) }},
		{"config.json", "the state of each configuration profile on it", func() (any, error) { return s.store.DeviceConfig(ctx, d.ID) }},
		{"outages.json", "times it was offline in the last 30 days, with the likely cause", func() (any, error) {
			return s.store.ListOutages(ctx, after(now.Add(-bundleLookback)), now, d.ID)
		}},
		{"health-history.json", "the last 24 hours of health samples", func() (any, error) {
			series, _, _, err := s.store.DeviceHistory(ctx, d.ID, after(now.Add(-24*time.Hour)), false)
			return series, err
		}},
		{"certificates.json", "certificates it reports", func() (any, error) { return s.store.ListDeviceCerts(ctx, d.ID) }},
		{"actions.json", fmt.Sprintf("its latest %d actions with their output (logs, network checks, commands; screenshot images aren't included)", bundleActions), func() (any, error) {
			acts, err := s.store.ListActions(ctx, d.ID, bundleActions)
			return actionsSince(acts, since), err
		}},
	}

	// Gather everything before answering, so a failure is a clean error
	// rather than a broken zip.
	type part struct {
		name string
		body []byte
	}
	var parts []part
	removed := 0
	var readme strings.Builder
	who := "unknown"
	if p := principalFrom(ctx); p != nil {
		who = p.name
	}
	fmt.Fprintf(&readme, "Armada support bundle for %s (%s)\nMade %s by %s, server version %s.\n\n",
		d.Name, d.ID, now.UTC().Format(time.RFC3339), who, orDefault(s.cfg.Version, "dev"))
	for _, f := range files {
		v, err := f.load()
		if err != nil {
			s.internalError(w, err)
			return
		}
		b, n, err := scrubbedJSON(v)
		if err != nil {
			s.internalError(w, err)
			return
		}
		removed += n
		parts = append(parts, part{f.name, append(b, '\n')})
		fmt.Fprintf(&readme, "%-20s %s\n", f.name, f.about)
	}
	fmt.Fprintf(&readme, "\nPasswords, tokens and private keys were looked for and replaced with %s (%s).\n"+
		"Only recognisable ones can be found, and log lines and command output may hold other\nconfidential details: read it before sending it outside your organization.\n",
		scrubbed, countOf(removed, "place", "places"))

	s.event(ctx, "device.support_bundle", d.ID, "", "support bundle for "+d.Name+" downloaded by "+who)
	name := fmt.Sprintf("armada-%s-%s.zip", safeFileName(d.Name), now.UTC().Format("20060102-1504"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	zw := zip.NewWriter(w)
	write := func(name string, body []byte) error {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = fw.Write(body)
		return err
	}
	if err := write("README.txt", []byte(readme.String())); err != nil {
		s.log.Warn("support bundle", "err", err)
		return
	}
	for _, p := range parts {
		if err := write(p.name, p.body); err != nil {
			s.log.Warn("support bundle", "err", err)
			return
		}
	}
	if err := zw.Close(); err != nil {
		s.log.Warn("support bundle", "err", err)
	}
}

// safeFileName keeps letters, digits, - and _ (for download names).
func safeFileName(s string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '-'
	}, s)
	if out == "" {
		return "device"
	}
	return out
}
