package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// Site artifact caches: an agent at a site keeps release files for the
// devices around it. Devices are told about the caches that serve them
// with each update and try them first; they check what they get against
// the release as always, and fall back to the server.

// cacheSet is the registered caches, kept in memory for check-ins and
// reloaded after a change or a minute (the cache devices' customers can
// change with a transfer).
type cacheSet struct {
	mu      sync.Mutex
	entries []cacheEntry
	at      time.Time
}

type cacheEntry struct {
	c        *api.ArtifactCache
	customer string // the cache device's customer ("" for none)
	usable   bool   // the cache device isn't retired
}

func (s *Server) cacheEntries(ctx context.Context) ([]cacheEntry, error) {
	s.caches.mu.Lock()
	defer s.caches.mu.Unlock()
	if s.caches.entries != nil && s.now().Sub(s.caches.at) < time.Minute {
		return s.caches.entries, nil
	}
	list, err := s.store.ArtifactCaches(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]cacheEntry, 0, len(list))
	for _, c := range list {
		e := cacheEntry{c: c}
		if d, err := s.store.GetDevice(ctx, c.DeviceID); err == nil {
			e.customer = s.customerOfDevice(d)
			e.usable = d.Lifecycle != api.LifecycleRetired
		}
		entries = append(entries, e)
	}
	s.caches.entries, s.caches.at = entries, s.now()
	return entries, nil
}

func (s *Server) forgetCaches() {
	s.caches.mu.Lock()
	s.caches.entries = nil
	s.caches.mu.Unlock()
}

func (s *Server) customerOfDevice(d *api.Device) string {
	if s.cfg.CustomerLabel == "" {
		return ""
	}
	return d.Labels[s.cfg.CustomerLabel]
}

// serves says whether a cache serves device d: its labels match, and a
// cache on a customer's device serves only that customer's devices.
func (s *Server) serves(e cacheEntry, d *api.Device) bool {
	if !e.usable || d.ID == e.c.DeviceID || len(e.c.Serves) == 0 {
		return false
	}
	if e.customer != "" && s.customerOfDevice(d) != e.customer {
		return false
	}
	for k, v := range e.c.Serves {
		if d.Labels[k] != v {
			return false
		}
	}
	return true
}

// cachesFor lists the URLs of the caches serving d, in name order.
func (s *Server) cachesFor(ctx context.Context, d *api.Device) []string {
	entries, err := s.cacheEntries(ctx)
	if err != nil {
		s.log.Warn("site caches not read", "err", err)
		return nil
	}
	var out []string
	for _, e := range entries {
		if s.serves(e, d) {
			out = append(out, e.c.URL)
		}
	}
	return out
}

var cacheSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// handleCacheArtifact gives a site cache a release file, by SHA-256, if
// the release was offered to a device the cache serves (or to a gateway
// for one of its peripherals).
func (s *Server) handleCacheArtifact(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	ctx := r.Context()
	sha := r.PathValue("sha256")
	if !cacheSHARe.MatchString(sha) {
		writeError(w, http.StatusBadRequest, "not a SHA-256")
		return
	}
	entries, err := s.cacheEntries(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	var mine []cacheEntry
	for _, e := range entries {
		if e.c.DeviceID == dev.ID {
			mine = append(mine, e)
		}
	}
	if len(mine) == 0 {
		writeError(w, http.StatusForbidden, "this device is not a registered site cache")
		return
	}
	offers, err := s.store.OffersOfFile(ctx, sha)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs := map[string]*api.Device{}
	get := func(id string) *api.Device {
		if d, ok := devs[id]; ok {
			return d
		}
		d, err := s.store.GetDevice(ctx, id)
		if err != nil {
			d = nil
		}
		devs[id] = d
		return d
	}
	for _, o := range offers {
		d := get(o.DeviceID)
		if o.ParentID != "" {
			d = get(o.ParentID) // the gateway downloads its peripherals' firmware
		}
		if d == nil {
			continue
		}
		for _, e := range mine {
			if s.serves(e, d) {
				s.serveArtifact(w, r, o.ReleaseID)
				return
			}
		}
	}
	writeError(w, http.StatusForbidden, "this file was not offered to a device this cache serves")
}

func (s *Server) handleListCaches(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := s.store.ArtifactCaches(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	byID := map[string]*api.Device{}
	for _, d := range devs {
		byID[d.ID] = d
	}
	for _, c := range list {
		e := cacheEntry{c: c}
		if cd := byID[c.DeviceID]; cd != nil {
			e.customer, e.usable = s.customerOfDevice(cd), cd.Lifecycle != api.LifecycleRetired
			s.decorate(cd)
			c.Online = cd.Status == api.DeviceOnline
		}
		for _, d := range devs {
			if d.Lifecycle != api.LifecycleRetired && s.serves(e, d) {
				c.Devices++
			}
		}
	}
	writeJSON(w, http.StatusOK, list)
}

// cleanCacheURL checks a cache's address: http or https, a host, nothing
// else but an optional path prefix.
func cleanCacheURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("url must be http:// or https:// with a host, e.g. http://10.0.4.2:8089")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("url may not carry a user, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (s *Server) handleAddCache(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.ArtifactCacheRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 100 {
		writeError(w, http.StatusBadRequest, "name is required (up to 100 characters)")
		return
	}
	u, err := cleanCacheURL(req.URL)
	if err == nil && len(u) > 500 {
		err = errors.New("url is limited to 500 characters")
	}
	if err == nil && len(req.Serves) == 0 {
		err = errors.New("serves needs at least one label (e.g. site=store-12): the devices that use this cache")
	}
	if err == nil {
		err = validLabels(req.Serves)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.store.GetDevice(ctx, req.DeviceID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "device_id: no such device")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	switch {
	case d.Lifecycle == api.LifecycleRetired:
		err = errors.New("the device is retired")
	case strings.EqualFold(d.Info.OS, "android") || d.ParentID != "":
		err = errors.New("a site cache runs on a Linux, macOS or Windows agent")
	}
	if c := s.customerOfDevice(d); err == nil && c != "" {
		if want, ok := req.Serves[s.cfg.CustomerLabel]; ok && want != c {
			err = fmt.Errorf("the cache device belongs to %s; it can only serve that customer's devices", s.customerText(c))
		}
	}
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	c := &api.ArtifactCache{ID: newID("cache"), Name: req.Name, DeviceID: d.ID, DeviceName: d.Name, URL: u,
		Serves: maps.Clone(req.Serves), CreatedAt: s.now()}
	if p := principalFrom(ctx); p != nil {
		c.CreatedBy = p.name
	}
	if err := s.store.AddArtifactCache(ctx, c); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, d.Name+" already runs a registered site cache")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.forgetCaches()
	s.logEvent(ctx, "cache.added", d.ID, "", fmt.Sprintf("site cache %s on %s (%s) serves %s", c.Name, d.Name, c.URL, selectorText(api.Selector{Labels: c.Serves})))
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleDeleteCache(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	list, err := s.store.ArtifactCaches(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	i := slices.IndexFunc(list, func(c *api.ArtifactCache) bool { return c.ID == id })
	if i < 0 {
		writeError(w, http.StatusNotFound, "site cache not found")
		return
	}
	if err := s.store.DeleteArtifactCache(ctx, id); err != nil {
		s.internalError(w, err)
		return
	}
	s.forgetCaches()
	s.logEvent(ctx, "cache.removed", list[i].DeviceID, "", fmt.Sprintf("site cache %s on %s removed", list[i].Name, list[i].DeviceName))
	w.WriteHeader(http.StatusNoContent)
}

// recordCacheReport keeps what a cache said; a report from a device that
// isn't registered as one is ignored.
func (s *Server) recordCacheReport(ctx context.Context, dev *api.Device, r *api.CacheReport, now time.Time) {
	r.Listen = truncate(r.Listen, 200)
	r.LastError = truncate(r.LastError, 500)
	if _, err := s.store.SetCacheReport(ctx, dev.ID, r, now); err != nil {
		s.log.Warn("cache report not saved", "device", dev.ID, "err", err)
	}
}
