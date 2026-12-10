package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

// Release trust (see internal/trust). The server keeps the root chain and
// the current delegations, which only the offline root keys can sign, and
// hands them to agents. It signs release manifests itself only when the
// root has delegated its online key; otherwise manifests come signed from
// wherever releases are built (armadactl releases upload --signing-key).

const (
	metaTrustRoots       = "trust.roots"
	metaTrustDelegations = "trust.delegations"
	// trustExpiryWarning is how long before the delegations expire the
	// setup check and the trust status start warning.
	trustExpiryWarning = 14 * 24 * time.Hour
)

// trustState is the stored trust set-up, checked.
type trustState struct {
	bundle trust.Bundle
	root   *trust.Root // nil: no root yet
	// del is the current delegations (nil if none). delErr says why they
	// aren't usable (expired, signed by an older root) when they exist.
	del    *trust.Delegations
	delErr error
}

// cachedTrust is a checked set-up and when it was loaded.
type cachedTrust struct {
	t  *trustState
	at time.Time
}

// trustCacheFor is how long a loaded set-up is reused. Changes made through
// this server clear it at once.
const trustCacheFor = 30 * time.Second

// loadTrust returns the trust set-up, checked. Callers must not modify it.
func (s *Server) loadTrust(ctx context.Context) (*trustState, error) {
	now := s.now()
	if c := s.trustCache.Load(); c != nil && now.Sub(c.at) >= 0 && now.Sub(c.at) < trustCacheFor {
		return c.t, nil
	}
	t, err := s.readTrust(ctx, now)
	if err != nil {
		return nil, err
	}
	s.trustCache.Store(&cachedTrust{t: t, at: now})
	return t, nil
}

func (s *Server) readTrust(ctx context.Context, now time.Time) (*trustState, error) {
	t := &trustState{}
	raw, err := s.store.GetMeta(ctx, metaTrustRoots)
	if err != nil {
		return nil, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &t.bundle.Roots); err != nil {
			return nil, fmt.Errorf("stored release roots: %w", err)
		}
	}
	if raw, err = s.store.GetMeta(ctx, metaTrustDelegations); err != nil {
		return nil, err
	}
	if raw != "" {
		t.bundle.Delegations = &trust.Envelope{}
		if err := json.Unmarshal([]byte(raw), t.bundle.Delegations); err != nil {
			return nil, fmt.Errorf("stored delegations: %w", err)
		}
	}
	if len(t.bundle.Roots) == 0 {
		return t, nil
	}
	// The chain was checked as it was stored; checking it again costs a
	// few signature checks and catches a tampered database.
	root, err := trust.ParseRoot(t.bundle.Roots[0])
	if err != nil {
		return nil, fmt.Errorf("stored release root: %w", err)
	}
	for _, e := range t.bundle.Roots[1:] {
		if root, err = trust.NextRoot(root, e); err != nil {
			return nil, fmt.Errorf("stored release root chain: %w", err)
		}
	}
	t.root = root
	if t.bundle.Delegations != nil {
		t.del, t.delErr = trust.VerifyDelegations(root, t.bundle.Delegations, now, 0)
	}
	return t, nil
}

// serverDelegation is the delegation of the server's own key, if any.
func (s *Server) serverDelegation(t *trustState) (trust.Delegation, bool) {
	if t.del == nil {
		return trust.Delegation{}, false
	}
	return t.del.Find(trust.KeyID(s.pubKey))
}

func manifestFor(rel *api.Release) trust.Manifest {
	return trust.Manifest{Type: trust.TypeRelease, Package: rel.Package, Version: rel.Version, SHA256: rel.SHA256, Size: rel.Size,
		OS: rel.OS, Arch: rel.Arch, SecurityVersion: rel.SecurityVersion, VersionCode: rel.VersionCode}
}

// checkManifest verifies a manifest made elsewhere against the
// delegations and the release it is uploaded with.
func checkManifest(t *trustState, raw []byte, rel *api.Release) error {
	if t.root == nil {
		return errors.New("a signed manifest needs a release root on the server first (armadactl trust init)")
	}
	if t.del == nil {
		if t.delErr != nil {
			return fmt.Errorf("the delegations can't be used: %w", t.delErr)
		}
		return errors.New("no release keys are delegated yet (armadactl trust delegate)")
	}
	var e trust.Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	m, err := trust.VerifyRelease(t.del, &e)
	if err != nil {
		return err
	}
	if msg := m.Matches(rel.Package, rel.Version, rel.SHA256, rel.Size); msg != "" {
		return errors.New(msg)
	}
	if m.OS != rel.OS || m.Arch != rel.Arch || m.VersionCode != rel.VersionCode {
		return errors.New("manifest platform or version code doesn't match the release")
	}
	if m.SecurityVersion != rel.SecurityVersion {
		return fmt.Errorf("manifest has security version %d, the release %d", m.SecurityVersion, rel.SecurityVersion)
	}
	return nil
}

// ensureManifest gives a release a manifest signed with the server's key
// when the root delegates that key for the release's package (releases
// uploaded before the delegation get one the first time they're offered).
func (s *Server) ensureManifest(ctx context.Context, rel *api.Release) error {
	if len(rel.Manifest) > 0 {
		return nil
	}
	t, err := s.loadTrust(ctx)
	if err != nil {
		return err
	}
	d, ok := s.serverDelegation(t)
	if !ok || !d.Covers(rel.Package) {
		return nil
	}
	e, err := trust.Sign(trust.TypeRelease, manifestFor(rel), s.signKey)
	if err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := s.store.SetReleaseManifest(ctx, rel.ID, b); err != nil {
		return err
	}
	stored, err := s.store.GetRelease(ctx, rel.ID)
	if err != nil {
		return err
	}
	rel.Manifest = stored.Manifest // another request may have stored one first
	return nil
}

// signedBy fills in who signed each release's manifest.
func (s *Server) signedBy(ctx context.Context, rels ...*api.Release) {
	t, err := s.loadTrust(ctx)
	if err != nil || t.del == nil {
		return
	}
	for _, r := range rels {
		if len(r.Manifest) == 0 {
			continue
		}
		var e trust.Envelope
		if json.Unmarshal(r.Manifest, &e) != nil {
			continue
		}
		if _, err := trust.VerifyRelease(t.del, &e); err != nil {
			continue
		}
		for _, sig := range e.Signatures {
			if d, ok := t.del.Find(sig.KeyID); ok {
				r.SignedBy = d.Name
				break
			}
		}
	}
}

func (s *Server) handleTrustStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.trustStatus(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) trustStatus(ctx context.Context) (*api.TrustStatus, error) {
	t, err := s.loadTrust(ctx)
	if err != nil {
		return nil, err
	}
	key := trust.KeyFor(s.pubKey)
	st := &api.TrustStatus{ServerKeyID: key.ID, ServerKeyPublic: key.Public}
	if t.root == nil {
		return st, nil
	}
	last := t.bundle.Roots[len(t.bundle.Roots)-1]
	st.RootVersion, st.RootHash, st.RootThreshold = t.root.Version, last.Hash(), t.root.Threshold
	st.FirstRootHash = t.bundle.Roots[0].Hash()
	for _, k := range t.root.Keys {
		st.RootKeys = append(st.RootKeys, k.ID)
	}
	for _, e := range t.bundle.Roots {
		b, _ := json.Marshal(e)
		st.Roots = append(st.Roots, b)
	}
	if t.bundle.Delegations != nil {
		st.Delegations, _ = json.Marshal(t.bundle.Delegations)
	}
	switch {
	case t.del != nil:
		st.DelegationsVersion = t.del.Version
		exp := t.del.Expires
		st.DelegationsExpire = &exp
		for _, d := range t.del.Keys {
			st.Delegated = append(st.Delegated, api.TrustDelegate{Name: d.Name, KeyID: d.Key.ID, Packages: d.Packages})
		}
		if d, ok := s.serverDelegation(t); ok {
			st.ServerKeyDelegated, st.ServerKeyPackages = true, d.Packages
		}
		if left := exp.Sub(s.now()); left < trustExpiryWarning {
			st.Warnings = append(st.Warnings, fmt.Sprintf("the delegations expire in %s: renew them (armadactl trust delegate) or devices with the root stop taking updates", humanDuration(left)))
		}
	case t.delErr != nil:
		st.Warnings = append(st.Warnings, "devices with the root take no updates: the delegations can't be used ("+t.delErr.Error()+")")
	default:
		st.Warnings = append(st.Warnings, "no release keys are delegated: devices with the root take no updates until you run armadactl trust delegate")
	}
	rels, err := s.store.ListReleases(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, rel := range rels {
		if len(rel.Manifest) == 0 {
			st.ReleasesWithoutManifest++
		}
	}
	if st.ReleasesWithoutManifest > 0 && !st.ServerKeyDelegated {
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s without a signed manifest: devices with the root refuse them", countOf(st.ReleasesWithoutManifest, "release", "releases")))
	}
	return st, nil
}

// humanDuration is a rough "3 days" or "5 hours".
func humanDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "no time (already expired)"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

func (s *Server) handlePutTrustRoot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var e trust.Envelope
	if !readJSON(w, r, &e) {
		return
	}
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	t, err := s.readTrust(ctx, s.now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	var root *trust.Root
	if t.root == nil {
		root, err = trust.ParseRoot(&e)
		if err == nil && root.Version != 1 {
			err = errors.New("the first root must be version 1")
		}
	} else {
		root, err = trust.NextRoot(t.root, &e)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	roots := append(slices.Clone(t.bundle.Roots), &e)
	b, _ := json.Marshal(roots)
	if err := s.store.SetMeta(ctx, metaTrustRoots, string(b)); err != nil {
		s.internalError(w, err)
		return
	}
	s.trustCache.Store(nil)
	ids := make([]string, len(root.Keys))
	for i, k := range root.Keys {
		ids[i] = k.ID
	}
	msg := fmt.Sprintf("release root version %d set: %d of %s (%s)", root.Version, root.Threshold, strings.Join(ids, ", "), e.Hash())
	if t.root != nil {
		msg = fmt.Sprintf("release root rotated to version %d: %d of %s (%s)", root.Version, root.Threshold, strings.Join(ids, ", "), e.Hash())
	}
	s.event(ctx, "trust.root", "", "", msg)
	st, err := s.trustStatus(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePutTrustDelegations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var e trust.Envelope
	if !readJSON(w, r, &e) {
		return
	}
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	t, err := s.readTrust(ctx, s.now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if t.root == nil {
		writeError(w, http.StatusConflict, "set a release root first (armadactl trust init)")
		return
	}
	minVersion := 1
	if t.bundle.Delegations != nil {
		var head struct{ Version int }
		_ = json.Unmarshal(t.bundle.Delegations.Signed, &head)
		minVersion = head.Version + 1
	}
	d, err := trust.VerifyDelegations(t.root, &e, s.now(), minVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	b, _ := json.Marshal(&e)
	if err := s.store.SetMeta(ctx, metaTrustDelegations, string(b)); err != nil {
		s.internalError(w, err)
		return
	}
	s.trustCache.Store(nil)
	names := make([]string, len(d.Keys))
	for i, k := range d.Keys {
		names[i] = k.Name + " " + k.Key.ID
		if len(k.Packages) > 0 {
			names[i] += " (" + strings.Join(k.Packages, ", ") + ")"
		}
	}
	s.event(ctx, "trust.delegations", "", "", fmt.Sprintf("release keys version %d, until %s: %s", d.Version,
		d.Expires.UTC().Format("2006-01-02"), cmp.Or(strings.Join(names, "; "), "none")))
	st, err := s.trustStatus(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleAgentTrust hands a device the root chain and the delegations. The
// device checks them itself; the server can't make it trust anything its
// root didn't sign.
func (s *Server) handleAgentTrust(w http.ResponseWriter, r *http.Request, _ *api.Device) {
	t, err := s.loadTrust(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if t.bundle.Roots == nil {
		t.bundle.Roots = []*trust.Envelope{}
	}
	writeJSON(w, http.StatusOK, t.bundle)
}
