package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/certs"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// Device snapshots record how a device was set up; a restore brings
// another device (usually its replacement) to the same state.
//
// Most of a device's setup follows its labels (configuration profiles,
// alert rules, rollouts, groups), and replacing a device moves the labels.
// What doesn't follow is what the device itself holds: the exact versions
// Armada installed (a finished rollout doesn't come back for a new device),
// its managed certificates (issued for the old device's key), and what
// people recorded about where it is. A restore covers those, and shows how
// the rest compares.

// takeSnapshot records d as it is now. It doesn't save it.
func (s *Server) takeSnapshot(ctx context.Context, d *api.Device, reason, note string) (*api.DeviceSnapshot, error) {
	sn := &api.DeviceSnapshot{
		ID: newID("snap"), DeviceID: d.ID, DeviceName: d.Name, TakenAt: s.now(), Reason: reason, Note: note,
		Name: d.Name, Channel: d.Channel, Labels: maps.Clone(d.Labels), Info: d.Info,
		Packages: maps.Clone(d.Packages), Certs: []api.SnapshotCert{}, Config: []api.SnapshotConfig{},
	}
	if p := principalFrom(ctx); p != nil {
		sn.TakenBy = p.name
	}
	if sn.Labels == nil {
		sn.Labels = map[string]string{}
	}
	if sn.Packages == nil {
		sn.Packages = map[string]string{}
	}
	if !d.Inventory.Empty() {
		inv := *d.Inventory
		sn.Inventory = &inv
	}
	certs, err := s.store.ListDeviceCerts(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		sc := api.SnapshotCert{Target: c.Target, Error: c.Error}
		if in := c.Installed; in != nil {
			na := in.NotAfter
			sc.Subject, sc.DNSNames, sc.IPAddresses = in.Fields, in.DNSNames, in.IPAddresses
			sc.KeyType, sc.Issuer, sc.NotAfter, sc.Fingerprint = in.KeyType, in.Issuer, &na, in.Fingerprint
		}
		sn.Certs = append(sn.Certs, sc)
	}
	sort.Slice(sn.Certs, func(i, j int) bool { return sn.Certs[i].Target < sn.Certs[j].Target })
	states, err := s.store.DeviceConfig(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, p := range profiles {
		names[p.ID] = p.Name
	}
	for _, st := range states {
		sn.Config = append(sn.Config, api.SnapshotConfig{Key: st.Key, Profile: names[st.ProfileID], Hash: st.Hash, Status: st.Status})
	}
	sort.Slice(sn.Config, func(i, j int) bool { return sn.Config[i].Key < sn.Config[j].Key })
	if sn.Software, err = s.deviceSoftware(ctx, d.ID); err != nil {
		return nil, err
	}
	return sn, nil
}

// deviceSoftware returns a device's OS package list, or nil.
func (s *Server) deviceSoftware(ctx context.Context, id string) (*api.SoftwareInventory, error) {
	h, err := s.store.DeviceSoftwareHash(ctx, id)
	if err != nil || h == "" {
		return nil, err
	}
	return s.store.SoftwareSet(ctx, h)
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	list, err := s.store.DeviceSnapshots(r.Context(), d.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleTakeSnapshot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.SnapshotRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Note) > 1000 {
		writeError(w, http.StatusBadRequest, "note is limited to 1000 characters")
		return
	}
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	sn, err := s.takeSnapshot(ctx, d, api.SnapshotManual, req.Note)
	if err == nil {
		err = s.store.PutSnapshot(ctx, sn)
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device.snapshot", d.ID, "", fmt.Sprintf("snapshot of %s saved (%s)", d.Name, snapshotCounts(store.SnapshotSummary(sn))))
	writeJSON(w, http.StatusCreated, store.SnapshotSummary(sn))
}

func snapshotCounts(sum api.DeviceSnapshotSummary) string {
	return fmt.Sprintf("%d packages, %d certificates, %d config items, %d OS packages", sum.Packages, sum.Certs, sum.Config, sum.OSPackages)
}

// loadSnapshot returns the device and its snapshot named in the path.
func (s *Server) loadSnapshot(w http.ResponseWriter, r *http.Request) (*api.Device, *api.DeviceSnapshot, bool) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return nil, nil, false
	}
	sn, err := s.store.DeviceSnapshot(r.Context(), r.PathValue("sid"))
	if errors.Is(err, store.ErrNotFound) || err == nil && sn.DeviceID != d.ID {
		writeError(w, http.StatusNotFound, "snapshot not found")
		return nil, nil, false
	} else if err != nil {
		s.internalError(w, err)
		return nil, nil, false
	}
	return d, sn, true
}

func (s *Server) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	if _, sn, ok := s.loadSnapshot(w, r); ok {
		writeJSON(w, http.StatusOK, sn)
	}
}

func (s *Server) handleDeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, sn, ok := s.loadSnapshot(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteSnapshot(ctx, sn.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device.snapshot_deleted", d.ID, "", fmt.Sprintf("snapshot of %s from %s deleted", d.Name, sn.TakenAt.UTC().Format("2006-01-02 15:04 UTC")))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRestoreDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.RestoreRequest
	if !readJSON(w, r, &req) {
		return
	}
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if !req.DryRun && !notRetired(w, d) {
		return
	}
	sn, err := s.store.DeviceSnapshot(ctx, req.SnapshotID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "unknown snapshot_id")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	// The snapshot's device must be one the caller can see (or, once
	// replaced, have seen: a replaced device keeps no labels).
	if src, err := s.store.GetDevice(ctx, sn.DeviceID); err != nil || !principalFrom(ctx).sees(src) {
		writeError(w, http.StatusBadRequest, "unknown snapshot_id")
		return
	}
	// Certificates and versions are a customer's: don't carry them to
	// another customer's device by mistake.
	if key := s.cfg.CustomerLabel; key != "" && sn.Labels[key] != "" && d.Labels[key] != "" && sn.Labels[key] != d.Labels[key] {
		writeError(w, http.StatusConflict, fmt.Sprintf("the snapshot is of a device of %s and this device belongs to %s", s.customerText(sn.Labels[key]), s.customerText(d.Labels[key])))
		return
	}
	plan, err := s.restorePlan(ctx, sn, d, req)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if req.DryRun {
		writeJSON(w, http.StatusOK, plan)
		return
	}
	if err := s.applyRestore(ctx, plan, d, req); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// restorePlan works out what restoring sn onto d does. Parts the request
// doesn't ask for are listed as skipped, so a dry run with everything on
// shows the whole picture.
func (s *Server) restorePlan(ctx context.Context, sn *api.DeviceSnapshot, d *api.Device, req api.RestoreRequest) (*api.RestorePlan, error) {
	p := principalFrom(ctx)
	plan := &api.RestorePlan{
		Snapshot: store.SnapshotSummary(sn), DeviceID: d.ID, Device: d.Name, DryRun: req.DryRun,
		Identity: []api.RestoreField{}, Packages: []api.RestorePackage{}, Certificates: []api.RestoreCert{},
		Inventory: []api.RestoreField{}, Config: []api.RestoreConfig{},
	}

	// Identity: replacing moves it; a restore only shows differences.
	info := func(field, want, have string) {
		if want != have {
			plan.Identity = append(plan.Identity, api.RestoreField{Field: field, Want: want, Have: have, Step: api.RestoreInfo,
				Reason: "replacing a device moves its name, channel and labels; a restore doesn't change them"})
		}
	}
	info("name", sn.Name, d.Name)
	info("channel", sn.Channel, d.Channel)
	for _, k := range unionKeys(sn.Labels, d.Labels) {
		info("label "+k, sn.Labels[k], d.Labels[k])
	}

	if err := s.planPackages(ctx, plan, sn, d, req, p); err != nil {
		return nil, err
	}
	if err := s.planCerts(ctx, plan, sn, d, req, p); err != nil {
		return nil, err
	}
	planInventory(plan, sn, d, req)
	if err := s.planConfig(ctx, plan, sn, d); err != nil {
		return nil, err
	}
	cur, err := s.deviceSoftware(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	plan.OSPackages = diffOSPackages(sn.Software, cur)
	return plan, nil
}

func unionKeys(ms ...map[string]string) []string {
	seen := map[string]bool{}
	for _, m := range ms {
		for k := range m {
			seen[k] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// restoreStrategy installs on the one device right away, doesn't pause on
// a failure (there's no fleet to protect) and completes by itself, so it
// stops claiming the package once the device has finished.
func restoreStrategy(allowDowngrade bool) *api.Strategy {
	return &api.Strategy{Stages: []int{100}, AutoAdvance: true, MaxFailureRate: 1, AllowDowngrade: allowDowngrade, CompleteWhenFinished: true}
}

func (s *Server) planPackages(ctx context.Context, plan *api.RestorePlan, sn *api.DeviceSnapshot, d *api.Device, req api.RestoreRequest, p *principal) error {
	active, err := s.store.ActiveDeployments(ctx)
	if err != nil {
		return err
	}
	var androidApps map[string]bool
	if strings.EqualFold(d.Info.OS, "android") {
		apps, err := s.store.ListApps(ctx)
		if err != nil {
			return err
		}
		androidApps = map[string]bool{}
		for _, a := range apps {
			androidApps[a.Package] = true
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(sn.Packages)) {
		want, have := sn.Packages[pkg], d.Packages[pkg]
		rp := api.RestorePackage{Package: pkg, Want: want, Have: have}
		// Another rollout that targets the device will move it on.
		for _, dep := range active {
			if dep.Package == pkg && dep.Version != want && rollout.Matches(dep.Selector, d) {
				rp.Note = fmt.Sprintf("rollout %q (%s) also targets this device", dep.Name, dep.Version)
				break
			}
		}
		skip := func(reason string) {
			rp.Step, rp.Reason = api.RestoreSkip, reason
		}
		switch {
		case have == want:
			rp.Step = api.RestoreSame
		case !req.Packages:
			skip("not asked for")
		case have != "" && rollout.Compare(want, have) < 0 && !req.AllowDowngrade:
			skip("the device has a newer version; allow_downgrade replaces it")
		case !p.allows(api.PermDeploy, api.RoleOperator, true):
			skip(errPermission(api.PermDeploy).Error())
		case !d.GetsUpdates():
			skip("the device is " + lifecycleLabel[d.Lifecycle] + " and gets no updates")
		default:
			rels, err := s.store.ListReleases(ctx, pkg)
			if err != nil {
				return err
			}
			var rel *api.Release
			for _, r := range rels {
				if r.Version == want && rollout.PlatformMatches(r, d) && releaseUnfit(r, d, androidApps) == "" {
					rel = r
					break
				}
			}
			if rel == nil {
				skip(fmt.Sprintf("no release of %s %s for this device (%s/%s)", pkg, want, d.Info.OS, d.Info.Arch))
				break
			}
			rp.ReleaseID, rp.Step = rel.ID, api.RestoreInstall
			for _, dep := range active {
				if dep.ReleaseID == rel.ID && slices.Equal(dep.Selector.DeviceIDs, []string{d.ID}) {
					rp.Step, rp.DeploymentID = api.RestoreSkip, dep.ID
					rp.Reason = fmt.Sprintf("deployment %q is already installing it", dep.Name)
					break
				}
			}
		}
		plan.Packages = append(plan.Packages, rp)
	}
	for _, pkg := range slices.Sorted(maps.Keys(d.Packages)) {
		if _, ok := sn.Packages[pkg]; !ok {
			plan.Packages = append(plan.Packages, api.RestorePackage{Package: pkg, Have: d.Packages[pkg], Step: api.RestoreInfo,
				Reason: "not in the snapshot; left installed"})
		}
	}
	return nil
}

func (s *Server) planCerts(ctx context.Context, plan *api.RestorePlan, sn *api.DeviceSnapshot, d *api.Device, req api.RestoreRequest, p *principal) error {
	list, err := s.store.ListDeviceCerts(ctx, d.ID)
	if err != nil {
		return err
	}
	have := map[string]*api.DeviceCert{}
	for _, c := range list {
		have[c.Target] = c
	}
	for _, sc := range sn.Certs {
		rc := api.RestoreCert{Target: sc.Target, Subject: sc.Subject, DNSNames: sc.DNSNames, IPAddresses: sc.IPAddresses, KeyType: sc.KeyType}
		c := have[sc.Target]
		skip := func(reason string) { rc.Step, rc.Reason = api.RestoreSkip, reason }
		switch {
		case sc.NotAfter == nil:
			skip("the snapshot has no certificate here (" + orDash(sc.Error) + ")")
		case c == nil:
			skip("this device doesn't manage " + sc.Target + ": add it to the agent's managed_certs, then restore again")
		case c.Installed != nil && sameCertNames(sc, c.Installed) && c.Installed.NotAfter.After(s.now()):
			rc.Step = api.RestoreSame
		case !req.Certificates:
			skip("not asked for")
		case !p.allowsOn(api.PermCerts, api.RoleOperator, d):
			skip(errPermission(api.PermCerts).Error())
		case renewalActive(c.Renewal):
			skip("a renewal is already in progress (" + c.Renewal.Status + ")")
		default:
			rc.Step = api.RestoreRenew
		}
		plan.Certificates = append(plan.Certificates, rc)
	}
	return nil
}

// sameCertNames reports whether an installed certificate names the same
// subject and addresses as the snapshot's.
func sameCertNames(sc api.SnapshotCert, in *api.CertInfo) bool {
	norm := func(v []string) []string {
		out := slices.Clone(v)
		slices.Sort(out)
		return out
	}
	return sc.Subject == in.Fields && slices.Equal(norm(sc.DNSNames), norm(in.DNSNames)) && slices.Equal(norm(sc.IPAddresses), norm(in.IPAddresses))
}

func planInventory(plan *api.RestorePlan, sn *api.DeviceSnapshot, d *api.Device, req api.RestoreRequest) {
	var want, have api.Inventory
	if sn.Inventory != nil {
		want = *sn.Inventory
	}
	if d.Inventory != nil {
		have = *d.Inventory
	}
	for _, f := range []struct {
		name       string
		want, have string
		copies     bool
	}{
		{"location", want.Location, have.Location, true},
		{"contact", want.Contact, have.Contact, true},
		{"asset tag", want.AssetTag, have.AssetTag, false},
		{"notes", want.Notes, have.Notes, false},
		{"purchase date", want.PurchasedOn, have.PurchasedOn, false},
		{"warranty", want.WarrantyUntil, have.WarrantyUntil, false},
	} {
		if f.want == "" || f.want == f.have {
			continue
		}
		rf := api.RestoreField{Field: f.name, Want: f.want, Have: f.have}
		switch {
		case !f.copies:
			rf.Step, rf.Reason = api.RestoreInfo, "belongs to the hardware; not copied"
		case f.have != "":
			rf.Step, rf.Reason = api.RestoreInfo, "the device has its own; not overwritten"
		case !req.Inventory:
			rf.Step, rf.Reason = api.RestoreSkip, "not asked for"
		default:
			rf.Step = api.RestoreCopy
		}
		plan.Inventory = append(plan.Inventory, rf)
	}
}

func (s *Server) planConfig(ctx context.Context, plan *api.RestorePlan, sn *api.DeviceSnapshot, d *api.Device) error {
	profiles, err := s.store.ListConfigProfiles(ctx)
	if err != nil {
		return err
	}
	desired, _, err := s.desiredConfig(ctx, d, profiles)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, p := range profiles {
		names[p.ID] = p.Name
	}
	had := map[string]bool{}
	for _, c := range sn.Config {
		had[c.Key] = true
		rc := api.RestoreConfig{Key: c.Key, Profile: c.Profile, State: "missing"}
		if it, ok := desired[c.Key]; ok {
			rc.Profile = names[it.ProfileID]
			rc.State = "different"
			if it.Hash == c.Hash {
				rc.State = "same"
			}
		}
		plan.Config = append(plan.Config, rc)
	}
	for _, k := range slices.Sorted(maps.Keys(desired)) {
		if !had[k] {
			plan.Config = append(plan.Config, api.RestoreConfig{Key: k, Profile: names[desired[k].ProfileID], State: "extra"})
		}
	}
	return nil
}

// diffOSPackages compares the snapshot's OS packages with the device's.
func diffOSPackages(want, have *api.SoftwareInventory) *api.OSPackageDiff {
	diff := &api.OSPackageDiff{Different: []api.OSPackageVer{}, Missing: []api.OSPackageVer{}, Extra: []api.OSPackageVer{}}
	switch {
	case want == nil:
		diff.Note = "the snapshot has no OS package list"
		return diff
	case have == nil:
		diff.Note = "this device hasn't reported its OS packages"
		return diff
	}
	key := func(p api.OSPackage) string { return p.Name + "\x00" + p.Arch }
	cur := map[string]api.OSPackage{}
	for _, p := range have.Packages {
		cur[key(p)] = p
	}
	add := func(list *[]api.OSPackageVer, n *int, v api.OSPackageVer) {
		*n++
		if len(*list) < api.MaxOSPackageDiff {
			*list = append(*list, v)
		}
	}
	seen := map[string]bool{}
	for _, p := range want.Packages {
		k := key(p)
		seen[k] = true
		c, ok := cur[k]
		switch {
		case !ok:
			add(&diff.Missing, &diff.MissingCount, api.OSPackageVer{Name: p.Name, Arch: p.Arch, Want: p.Version})
		case c.Version != p.Version:
			add(&diff.Different, &diff.DifferentCount, api.OSPackageVer{Name: p.Name, Arch: p.Arch, Want: p.Version, Have: c.Version})
		default:
			diff.Same++
		}
	}
	for _, p := range have.Packages {
		if !seen[key(p)] {
			add(&diff.Extra, &diff.ExtraCount, api.OSPackageVer{Name: p.Name, Arch: p.Arch, Have: p.Version})
		}
	}
	if want.Ecosystem != have.Ecosystem {
		diff.Note = fmt.Sprintf("different OS releases: %s in the snapshot, %s on this device", orDash(want.Ecosystem), orDash(have.Ecosystem))
	}
	return diff
}

// applyRestore does what the plan says, recording what it started.
func (s *Server) applyRestore(ctx context.Context, plan *api.RestorePlan, d *api.Device, req api.RestoreRequest) error {
	var did []string
	for i := range plan.Packages {
		rp := &plan.Packages[i]
		if rp.Step != api.RestoreInstall {
			continue
		}
		dep, err := s.createDeployment(ctx, api.CreateDeploymentRequest{
			Name:      fmt.Sprintf("Restore %s: %s %s", d.Name, rp.Package, rp.Want),
			ReleaseID: rp.ReleaseID,
			Selector:  api.Selector{DeviceIDs: []string{d.ID}},
			Strategy:  restoreStrategy(req.AllowDowngrade),
		})
		if err != nil {
			return err
		}
		rp.DeploymentID = dep.ID
		if dep.Status != api.DeploymentRunning {
			rp.Note = strings.TrimSpace(rp.Note + " (deployment is " + strings.ReplaceAll(dep.Status, "_", " ") + ")")
		}
		did = append(did, rp.Package+" "+rp.Want)
	}
	if n := countSteps(plan.Certificates, api.RestoreRenew); n > 0 {
		list, err := s.store.ListDeviceCerts(ctx, d.ID)
		if err != nil {
			return err
		}
		byTarget := map[string]*api.DeviceCert{}
		for _, c := range list {
			byTarget[c.Target] = c
		}
		for i := range plan.Certificates {
			rc := &plan.Certificates[i]
			c := byTarget[rc.Target]
			if rc.Step != api.RestoreRenew || c == nil {
				continue
			}
			// Exactly the snapshot's names: not merged with the device's
			// own certificate, and not read as templates.
			spec := api.CertCSRSpec{Target: rc.Target, Subject: rc.Subject, DNSNames: rc.DNSNames, IPAddresses: rc.IPAddresses, KeyType: rc.KeyType}
			if !certs.ValidKeyType(spec.KeyType) {
				spec.KeyType = "ecdsa-p256"
			}
			spec.RenewalID = newID("rnw")
			if err := s.requestCSR(ctx, c, d, spec, nil); err != nil {
				return err
			}
			rc.RenewalID = spec.RenewalID
			did = append(did, "certificate "+rc.Target)
		}
	}
	if countFields(plan.Inventory, api.RestoreCopy) > 0 {
		inv := api.Inventory{}
		if d.Inventory != nil {
			inv = *d.Inventory
		}
		for _, f := range plan.Inventory {
			if f.Step != api.RestoreCopy {
				continue
			}
			switch f.Field {
			case "location":
				inv.Location = f.Want
			case "contact":
				inv.Contact = f.Want
			}
			did = append(did, f.Field)
		}
		if err := s.store.SetDeviceInventory(ctx, d.ID, &inv); err != nil {
			return err
		}
	}
	msg := fmt.Sprintf("%s restored from a snapshot of %s taken %s", d.Name, plan.Snapshot.DeviceName, plan.Snapshot.TakenAt.UTC().Format("2006-01-02 15:04 UTC"))
	if len(did) == 0 {
		msg += ": nothing to change"
	} else {
		msg += ": " + strings.Join(did, ", ")
	}
	s.logEvent(ctx, "device.restored", d.ID, "", msg)
	if len(did) > 0 {
		s.push.wake(d.ID)
	}
	return nil
}

func countSteps(cs []api.RestoreCert, step string) int {
	n := 0
	for _, c := range cs {
		if c.Step == step {
			n++
		}
	}
	return n
}

func countFields(fs []api.RestoreField, step string) int {
	n := 0
	for _, f := range fs {
		if f.Step == step {
			n++
		}
	}
	return n
}
