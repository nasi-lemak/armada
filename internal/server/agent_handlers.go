package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "token is required")
		return
	}
	now := s.now()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.Info.Hostname
	}
	if name == "" {
		name = "device"
	}
	att, hwKey, err := s.verifyEnrollment(r.Context(), &req)
	if err != nil {
		s.log.Warn("enrollment rejected", "host", req.Info.Hostname, "err", err)
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if req.Attempt != "" && len(req.Attempt) < 32 || len(req.Attempt) > 200 {
		writeError(w, http.StatusBadRequest, "attempt must be a random secret of 32 to 200 characters")
		return
	}
	key := newSecret("dk")
	dev := &api.Device{
		ID:          newID("dev"),
		Name:        truncate(name, 128),
		Info:        req.Info,
		Packages:    map[string]string{s.agentPackageFor(req.Info): req.Info.AgentVersion},
		EnrolledAt:  now,
		LastSeenAt:  now,
		Attestation: att,
	}
	var claimed *api.Registration
	keyFor, attempt, made := func(string) string { return key }, "", dev.ID
	if req.Attempt != "" {
		// The key comes from the device's own secret, so the same attempt
		// gets the same key without the server keeping either.
		keyFor = func(id string) string { return attemptKey(req.Attempt, id) }
		attempt = hashSecret("enroll\x00" + hashSecret(req.Token) + "\x00" + req.Attempt)
	}
	err = s.store.Enroll(r.Context(), hashSecret(req.Token), dev, hashSecret(key), hwKey, now, store.EnrollOptions{
		ApplyRegistration: func(reg *api.Registration, d *api.Device, tok *api.EnrollmentToken) bool {
			if applyRegistration(reg, d, tok) {
				claimed = reg
				return true
			}
			return false
		},
		Attempt: attempt,
		KeyHash: func(id string) string { return hashSecret(keyFor(id)) },
	})
	key = keyFor(dev.ID)
	if errors.Is(err, store.ErrTokenInvalid) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	resp := api.EnrollResponse{
		DeviceID:                 dev.ID,
		DeviceKey:                key,
		SigningPublicKey:         s.PublicKey(),
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval.Seconds()),
	}
	if dev.ID != made {
		s.log.Info("device asked again for an enrollment it didn't get the reply to", "device", dev.ID)
		writeJSON(w, http.StatusOK, resp)
		return
	}
	agent := "agent"
	if v := dev.Info.AgentVersion; v != "" {
		agent += " " + v
	}
	msg := fmt.Sprintf("%s enrolled (%s/%s, %s)", dev.Name, dev.Info.OS, dev.Info.Arch, agent)
	if att != nil {
		msg += fmt.Sprintf(", hardware key in %s, boot %s", att.SecurityLevel, att.BootState)
	}
	if dev.Lifecycle == api.LifecycleSpare {
		msg += ", as a spare"
	}
	if claimed != nil {
		msg += ", set up from the pre-registration of serial " + claimed.Serial
	}
	s.event(r.Context(), "device.enrolled", dev.ID, "", msg)
	s.metrics.enrolls.Add(1)
	writeJSON(w, http.StatusOK, resp)
}

// attemptKey is the device key an enrollment attempt gets.
func attemptKey(attempt, deviceID string) string {
	sum := sha256.Sum256([]byte("armada-device-key-v1\x00" + attempt + "\x00" + deviceID))
	return "dk_" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var req api.HeartbeatRequest
	if !readJSONLimit(w, r, &req, heartbeatMaxBody) {
		return
	}
	ctx := r.Context()
	now := s.now()
	s.push.checkedIn(dev.ID)
	if req.Packages == nil {
		req.Packages = map[string]string{}
	}
	if req.Info.AgentVersion != "" {
		req.Packages[s.agentPackageFor(req.Info)] = req.Info.AgentVersion
	}
	correctClock(&req, now)
	// Before recording it: compare with what the device reported last time.
	if blocked, err := s.checkIdentity(ctx, dev, &req, now); err != nil {
		s.internalError(w, err)
		return
	} else if blocked != "" {
		refuseIdentity(w, blocked)
		return
	}
	silent, unsure := s.silentFor(dev, now, s.cfg.OfflineAfter+1)
	wasOffline := silent || unsure
	var checks []api.CheckResult // nil: not reported, keep the last
	if req.Health != nil {
		checks = cleanChecks(req.Health)
	}
	// The device row, health included, in one write.
	if err := s.store.RecordCheckIn(ctx, dev.ID, store.CheckIn{Info: req.Info, Metrics: req.Metrics, Packages: req.Packages,
		Status: truncate(req.Status, 512), At: now, Health: checks}); err != nil {
		s.cannotRecord(now, err)
		s.internalError(w, err)
		return
	}
	if len(req.Backlog) > api.MaxBacklogPerHeartbeat {
		req.Backlog = req.Backlog[:api.MaxBacklogPerHeartbeat]
	}
	s.recordBacklog(ctx, dev, now, req.Backlog)
	if o := s.outageFrom(dev, &req, now, wasOffline); o != nil {
		if err := s.store.AddOutage(ctx, o); err != nil {
			s.log.Error("record outage", "device", dev.ID, "err", err)
		}
		if wasOffline {
			s.event(ctx, "device.online", dev.ID, "", fmt.Sprintf("%s came back online after %s (%s)", dev.Name, roundDuration(now.Sub(o.StartedAt)), outageText(o)))
		}
	}
	dev.Info, dev.Metrics, dev.Packages = req.Info, req.Metrics, req.Packages
	if checks != nil {
		s.healthEvents(ctx, dev, checks)
		dev.Checks, dev.Health = checks, api.WorstHealth(checks)
	}

	s.recordHistory(ctx, dev, now)
	if req.Certs != nil {
		s.syncCerts(ctx, dev, req.Certs, now)
	}

	resp := api.HeartbeatResponse{ServerTime: &now, HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval.Seconds())}
	if req.SoftwareHash != "" {
		resp.SoftwareHash = s.syncSoftware(ctx, dev, &req, now)
	}

	update, err := s.decideUpdate(ctx, dev, req.Busy)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if update != nil {
		update.Caches = s.cachesFor(ctx, dev)
	}
	resp.Update = update
	if req.Cache != nil {
		s.recordCacheReport(ctx, dev, req.Cache, now)
	}

	actions, err := s.store.ClaimActions(ctx, dev.ID, now, store.ActionDelivery{Acks: slices.Contains(req.Capabilities, api.CapActionAck), Lease: s.cfg.ActionLease})
	if err != nil {
		s.internalError(w, err)
		return
	}
	resp.Actions = actions
	if resp.SelfHealing, err = s.selfHealingFor(ctx, dev); err != nil {
		s.internalError(w, err)
		return
	}
	s.recordSelfHealing(ctx, dev, req.SelfHealing)
	if kr, err := s.store.KeyRotation(ctx, dev.ID); err != nil {
		s.internalError(w, err)
		return
	} else if kr != nil && kr.Pending {
		// Hand out a new key; the old one keeps working until the device
		// uses the new one. Agents that predate rotation ignore it, and the
		// rotation stays pending.
		key := newSecret("dk")
		if ok, err := s.store.IssueRotatedKey(ctx, dev.ID, hashSecret(key), now); err != nil {
			s.internalError(w, err)
			return
		} else if ok {
			resp.NewDeviceKey = key
		}
	}
	if resp.Monitors, err = s.monitorsFor(ctx, dev); err != nil {
		s.internalError(w, err)
		return
	}
	if len(req.Peripherals) > 0 {
		if resp.PeripheralUpdates, err = s.handlePeripherals(ctx, dev, req.Peripherals); err != nil {
			s.internalError(w, err)
			return
		}
		if len(resp.PeripheralUpdates) > 0 {
			caches := s.cachesFor(ctx, dev) // the gateway downloads the firmware
			for i := range resp.PeripheralUpdates {
				resp.PeripheralUpdates[i].Caches = caches
			}
		}
	}
	if req.Config != nil {
		if resp.Config, err = s.syncConfig(ctx, dev, req.Config, now); err != nil {
			s.internalError(w, err)
			return
		}
	}
	if strings.EqualFold(dev.Info.OS, "android") {
		resp.ManagedPackages = s.managedPackages(r)
		resp.Policy = &api.DevicePolicy{DisableDebugging: s.cfg.Android.DisableDebugging, BlockUninstall: true}
	}
	s.metrics.heartbeats.Add(1)
	if resp.NewDeviceKey != "" || len(req.Backlog) > 0 || len(req.SelfHealing) > 0 {
		// The device moves to the new key, or forgets what it reported, once
		// it has this answer: neither can be asked for again.
		if err := s.flush(); err != nil {
			s.internalError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// releaseUnfit says why a release can never go to a device ("" if it can),
// beyond the release's own OS and architecture (rollout.PlatformMatches).
// androidApps are the registered Android apps (only needed for Android
// devices).
func releaseUnfit(rel *api.Release, dev *api.Device, androidApps map[string]bool) string {
	isAndroid := strings.EqualFold(dev.Info.OS, "android")
	switch {
	// Android devices can only verify and install registered apps (the
	// agent needs their signing certificates); other devices never get
	// Android releases, even ones uploaded without an OS.
	case isAndroid && !androidApps[rel.Package]:
		return rel.Package + " isn't a registered Android app"
	case !isAndroid && strings.EqualFold(rel.OS, "android"):
		return "an Android release"
	// Peripheral firmware (OS "ble") only goes to peripherals, and peripherals only get firmware.
	case dev.Info.OS == api.PeripheralOS && !strings.EqualFold(rel.OS, api.PeripheralOS):
		return "a peripheral only takes firmware"
	case dev.Info.OS != api.PeripheralOS && strings.EqualFold(rel.OS, api.PeripheralOS):
		return "peripheral firmware"
	// Firmware is per hardware model: never offer one model's image to another,
	// even when the device has no version of that package yet.
	case dev.Info.OS == api.PeripheralOS && rel.Package != dev.Info.Model:
		return "firmware for " + rel.Package + ", the peripheral is a " + dev.Info.Model
	}
	return ""
}

// decideUpdate evaluates the active deployments for a device, records any
// progress implied by its reported versions, and returns the update to offer.
func (s *Server) decideUpdate(ctx context.Context, dev *api.Device, busy bool) (*api.UpdateInstruction, error) {
	now := s.now()
	deps, err := s.store.ActiveDeployments(ctx)
	if err != nil {
		return nil, err
	}
	isAndroid := strings.EqualFold(dev.Info.OS, "android")
	var androidApps map[string]bool
	if isAndroid {
		apps, err := s.store.ListApps(ctx)
		if err != nil {
			return nil, err
		}
		androidApps = map[string]bool{}
		for _, a := range apps {
			androidApps[a.Package] = true
		}
	}
	var cands []*rollout.Candidate
	for _, d := range deps {
		rel, err := s.store.GetRelease(ctx, d.ReleaseID)
		if err != nil {
			return nil, err
		}
		if !s.applyCutoff(d) {
			// First look at this stage since it started (or since a
			// restart): size its canary now rather than at the next tick.
			if err := s.sizeStage(ctx, d, rel, now); err != nil {
				return nil, err
			}
		}
		if releaseUnfit(rel, dev, androidApps) != "" {
			continue
		}
		prog, err := s.store.GetDeviceUpdate(ctx, d.ID, dev.ID)
		if errors.Is(err, store.ErrNotFound) {
			prog = nil
		} else if err != nil {
			return nil, err
		} else if prog.Status == api.UpdateCancelled {
			prog = nil // it can be offered again, like a first time
		}
		cands = append(cands, &rollout.Candidate{Deployment: d, Release: rel, Progress: prog, Closed: !rollout.WindowOpen(d.Strategy, now)})
	}
	dec := rollout.Decide(dev, cands, busy)
	if dec.Offer != nil && !dev.GetsUpdates() {
		dec.Offer = nil // in repair: no updates, not even ones under way
	}
	if dec.Offer != nil && dec.Offer.Progress == nil {
		// A maintenance window holds new offers (an install already under
		// way, with progress recorded, is left to finish).
		mn, err := s.activeMaintenance(ctx, now)
		if err != nil {
			return nil, err
		}
		if i := mn.info(dev); i != nil && i.Update {
			dec.Offer = nil
		}
	}
	if dec.Offer != nil && dec.Offer.Progress == nil {
		// So does a rollout freeze.
		fz, err := s.activeFreezes(ctx, now)
		if err != nil {
			return nil, err
		}
		if fz.covering(dev) != nil {
			dec.Offer = nil
		}
	}
	for _, c := range dec.Confirmed {
		c.Progress.Status = api.UpdateSucceeded
		c.Progress.Message = "device reports version " + c.Release.Version
		c.Progress.UpdatedAt = now
		if err := s.store.UpsertDeviceUpdate(ctx, c.Progress); err != nil {
			return nil, err
		}
		s.event(ctx, "update.succeeded", dev.ID, c.Deployment.ID, fmt.Sprintf("%s updated %s to %s", dev.Name, c.Release.Package, c.Release.Version))
	}
	for _, c := range dec.Dropped {
		c.Progress.Status, c.Progress.UpdatedAt = api.UpdateCancelled, now
		c.Progress.Message = c.Why
		if err := s.store.UpsertDeviceUpdate(ctx, c.Progress); err != nil {
			return nil, err
		}
		s.event(ctx, "update.cancelled", dev.ID, c.Deployment.ID, fmt.Sprintf("%s: %s %s wasn't installed: %s", dev.Name, c.Release.Package, c.Release.Version, c.Why))
	}
	if dec.Offer == nil {
		return nil, nil
	}
	c := dec.Offer
	if c.Progress == nil {
		if s.limitsOn(c.Deployment) {
			// Check the limits and record the offer as one step.
			s.offerMu.Lock()
			defer s.offerMu.Unlock()
			reason, err := s.overLimit(ctx, dev, c.Deployment, now)
			if err != nil {
				return nil, err
			}
			if reason != "" {
				s.log.Debug("update held by a concurrency limit", "device", dev.ID, "deployment", c.Deployment.ID, "limit", reason)
				return nil, nil
			}
		}
		u := &api.DeviceUpdate{
			DeploymentID: c.Deployment.ID,
			DeviceID:     dev.ID,
			ReleaseID:    c.Release.ID,
			Package:      c.Release.Package,
			Version:      c.Release.Version,
			FromVersion:  dev.Packages[c.Release.Package],
			Status:       api.UpdatePending,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := s.store.UpsertDeviceUpdate(ctx, u); err != nil {
			return nil, err
		}
	}
	var signers []string
	if app, err := s.store.GetApp(ctx, c.Release.Package); err == nil {
		signers = app.Signers
	}
	if err := s.ensureManifest(ctx, c.Release); err != nil {
		s.log.Warn("sign release manifest", "release", c.Release.ID, "err", err)
	}
	return &api.UpdateInstruction{
		VersionCode:  c.Release.VersionCode,
		Signers:      signers,
		DeploymentID: c.Deployment.ID,
		ReleaseID:    c.Release.ID,
		Package:      c.Release.Package,
		Version:      c.Release.Version,
		SHA256:       c.Release.SHA256,
		Size:         c.Release.Size,
		Signature:    c.Release.Signature,
		Manifest:     c.Release.Manifest,
		ArtifactPath: "/api/v1/agent/releases/" + c.Release.ID + "/artifact",
	}, nil
}

func (s *Server) handleUpdateReport(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var rep api.UpdateReport
	if !readJSON(w, r, &rep) {
		return
	}
	switch rep.Status {
	case api.UpdateDownloading, api.UpdateInstalling, api.UpdateSucceeded, api.UpdateFailed, api.UpdateRolledBack:
	default:
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}
	ctx := r.Context()
	if rep.DeviceID != "" && rep.DeviceID != dev.ID {
		// A gateway reporting for one of its peripherals.
		p, err := s.store.GetDevice(ctx, rep.DeviceID)
		if err != nil || p.ParentID != dev.ID {
			writeError(w, http.StatusNotFound, "device is not a peripheral of this gateway")
			return
		}
		dev = p
	}
	u, err := s.store.GetDeviceUpdate(ctx, rep.DeploymentID, dev.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such update for this device")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if !rollout.AcceptUpdateReport(u.Status, rep.Status) {
		// A late or repeated report must not undo how the update ended.
		writeJSON(w, http.StatusOK, u)
		return
	}
	prev := u.Status
	u.Status, u.Message, u.UpdatedAt = rep.Status, truncate(rep.Message, 4096), s.now()
	if err := s.store.UpsertDeviceUpdate(ctx, u); err != nil {
		s.internalError(w, err)
		return
	}
	if prev != u.Status && api.IsTerminalUpdateStatus(u.Status) {
		msg := fmt.Sprintf("%s: %s %s %s", dev.Name, u.Package, u.Version, strings.ReplaceAll(u.Status, "_", " "))
		if u.Message != "" {
			msg += " (" + u.Message + ")"
		}
		s.event(ctx, "update."+u.Status, dev.ID, u.DeploymentID, msg)
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleAgentArtifact(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	id := r.PathValue("id")
	// Devices may only download releases offered to them or their peripherals.
	allowed, err := s.store.ReleaseOfferedToGateway(r.Context(), id, dev.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "release not offered to this device")
		return
	}
	s.serveArtifact(w, r, id)
}

func (s *Server) serveArtifact(w http.ResponseWriter, r *http.Request, id string) {
	rel, err := s.store.GetRelease(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "release not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	f, err := os.Open(s.artifactPath(rel.ID))
	if err != nil {
		s.internalError(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s"`, safeName(rel.Package), safeName(rel.Version)))
	w.Header().Set("X-Armada-SHA256", rel.SHA256)
	// ServeContent gives us Range support so agents can resume large downloads.
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (s *Server) artifactPath(releaseID string) string {
	return filepath.Join(s.artifactDir, filepath.Base(releaseID))
}

func (s *Server) handleActionResult(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var res api.ActionResult
	if !readJSON(w, r, &res) {
		return
	}
	switch res.Status {
	case api.ActionSucceeded, api.ActionFailed, api.ActionRejected, api.ActionUnknown:
	default:
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}
	res.Output = truncateHead(res.Output, 256*1024) // keep the newest output
	id := r.PathValue("id")
	changed, err := s.store.CompleteAction(r.Context(), id, dev.ID, res, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "action not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if !changed { // a repeat of a result already recorded
		w.WriteHeader(http.StatusNoContent)
		return
	}
	a, _ := s.store.GetAction(r.Context(), id)
	if a != nil {
		s.event(r.Context(), "action."+res.Status, dev.ID, "", fmt.Sprintf("%s: action %s %s (exit %d)", dev.Name, a.Type, res.Status, res.ExitCode))
		if a.Type == api.ActionCertCSR || a.Type == api.ActionCertInstall {
			s.certActionResult(r.Context(), dev, a, res)
		}
		if a.Type == api.ActionTunnel {
			s.tunnelActionResult(r.Context(), a, res)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleActionAck: the agent has journaled these actions (sent → running).
func (s *Server) handleActionAck(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var req api.ActionAckRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.IDs) > 1000 {
		writeError(w, http.StatusBadRequest, "too many IDs")
		return
	}
	if _, err := s.store.AckActions(r.Context(), dev.ID, req.IDs, s.now()); err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sweepActions expires undelivered actions and marks unanswered ones
// unknown.
func (s *Server) sweepActions(ctx context.Context, now time.Time) error {
	wait := s.patience(now, s.cfg.ActionResultTimeout)
	changed, err := s.store.SweepActions(ctx, now, store.ActionTimeouts{Legacy: wait, Running: wait})
	if err != nil {
		return err
	}
	for _, a := range changed {
		d, err := s.store.GetDevice(ctx, a.DeviceID)
		if err != nil {
			continue // deleted meanwhile
		}
		s.event(ctx, "action."+a.Status, a.DeviceID, "", fmt.Sprintf("%s: action %s %s: %s", d.Name, a.Type, a.Status, a.Output))
		if a.Type == api.ActionCertCSR || a.Type == api.ActionCertInstall {
			// The renewal waiting on it fails visibly instead of hanging.
			s.certActionResult(ctx, d, a, api.ActionResult{Status: a.Status, ExitCode: -1, Output: a.Output})
		}
	}
	return nil
}

// handleAgentDownload serves the newest agent release for a platform, so new
// devices can bootstrap: install.sh for Linux, the provisioning QR for Android.
// Only agent packages are served without authentication.
func (s *Server) handleAgentDownload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pkg := q.Get("package")
	if pkg == "" {
		pkg = api.AgentPackage
	}
	if pkg != api.AgentPackage && pkg != s.cfg.Android.AgentPackage {
		writeError(w, http.StatusNotFound, "only agent packages can be downloaded without authentication")
		return
	}
	best, err := s.newestRelease(r, pkg, q.Get("os"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no "+pkg+" release for this platform and channel")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.serveArtifact(w, r, best.ID)
}

// agentPackageFor is the package name under which a device's agent version is
// tracked: the Linux agent and the Android agent are different packages, so a
// rollout of one is never offered to devices running the other.
func (s *Server) agentPackageFor(info api.DeviceInfo) string {
	if strings.EqualFold(info.OS, "android") {
		return s.cfg.Android.AgentPackage
	}
	return api.AgentPackage
}

// outageFrom works out the outage a heartbeat ends, if any: the device was
// offline, or its agent says it couldn't reach the server for a while.
// Its uptime tells a network outage (it stayed up) from a restart.
func (s *Server) outageFrom(dev *api.Device, req *api.HeartbeatRequest, now time.Time, wasOffline bool) *api.Outage {
	c := req.Connectivity
	if !wasOffline && (c == nil || c.FailedAttempts == 0) {
		return nil
	}
	start := dev.LastSeenAt
	if c != nil && c.Since != nil && c.Since.After(start) && c.Since.Before(now) {
		start = *c.Since // the agent's first failure: closer to when it began
	}
	if dev.LastSeenAt.IsZero() || !now.After(start) {
		return nil
	}
	o := &api.Outage{DeviceID: dev.ID, StartedAt: start, EndedAt: now, Cause: api.OutageUnknown}
	if c != nil {
		o.Detail, o.FailedAttempts = c.LastError, c.FailedAttempts
		o.Cause = api.OutageNetwork
	}
	if up := req.Metrics.UptimeSeconds; up > 0 {
		boot := now.Add(-time.Duration(up) * time.Second)
		if boot.After(start.Add(30 * time.Second)) {
			o.Cause = api.OutageRestart // it booted during the gap
		} else {
			o.Cause = api.OutageNetwork // up all along, but couldn't reach us
		}
	}
	if b := s.lastBlindSpot(); o.Cause != api.OutageRestart && b.recent(now, s.cfg.OfflineAfter) && b.Start.Sub(start) < s.cfg.OfflineAfter {
		return nil // the server was away, not the device
	}
	o.Seconds = int64(now.Sub(start).Seconds())
	return o
}

func outageText(o *api.Outage) string {
	switch o.Cause {
	case api.OutageNetwork:
		if o.Detail != "" {
			return "network: " + o.Detail
		}
		return "network: the device stayed up but couldn't reach the server"
	case api.OutageRestart:
		return "the device restarted or lost power"
	}
	return "cause unknown"
}
