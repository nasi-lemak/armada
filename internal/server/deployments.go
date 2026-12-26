package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

func (s *Server) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	var statuses []string
	if st := r.URL.Query().Get("status"); st != "" {
		statuses = strings.Split(st, ",")
	}
	deps, err := s.store.ListDeployments(r.Context(), statuses...)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if p := principalFrom(r.Context()); p.viewing() {
		// The picker: rollouts that target at least one device in view.
		devs, err := s.store.ListDevices(r.Context())
		if err != nil {
			s.internalError(w, err)
			return
		}
		kept := deps[:0]
		for _, d := range deps {
			for _, dev := range devs {
				if p.inView(dev) && rollout.Matches(d.Selector, dev) {
					kept = append(kept, d)
					break
				}
			}
		}
		deps = kept
	}
	if deps == nil {
		deps = []*api.Deployment{}
	}
	for _, d := range deps {
		s.markApproval(d)
	}
	writeJSON(w, http.StatusOK, deps)
}

func (s *Server) handleCreateDeployment(w http.ResponseWriter, r *http.Request) {
	var req api.CreateDeploymentRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !s.groupExists(w, r, req.Selector) {
		return
	}
	if req.Expect != nil {
		devs, err := s.store.ListDevices(r.Context())
		if err != nil {
			s.internalError(w, err)
			return
		}
		n := 0
		for _, d := range devs {
			if rollout.Matches(req.Selector, d) {
				n++
			}
		}
		if n != *req.Expect {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s now, not %d: preview it again", countOf(n, "device matches", "devices match"), *req.Expect))
			return
		}
	}
	d, err := s.createDeployment(r.Context(), req)
	var ve validationError
	if errors.As(err, &ve) {
		writeError(w, http.StatusBadRequest, ve.Error())
		return
	} else if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "release not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

type validationError struct{ error }

// deploymentPlan checks a deployment request and returns its release and
// strategy (the server default when the request has none).
func (s *Server) deploymentPlan(ctx context.Context, req api.CreateDeploymentRequest) (*api.Release, api.Strategy, error) {
	strat := s.cfg.DefaultStrategy
	strat.Stages = append([]int(nil), strat.Stages...)
	rel, err := s.store.GetRelease(ctx, req.ReleaseID)
	if err != nil {
		return nil, strat, err
	}
	if req.Strategy != nil {
		strat = *req.Strategy
	}
	if err := rollout.ValidateStrategy(&strat); err != nil {
		return nil, strat, validationError{err}
	}
	if err := validLabels(req.Selector.Labels); err != nil {
		return nil, strat, validationError{err}
	}
	if req.Selector.Channel != "" && !channelRe.MatchString(req.Selector.Channel) {
		return nil, strat, validationError{errors.New("invalid channel")}
	}
	return rel, strat, nil
}

func (s *Server) createDeployment(ctx context.Context, req api.CreateDeploymentRequest) (*api.Deployment, error) {
	rel, strat, err := s.deploymentPlan(ctx, req)
	if err != nil {
		return nil, err
	}
	now := s.now()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = fmt.Sprintf("%s %s", rel.Package, rel.Version)
	}
	status := api.DeploymentRunning
	createdBy := ""
	if p := principalFrom(ctx); p != nil {
		createdBy = p.name
	}
	if s.cfg.RolloutApproval != "" && strat.Stages[0] > s.cfg.UnapprovedMaxPercent {
		// The canary would already be too big: wait for approval before
		// offering anything.
		status = api.DeploymentAwaitingApproval
	}
	if strat.StartAt != nil {
		if strat.StartAt.After(now.AddDate(1, 0, 0)) {
			return nil, validationError{errors.New("start_at is more than a year away")}
		}
		if strat.StartAt.After(now) {
			if status != api.DeploymentAwaitingApproval {
				status = api.DeploymentScheduled
			}
		} else {
			strat.StartAt = nil
		}
	}
	d := &api.Deployment{
		ID:             newID("dep"),
		Name:           truncate(name, 128),
		ReleaseID:      rel.ID,
		Package:        rel.Package,
		Version:        rel.Version,
		Selector:       req.Selector,
		Strategy:       strat,
		Status:         status,
		CreatedBy:      createdBy,
		StageStartedAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.store.CreateDeployment(ctx, d); err != nil {
		return nil, err
	}
	s.markApproval(d)
	if status == api.DeploymentAwaitingApproval {
		s.event(ctx, "deployment.created", "", d.ID, fmt.Sprintf("deployment %q created by %s: %s %s, waiting for approval by someone else (first stage %d%% is above the %d%% allowed before approval)",
			d.Name, createdBy, d.Package, d.Version, strat.Stages[0], s.cfg.UnapprovedMaxPercent))
	} else if status == api.DeploymentScheduled {
		s.event(ctx, "deployment.scheduled", "", d.ID, fmt.Sprintf("deployment %q scheduled for %s: %s %s, stages %v%s",
			d.Name, strat.StartAt.UTC().Format("2006-01-02 15:04 UTC"), d.Package, d.Version, strat.Stages, describeWindows(strat)))
	} else {
		s.event(ctx, "deployment.created", "", d.ID, fmt.Sprintf("deployment %q started: %s %s, stages %v%s", d.Name, d.Package, d.Version, strat.Stages, describeWindows(strat)))
	}
	return d, nil
}

func describeWindows(st api.Strategy) string {
	if st.Windows == "" && len(st.Days) == 0 {
		return ""
	}
	w := st.Windows
	if w == "" {
		w = "all day"
	}
	if len(st.Days) > 0 {
		w += " on " + strings.Join(st.Days, ",")
	}
	tz := st.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	return ", only " + w + " " + tz
}

// startScheduled starts deployments whose start time has come.
func (s *Server) startScheduled(ctx context.Context, now time.Time) error {
	deps, err := s.store.ListDeployments(ctx, api.DeploymentScheduled)
	if err != nil || len(deps) == 0 {
		return err
	}
	if f, err := s.fleetFreeze(ctx, now); err != nil || f != nil {
		return err // frozen: they start once the freeze is lifted
	}
	for _, d := range deps {
		if d.Strategy.StartAt != nil && d.Strategy.StartAt.After(now) {
			continue
		}
		d.Status, d.StatusReason, d.StageStartedAt, d.UpdatedAt = api.DeploymentRunning, "", now, now
		if saved, err := s.engineSave(ctx, d, api.DeploymentScheduled); err != nil || !saved {
			if err != nil {
				return err
			}
			continue
		}
		s.event(ctx, "deployment.started", "", d.ID, fmt.Sprintf("scheduled deployment %q started: %s %s", d.Name, d.Package, d.Version))
	}
	return nil
}

type deploymentDetail struct {
	Deployment *api.Deployment     `json:"deployment"`
	Release    *api.Release        `json:"release"`
	Updates    []*api.DeviceUpdate `json:"updates"`
	Targeted   int                 `json:"targeted"` // devices matching selector & platform
	Eligible   int                 `json:"eligible"` // of those, in the current stage
	Events     []*api.Event        `json:"events"`
	// Progression is the evidence for advancing the current stage (running
	// and paused deployments).
	Progression *api.Progression `json:"progression,omitempty"`
	// Frozen is the fleet-wide freeze holding every rollout, if any.
	Frozen *api.RolloutFreeze `json:"frozen,omitempty"`
	// Failures groups the failed and rolled-back devices by reason.
	Failures []api.FailureGroup `json:"failures"`
	// DeviceNames names the devices in Updates and Failures by ID (those
	// still in the fleet).
	DeviceNames map[string]string `json:"device_names"`
	// Waiting are devices the current stage includes that haven't been
	// offered the release: offline, busy, or not checked in yet. At most
	// 200, offline ones first; WaitingTotal counts them all.
	Waiting      []waitingDevice `json:"waiting"`
	WaitingTotal int             `json:"waiting_total"`
}

type waitingDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Installed  string    `json:"installed,omitempty"`
}

const maxWaiting = 200

func (s *Server) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.store.GetDeployment(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "deployment not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.markApproval(d)
	det := deploymentDetail{Deployment: d}
	if !rollout.DeploymentFinal(d.Status) {
		f, err := s.fleetFreeze(ctx, s.now())
		if err != nil {
			s.internalError(w, err)
			return
		}
		det.Frozen = f
	}
	if det.Release, err = s.store.GetRelease(ctx, d.ReleaseID); err != nil {
		s.internalError(w, err)
		return
	}
	if det.Updates, err = s.store.ListDeviceUpdates(ctx, d.ID, ""); err != nil {
		s.internalError(w, err)
		return
	}
	det.Updates = nonNil(det.Updates)
	if d.Status == api.DeploymentRunning || d.Status == api.DeploymentPaused {
		if det.Progression, err = s.progression(ctx, d, det.Release, s.now()); err != nil {
			s.internalError(w, err)
			return
		}
	}
	devs, err := s.store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	byID := make(map[string]*api.Device, len(devs))
	offered := make(map[string]bool, len(det.Updates))
	for _, u := range det.Updates {
		offered[u.DeviceID] = true
	}
	det.DeviceNames, det.Waiting = map[string]string{}, []waitingDevice{}
	for _, dev := range devs {
		byID[dev.ID] = dev
		if offered[dev.ID] {
			det.DeviceNames[dev.ID] = dev.Name
		}
		if rollout.Matches(d.Selector, dev) && rollout.PlatformMatches(det.Release, dev) && dev.GetsUpdates() {
			det.Targeted++
			if !rollout.InStage(d, dev.ID) {
				continue
			}
			det.Eligible++
			if installed := dev.Packages[det.Release.Package]; !offered[dev.ID] && installed != det.Release.Version && !rollout.DeploymentFinal(d.Status) {
				s.decorate(dev)
				det.Waiting = append(det.Waiting, waitingDevice{ID: dev.ID, Name: dev.Name, Status: dev.Status, LastSeenAt: dev.LastSeenAt, Installed: installed})
			}
		}
	}
	slices.SortFunc(det.Waiting, func(a, b waitingDevice) int {
		return cmp.Or(boolRank(a.Status == api.DeviceOnline)-boolRank(b.Status == api.DeviceOnline), strings.Compare(a.Name, b.Name))
	})
	det.WaitingTotal = len(det.Waiting)
	det.Waiting = det.Waiting[:min(len(det.Waiting), maxWaiting)]
	det.Failures = failureGroups(det.Updates, func(id string) *api.Device { return byID[id] }, s.cfg.CustomerLabel)
	if det.Events, err = s.store.ListEvents(ctx, "", d.ID, 5000); err != nil {
		s.internalError(w, err)
		return
	} // Every device's success would crowd out the story of a large rollout
	// (its pauses, resumes and failures): the latest 100 of each are kept.
	kept := map[bool]int{}
	det.Events = slices.DeleteFunc(det.Events, func(e *api.Event) bool {
		ok := e.Type == "update."+api.UpdateSucceeded
		kept[ok]++
		return kept[ok] > 100
	})

	det.Events = nonNil(det.Events)
	writeJSON(w, http.StatusOK, det)
}

// opError is a refused deployment operation.
type opError struct {
	code int
	msg  string
	body any // written instead of msg when set
}

// saveDeployment writes a deployment's new state, if the state machine
// allows going from `from` to it and nobody changed the deployment since
// it was read (store.ErrStale otherwise).
func (s *Server) saveDeployment(ctx context.Context, d *api.Deployment, from string) error {
	if !rollout.CanMove(from, d.Status) {
		return fmt.Errorf("deployment %s: %s → %s is not allowed", d.ID, from, d.Status)
	}
	return s.store.UpdateDeploymentState(ctx, d)
}

// engineSave is saveDeployment for the rollout engine: a deployment an
// operator changed meanwhile is left alone (saved is false, err nil).
func (s *Server) engineSave(ctx context.Context, d *api.Deployment, from string) (saved bool, err error) {
	err = s.saveDeployment(ctx, d, from)
	if errors.Is(err, store.ErrStale) {
		s.log.Info("deployment changed while the engine evaluated it; deciding again next tick", "deployment", d.ID)
		return false, nil
	}
	return err == nil, err
}

func (s *Server) handleDeploymentOp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	op := r.PathValue("op")
	var req api.DeploymentOpRequest
	if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody && !readJSON(w, r, &req) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	perm := api.PermDeploy
	if op == "approve" {
		perm = api.PermApprove
	}
	if !needPermission(w, r, perm, api.RoleOperator, true) {
		return
	}
	if req.Override && op != "advance" {
		writeError(w, http.StatusBadRequest, "override only applies to advance")
		return
	}
	// Another operator or the engine may change the deployment while this
	// runs: then read it again and decide again.
	for attempt := 0; ; attempt++ {
		d, after, oe := s.deploymentOp(ctx, r.PathValue("id"), op, req)
		if oe == nil {
			if after != nil {
				after()
			}
			s.markApproval(d)
			writeJSON(w, http.StatusOK, d)
			return
		}
		if oe.code == -1 && attempt < 5 {
			continue
		}
		switch {
		case oe.code == -1:
			writeError(w, http.StatusConflict, "the deployment kept changing; try again")
		case oe.code == http.StatusInternalServerError:
			s.internalError(w, errors.New(oe.msg))
		case oe.body != nil:
			writeJSON(w, oe.code, oe.body)
		default:
			writeError(w, oe.code, oe.msg)
		}
		return
	}
}

// deploymentOp applies an operation to the deployment as it is now. It
// returns the result and what to log once it is saved; an opError with
// code -1 means the deployment changed meanwhile.
func (s *Server) deploymentOp(ctx context.Context, id, op string, req api.DeploymentOpRequest) (*api.Deployment, func(), *opError) {
	internal := func(err error) (*api.Deployment, func(), *opError) {
		return nil, nil, &opError{code: http.StatusInternalServerError, msg: err.Error()}
	}
	d, err := s.store.GetDeployment(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, &opError{code: http.StatusNotFound, msg: "deployment not found"}
	} else if err != nil {
		return internal(err)
	}
	now := s.now()
	done, err := rollout.CheckOp(d.Status, op)
	switch {
	case errors.Is(err, rollout.ErrUnknownOp):
		return nil, nil, &opError{code: http.StatusNotFound, msg: err.Error()}
	case err != nil:
		return nil, nil, &opError{code: http.StatusConflict, msg: err.Error()}
	case done:
		return d, nil, nil // already done: repeating an operation is safe
	}
	if op == "advance" {
		if f, err := s.fleetFreeze(ctx, now); err != nil {
			return internal(err)
		} else if f != nil {
			return nil, nil, &opError{code: http.StatusConflict, msg: "rollouts are frozen (" + f.Reason + "); lift the freeze first"}
		}
	}
	if op == "advance" && s.needsApproval(d) {
		return nil, nil, &opError{code: http.StatusConflict, msg: "this rollout can't go past its first stage until someone other than " + d.CreatedBy + " approves it"}
	}
	var overridden []api.GateResult
	if op == "advance" && d.StageIndex < len(d.Strategy.Stages)-1 {
		// Advancing by hand skips the soak time, never the evidence: the
		// stage must have verified successes (and meet the strategy's other
		// gates). An admin can override, with a reason, which is logged.
		rel, err := s.store.GetRelease(ctx, d.ReleaseID)
		if err != nil {
			return internal(err)
		}
		c, err := s.deploymentCohort(ctx, d, rel, now)
		if err != nil {
			return internal(err)
		}
		if failed := rollout.FailedGates(rollout.Gates(d, c, 0, true)); len(failed) > 0 {
			switch {
			case !req.Override:
				return nil, nil, &opError{code: http.StatusConflict, body: gateConflict{
					Error: "this stage hasn't shown the release works: " + gateSummary(failed) + "; an admin can override with a reason",
					Gates: failed,
				}}
			case api.RoleRank(principalFrom(ctx).fleetRole()) < api.RoleRank(api.RoleAdmin):
				return nil, nil, &opError{code: http.StatusForbidden, msg: "only an admin can advance past failed rollout gates"}
			case len(req.Reason) < 10:
				return nil, nil, &opError{code: http.StatusBadRequest, msg: "an override needs a reason (at least 10 characters) for the activity log"}
			}
			overridden = failed
		}
	}
	from := d.Status
	var retried int
	switch op {
	case "approve":
		if !s.needsApproval(d) {
			return nil, nil, &opError{code: http.StatusConflict, msg: "this rollout doesn't need approval"}
		}
		approver := principalFrom(ctx).name
		if approver == d.CreatedBy {
			return nil, nil, &opError{code: http.StatusForbidden, msg: "someone other than the person who started this rollout must approve it"}
		}
		d.ApprovedBy, d.ApprovedAt = approver, &now
		if d.Status == api.DeploymentAwaitingApproval {
			d.Status, d.StageStartedAt = api.DeploymentRunning, now
			if d.Strategy.StartAt != nil && d.Strategy.StartAt.After(now) {
				d.Status = api.DeploymentScheduled
			}
		}
		if strings.HasPrefix(d.StatusReason, "waiting for approval") {
			d.StatusReason = ""
		}
	case "pause":
		d.Status, d.StatusReason = api.DeploymentPaused, "paused by admin"
	case "resume":
		// Resuming acknowledges the failures so far; the failure-rate check
		// only counts new ones from here on.
		d.Status, d.StatusReason = api.DeploymentRunning, ""
		d.AcknowledgedFailures = d.Stats.Failed + d.Stats.RolledBack
		d.StageStartedAt = now // restart the soak clock
	case "retry":
		d.AcknowledgedFailures = 0
	case "abort":
		d.Status, d.StatusReason = api.DeploymentAborted, "aborted by admin"
	case "complete":
		d.Status, d.StatusReason = api.DeploymentCompleted, "marked complete by admin"
	case "advance":
		if d.StageIndex >= len(d.Strategy.Stages)-1 {
			return nil, nil, &opError{code: http.StatusConflict, msg: "deployment is already at its final stage"}
		}
		d.StageIndex++
		d.StageStartedAt = now
	}
	d.UpdatedAt = now
	if err := s.saveDeployment(ctx, d, from); errors.Is(err, store.ErrStale) {
		return nil, nil, &opError{code: -1}
	} else if err != nil {
		return internal(err)
	}
	if op == "retry" {
		// After the state is saved, so a refused retry resets nothing.
		n, err := s.store.ResetFailedUpdates(ctx, d.ID)
		if err != nil {
			return internal(err)
		}
		retried = n
	}
	if op == "abort" || op == "complete" {
		// A device that has started finishes and reports how it ended.
		why := "the rollout was stopped before the device started installing it"
		if op == "complete" {
			why = "the rollout was closed before the device started installing it"
		}
		if _, err := s.store.CancelPendingUpdates(ctx, d.ID, why, now); err != nil {
			return internal(err)
		}
		s.stageCutoffs.Delete(d.ID)
	}
	saved := *d
	after := func() {
		switch op {
		case "approve":
			s.event(ctx, "deployment.approved", "", saved.ID, fmt.Sprintf("deployment %q (started by %s) approved by %s", saved.Name, saved.CreatedBy, saved.ApprovedBy))
		case "advance":
			if overridden != nil {
				s.event(ctx, "deployment.override", "", saved.ID, fmt.Sprintf("deployment %q advanced to %d%% past failed gates (%s); reason: %s",
					saved.Name, saved.CurrentPercent(), gateSummary(overridden), req.Reason))
			} else {
				s.event(ctx, "deployment.advance", "", saved.ID, fmt.Sprintf("deployment %q advanced to %d%% by admin", saved.Name, saved.CurrentPercent()))
			}
		case "retry":
			s.event(ctx, "deployment.retry", "", saved.ID, fmt.Sprintf("deployment %q: %d failed device(s) will be retried", saved.Name, retried))
		default:
			s.event(ctx, "deployment."+op, "", saved.ID, fmt.Sprintf("deployment %q: %s by admin", saved.Name, op))
		}
	}
	if d, err = s.store.GetDeployment(ctx, d.ID); err != nil {
		return internal(err)
	}
	return d, after, nil
}

// gateConflict is the 409 body of an advance refused by its gates.
type gateConflict struct {
	Error string           `json:"error"`
	Gates []api.GateResult `json:"gates"`
}

func gateSummary(g []api.GateResult) string {
	parts := make([]string, len(g))
	for i, x := range g {
		parts[i] = x.Gate + ": " + x.Detail
	}
	return strings.Join(parts, "; ")
}

const blockedPrefix = "blocked: "

// finishedItself reports whether a deployment that completes itself is done:
// at its last stage, with every device in it finished or already current.
func finishedItself(d *api.Deployment, c api.CohortStats) bool {
	return d.Strategy.CompleteWhenFinished && d.Status == api.DeploymentRunning &&
		d.StageIndex >= len(d.Strategy.Stages)-1 && c.Size > 0 &&
		c.Finished()+c.AlreadyCurrent+c.Excluded+c.Cancelled == c.Size
}

func (s *Server) evaluateDeployment(ctx context.Context, d *api.Deployment, now time.Time) error {
	rel, err := s.store.GetRelease(ctx, d.ReleaseID)
	if err != nil {
		return err
	}
	c, err := s.deploymentCohort(ctx, d, rel, now)
	if err != nil {
		return err
	}
	ev := rollout.Evaluate(d, int64(now.Sub(d.StageStartedAt).Seconds()), c)
	frozen, err := s.fleetFreeze(ctx, now)
	if err != nil {
		return err
	}
	from := d.Status
	// save writes the change unless an operator changed the deployment
	// since it was read; then the next tick decides again.
	save := func() (bool, error) { return s.engineSave(ctx, d, from) }
	switch {
	case finishedItself(d, c):
		d.Status, d.UpdatedAt = api.DeploymentCompleted, now
		d.StatusReason = fmt.Sprintf("finished: %d verified, %d already current, %d failed or rolled back", c.Verified, c.AlreadyCurrent, c.Failed+c.RolledBack)
		if saved, err := save(); !saved {
			return err
		}
		s.event(ctx, "deployment.completed", "", d.ID, fmt.Sprintf("deployment %q completed by itself (%s)", d.Name, d.StatusReason))
	case ev.Pause:
		d.Status, d.StatusReason, d.UpdatedAt = api.DeploymentPaused, ev.Reason, now
		if saved, err := save(); !saved {
			return err
		}
		s.log.Warn("deployment auto-paused", "deployment", d.ID, "reason", ev.Reason)
		s.event(ctx, "deployment.paused", "", d.ID, fmt.Sprintf("deployment %q auto-paused: %s", d.Name, ev.Reason))
	case ev.Blocked != "":
		// Soak time is up but the stage hasn't shown the release works.
		reason := blockedPrefix + ev.Blocked
		if d.StatusReason != reason {
			was := d.StatusReason
			d.StatusReason, d.UpdatedAt = reason, now
			if saved, err := save(); !saved {
				return err
			}
			if !strings.HasPrefix(was, blockedPrefix) {
				s.event(ctx, "deployment.blocked", "", d.ID, fmt.Sprintf("deployment %q is held at %d%%: %s", d.Name, d.CurrentPercent(), ev.Blocked))
			}
		}
	case !ev.Advance && strings.HasPrefix(d.StatusReason, blockedPrefix):
		d.StatusReason, d.UpdatedAt = "", now
		if saved, err := save(); !saved {
			return err
		}
	case ev.Advance && !rollout.WindowOpen(d.Strategy, now):
		// Soak time is up but the rollout window is closed: advance when it opens.
	case ev.Advance && frozen != nil:
		// The fleet is frozen: advance once it is lifted.
	case ev.Advance && s.needsApproval(d):
		reason := fmt.Sprintf("waiting for approval to go past %d%% (someone other than %s)", d.CurrentPercent(), d.CreatedBy)
		if d.StatusReason != reason {
			d.StatusReason, d.UpdatedAt = reason, now
			if saved, err := save(); !saved {
				return err
			}
			s.event(ctx, "deployment.waiting", "", d.ID, fmt.Sprintf("deployment %q finished its canary and is waiting for approval", d.Name))
		}
	case ev.Advance:
		d.StageIndex++
		d.StageStartedAt, d.UpdatedAt = now, now
		if strings.HasPrefix(d.StatusReason, blockedPrefix) {
			d.StatusReason = ""
		}
		if saved, err := save(); !saved {
			return err
		}
		s.event(ctx, "deployment.advanced", "", d.ID, fmt.Sprintf("deployment %q advanced to %d%%", d.Name, d.CurrentPercent()))
	}
	return nil
}
