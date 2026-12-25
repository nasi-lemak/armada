package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
)

// Self-healing: rules the server sends to devices, which fix a failing
// health check as soon as it fails (L0 support). The agent checks again
// afterwards; only if the check still fails does it report it, and alerts
// fire as usual. Attempts are reported and recorded in the activity log.

// unitName is a service name a restart may use: systemd units, launchd
// labels and Windows service names, without shell or path tricks.
var unitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\- ]{0,127}$`)

func validateSelfHealing(r *api.SelfHealingRule) error {
	r.Name, r.Check = strings.TrimSpace(r.Name), strings.TrimSpace(r.Check)
	switch {
	case r.Name == "" || len(r.Name) > 100:
		return errors.New("give the rule a name (up to 100 characters)")
	case r.Check == "" || len(r.Check) > 200:
		return errors.New("check is the name of the check to fix, as the device shows it, e.g. \"service myapp\" (a trailing * matches a prefix)")
	}
	switch r.MinStatus {
	case "":
		r.MinStatus = api.HealthCritical
	case api.HealthWarning, api.HealthCritical:
	default:
		return errors.New("min_status is warning or critical")
	}
	switch r.Fix.Type {
	case api.FixRestartService:
		r.Fix.Service, r.Fix.Command = strings.TrimSpace(r.Fix.Service), nil
		if !unitName.MatchString(r.Fix.Service) {
			return errors.New("fix.service must be a service name (letters, digits and @._:- )")
		}
	case api.FixCommand:
		r.Fix.Service = ""
		if len(r.Fix.Command) == 0 || strings.TrimSpace(r.Fix.Command[0]) == "" {
			return errors.New("fix.command is the command and its arguments; it runs only on devices with allow_exec")
		}
	default:
		return errors.New("fix.type is restart-service or command")
	}
	if r.MaxAttempts == 0 {
		r.MaxAttempts = 3
	}
	if r.CooldownMinutes == 0 {
		r.CooldownMinutes = 10
	}
	if r.MaxAttempts < 1 || r.MaxAttempts > 24 || r.CooldownMinutes < 1 || r.CooldownMinutes > 24*60 {
		return errors.New("max_attempts is 1-24 a day and cooldown_minutes 1-1440")
	}
	return validLabels(r.Selector.Labels)
}

// selfHealingFor returns the enabled rules that apply to the device.
func (s *Server) selfHealingFor(ctx context.Context, dev *api.Device) ([]api.SelfHealingFix, error) {
	rules, err := s.store.ListSelfHealingRules(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.SelfHealingFix
	for _, r := range rules {
		if r.Enabled && rollout.Matches(r.Selector, dev) {
			out = append(out, api.SelfHealingFix{Rule: r.Name, Check: r.Check, MinStatus: r.MinStatus, Fix: r.Fix,
				MaxAttempts: r.MaxAttempts, CooldownMinutes: r.CooldownMinutes})
		}
	}
	return out, nil
}

// recordSelfHealing logs what the agent reports it did.
func (s *Server) recordSelfHealing(ctx context.Context, dev *api.Device, reports []api.SelfHealingReport) {
	if len(reports) > 50 {
		reports = reports[:50]
	}
	for _, r := range reports {
		switch r.Result {
		case "fixed", "failed", "skipped":
		default:
			continue
		}
		verb := map[string]string{"fixed": "self-healing fixed", "failed": "self-healing didn't fix", "skipped": "self-healing skipped"}[r.Result]
		msg := fmt.Sprintf("%s: %s %q (rule %q)", dev.Name, verb, truncate(r.Check, 200), truncate(r.Rule, 100))
		if r.Message != "" {
			msg += ": " + truncate(r.Message, 300)
		}
		s.event(ctx, "self_healing."+r.Result, dev.ID, "", msg)
	}
}

// ---- admin API ----

func (s *Server) handleListSelfHealing(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListSelfHealingRules(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(rules))
}

func (s *Server) handleSaveSelfHealing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req api.SelfHealingRule
	if !readJSON(w, r, &req) {
		return
	}
	if !s.groupExists(w, r, req.Selector) {
		return
	}
	if err := validateSelfHealing(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A command fix runs code on every matching device when a check fails.
	if req.Fix.Type == api.FixCommand {
		if !needPermission(w, r, api.PermExec, api.RoleOperator, true) || !s.requireStepUp(w, r, "set up a command fix") {
			return
		}
	} else if !needPermission(w, r, api.PermActions, api.RoleOperator, true) {
		return
	}
	now := s.now()
	req.UpdatedAt = now
	created := false
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetSelfHealingRule(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		req.ID, req.CreatedAt, req.CreatedBy = old.ID, old.CreatedAt, old.CreatedBy
	} else {
		req.ID, req.CreatedAt, req.CreatedBy, created = newID("heal"), now, principalFrom(ctx).name, true
	}
	if err := s.store.PutSelfHealingRule(ctx, &req); err != nil {
		s.internalError(w, err)
		return
	}
	what := fmt.Sprintf("restart %s", req.Fix.Service)
	if req.Fix.Type == api.FixCommand {
		what = "run `" + truncate(strings.Join(req.Fix.Command, " "), 80) + "`"
	}
	verb, code := "changed", http.StatusOK
	if created {
		verb, code = "added", http.StatusCreated
	}
	s.logEvent(ctx, "self_healing_rule."+verb, "", "", fmt.Sprintf("self-healing rule %q %s: when %q is %s, %s (devices: %s)",
		req.Name, verb, req.Check, req.MinStatus, what, describeSelector(req.Selector)))
	writeJSON(w, code, req)
}

func (s *Server) handleDeleteSelfHealing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rule, err := s.store.GetSelfHealingRule(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.store.DeleteSelfHealingRule(ctx, rule.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "self_healing_rule.deleted", "", "", fmt.Sprintf("self-healing rule %q deleted", rule.Name))
	w.WriteHeader(http.StatusNoContent)
}
