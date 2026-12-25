package agent

import (
	"context"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Self-healing: when a health check fails, apply the server's fix for it
// right away, check again, and report what happened. A fix that works
// means the server never sees the failure, so no alert fires.

// selfHealState is the self-healing part of the health runner. Guarded by
// healthRunner.mu.
type selfHealState struct {
	fixes    []api.SelfHealingFix
	attempts map[string][]time.Time // rule + check -> recent attempts
	skipped  map[string]time.Time   // when "attempts used up" was last reported
	reports  []api.SelfHealingReport
	// settle is how long to wait after a fix before checking again.
	settle time.Duration
	// apply runs a fix (overridable for tests).
	apply func(ctx context.Context, act api.SelfHealingAct) (string, error)
}

const maxPendingReports = 100

var serviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\- ]{0,127}$`)

// setSelfHealing replaces the fixes (from the server's check-in answer).
func (h *healthRunner) setSelfHealing(fixes []api.SelfHealingFix) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.heal.fixes = fixes
}

// takeReports hands the pending reports to a check-in; putBack returns
// them if the check-in failed.
func (h *healthRunner) takeReports() []api.SelfHealingReport {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.heal.reports
	h.heal.reports = nil
	return r
}

func (h *healthRunner) putBack(r []api.SelfHealingReport) {
	if len(r) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.heal.reports = append(r, h.heal.reports...)
	if n := len(h.heal.reports); n > maxPendingReports {
		h.heal.reports = h.heal.reports[n-maxPendingReports:]
	}
}

func checkMatches(pattern, name string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, p)
	}
	return pattern == name
}

func failing(status, min string) bool {
	return status != api.HealthUnknown && api.HealthRank(status) >= api.HealthRank(min)
}

// selfHeal looks at the fresh results of the jobs just run and applies
// fixes to failing checks, re-running a job after fixing it and replacing
// its fresh results.
func (h *healthRunner) selfHeal(ctx context.Context, jobs map[string]func(context.Context) []api.CheckResult, fresh map[string][]api.CheckResult) {
	type todo struct {
		key, check string
		fix        api.SelfHealingFix
	}
	now := h.now()
	h.mu.Lock()
	var work []todo
	for key := range jobs {
		for _, r := range fresh[key] {
			for _, f := range h.heal.fixes {
				if !checkMatches(f.Check, r.Name) || !failing(r.Status, f.MinStatus) {
					continue
				}
				id := f.Rule + "\x00" + r.Name
				recent := h.heal.attempts[id][:0:0]
				for _, t := range h.heal.attempts[id] {
					if now.Sub(t) < 24*time.Hour {
						recent = append(recent, t)
					}
				}
				h.heal.attempts[id] = recent
				switch {
				case len(recent) > 0 && now.Sub(recent[len(recent)-1]) < time.Duration(f.CooldownMinutes)*time.Minute:
					annotate(fresh[key], r.Name, fmt.Sprintf("self-healing: %s tried %s ago; waiting before trying again",
						describeFix(f.Fix), now.Sub(recent[len(recent)-1]).Round(time.Minute)))
				case len(recent) >= f.MaxAttempts:
					annotate(fresh[key], r.Name, fmt.Sprintf("self-healing: tried %d times in 24 hours", len(recent)))
					if last, ok := h.heal.skipped[id]; !ok || now.Sub(last) >= 24*time.Hour {
						h.heal.skipped[id] = now
						h.report(api.SelfHealingReport{Rule: f.Rule, Check: r.Name, At: now.UTC(), Result: "skipped",
							Message: fmt.Sprintf("tried %d times in 24 hours; not trying again until then", len(recent))})
					}
				case f.Fix.Type == api.FixCommand && !h.allowCommands:
					if last, ok := h.heal.skipped[id]; !ok || now.Sub(last) >= 24*time.Hour {
						h.heal.skipped[id] = now
						h.report(api.SelfHealingReport{Rule: f.Rule, Check: r.Name, At: now.UTC(), Result: "skipped",
							Message: "command fixes are disabled on this device (they need allow_exec: true in the agent config)"})
					}
				default:
					h.heal.attempts[id] = append(recent, now)
					work = append(work, todo{key, r.Name, f})
				}
				break // one rule per check
			}
		}
	}
	h.mu.Unlock()

	for _, w := range work {
		out, err := h.heal.apply(ctx, w.fix.Fix)
		what := describeFix(w.fix.Fix)
		if err != nil {
			h.mu.Lock()
			h.report(api.SelfHealingReport{Rule: w.fix.Rule, Check: w.check, At: h.now().UTC(), Result: "failed",
				Message: what + " failed: " + truncateStr(strings.TrimSpace(out+" "+err.Error()), 300)})
			h.mu.Unlock()
			annotate(fresh[w.key], w.check, what+" didn't run")
			continue
		}
		if h.heal.settle > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(h.heal.settle):
			}
		}
		res := jobs[w.key](ctx)
		ts := h.now().UTC()
		fixed := true
		for i := range res {
			if res[i].CheckedAt.IsZero() {
				res[i].CheckedAt = ts
			}
			if res[i].Name == w.check && failing(res[i].Status, w.fix.MinStatus) {
				fixed = false
			}
		}
		fresh[w.key] = res
		if !fixed {
			annotate(res, w.check, "self-healing: "+what+" didn't help")
		}
		h.mu.Lock()
		if fixed {
			h.report(api.SelfHealingReport{Rule: w.fix.Rule, Check: w.check, At: ts, Result: "fixed", Message: what})
		} else {
			h.report(api.SelfHealingReport{Rule: w.fix.Rule, Check: w.check, At: ts, Result: "failed", Message: what + " didn't help"})
		}
		h.mu.Unlock()
	}
}

// report queues a report. h.mu is held.
func (h *healthRunner) report(r api.SelfHealingReport) {
	h.heal.reports = append(h.heal.reports, r)
	if n := len(h.heal.reports); n > maxPendingReports {
		h.heal.reports = h.heal.reports[n-maxPendingReports:]
	}
}

// annotate adds a note to a check's message, so the alert says what was
// tried.
func annotate(results []api.CheckResult, check, note string) {
	for i := range results {
		if r := &results[i]; r.Name == check {
			if r.Message != "" {
				r.Message += " — "
			}
			r.Message += note
		}
	}
}

func describeFix(a api.SelfHealingAct) string {
	if a.Type == api.FixRestartService {
		return "restart " + a.Service
	}
	return "run `" + strings.Join(a.Command, " ") + "`"
}

// applyFix runs a fix on this device.
func applyFix(ctx context.Context, a api.SelfHealingAct) (string, error) {
	var argv []string
	switch a.Type {
	case api.FixRestartService:
		if !serviceName.MatchString(a.Service) {
			return "", fmt.Errorf("refusing service name %q", a.Service)
		}
		switch runtime.GOOS {
		case "windows":
			argv = []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Restart-Service -Name '" + a.Service + "' -Force"}
		case "darwin":
			argv = []string{"launchctl", "kickstart", "-k", "system/" + a.Service}
		default:
			argv = []string{"systemctl", "restart", a.Service}
		}
	case api.FixCommand:
		argv = a.Command
	default:
		return "", fmt.Errorf("unknown fix %q", a.Type)
	}
	return runFix(ctx, argv, (*localOps)(nil).exec)
}

func runFix(ctx context.Context, argv []string, command commandRunner) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, code, err := command(cctx, argv)
	if err == nil && code != 0 {
		err = fmt.Errorf("exit code %d", code)
	}
	return out, err
}
