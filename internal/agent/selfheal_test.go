package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

type fakeService struct {
	status  string // what the check reports
	fixes   int    // fixes applied
	fixWith string // status after a fix
	failFix bool   // the fix itself errors
}

func healRunner(t *testing.T, svc *fakeService, fixes ...api.SelfHealingFix) (*healthRunner, *time.Time) {
	t.Helper()
	h := newHealthRunner(HealthConfig{Disabled: true})
	clock := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return clock }
	h.builtins = []builtinCheck{{name: "service myapp", interval: time.Second, run: func(context.Context, *HealthConfig) []api.CheckResult {
		return []api.CheckResult{{Name: "service myapp", Kind: "service", Status: svc.status, Message: "inactive"}}
	}}}
	h.heal.settle = 0
	h.heal.apply = func(ctx context.Context, a api.SelfHealingAct) (string, error) {
		svc.fixes++
		if svc.failFix {
			return "unit not found", errors.New("exit code 5")
		}
		svc.status = svc.fixWith
		return "", nil
	}
	h.setSelfHealing(fixes)
	return h, &clock
}

var restartFix = api.SelfHealingFix{Rule: "restart myapp", Check: "service *", MinStatus: api.HealthCritical,
	Fix: api.SelfHealingAct{Type: api.FixRestartService, Service: "myapp.service"}, MaxAttempts: 2, CooldownMinutes: 10}

func results(h *healthRunner) []api.CheckResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.results["service myapp"]
}

func TestSelfHealingFixes(t *testing.T) {
	svc := &fakeService{status: api.HealthCritical, fixWith: api.HealthOK}
	h, _ := healRunner(t, svc, restartFix)
	// While the fix runs, a check-in must not see the failure.
	apply := h.heal.apply
	h.heal.apply = func(ctx context.Context, a api.SelfHealingAct) (string, error) {
		for _, r := range results(h) {
			if r.Status == api.HealthCritical {
				t.Error("a check-in during the fix would report the failure")
			}
		}
		return apply(ctx, a)
	}
	h.runDue(t.Context())
	if svc.fixes != 1 || results(h)[0].Status != api.HealthOK {
		t.Fatalf("fixes %d, result %+v", svc.fixes, results(h))
	}
	reps := h.takeReports()
	if len(reps) != 1 || reps[0].Result != "fixed" || reps[0].Check != "service myapp" || reps[0].Message != "restart myapp.service" {
		t.Fatalf("reports %+v", reps)
	}
}

func TestSelfHealingThatDoesntHelp(t *testing.T) {
	svc := &fakeService{status: api.HealthCritical, fixWith: api.HealthCritical}
	h, clock := healRunner(t, svc, restartFix)
	h.runDue(t.Context())
	r := results(h)[0]
	if r.Status != api.HealthCritical || !strings.Contains(r.Message, "self-healing: restart myapp.service didn't help") {
		t.Fatalf("result %+v", r)
	}
	if reps := h.takeReports(); len(reps) != 1 || reps[0].Result != "failed" {
		t.Fatalf("reports %+v", reps)
	}
	// Within the cooldown: no new attempt, and the check says why.
	*clock = clock.Add(5 * time.Minute)
	h.runDue(t.Context())
	if svc.fixes != 1 {
		t.Fatalf("tried again during the cooldown: %d", svc.fixes)
	}
	if m := results(h)[0].Message; !strings.Contains(m, "tried 5m0s ago; waiting") {
		t.Errorf("cooldown message %q", m)
	}
	// After it: the second and last attempt today.
	*clock = clock.Add(10 * time.Minute)
	h.runDue(t.Context())
	*clock = clock.Add(11 * time.Minute)
	h.runDue(t.Context())
	*clock = clock.Add(11 * time.Minute)
	h.runDue(t.Context())
	if svc.fixes != 2 {
		t.Fatalf("attempts %d, want 2 (the daily limit)", svc.fixes)
	}
	reps := h.takeReports()
	skipped := 0
	for _, r := range reps {
		if r.Result == "skipped" {
			skipped++
		}
	}
	if skipped != 1 {
		t.Errorf("skipped reported %d times, want once: %+v", skipped, reps)
	}
	// A day later it may try again.
	*clock = clock.Add(25 * time.Hour)
	h.runDue(t.Context())
	if svc.fixes != 3 {
		t.Errorf("attempts after a day %d, want 3", svc.fixes)
	}
}

func TestSelfHealingFixErrors(t *testing.T) {
	svc := &fakeService{status: api.HealthCritical, failFix: true}
	h, _ := healRunner(t, svc, restartFix)
	h.runDue(t.Context())
	reps := h.takeReports()
	if len(reps) != 1 || reps[0].Result != "failed" || !strings.Contains(reps[0].Message, "unit not found") {
		t.Fatalf("reports %+v", reps)
	}
	if !strings.Contains(results(h)[0].Message, "didn't run") {
		t.Errorf("message %q", results(h)[0].Message)
	}
}

func TestSelfHealingRespectsSeverityAndAllowExec(t *testing.T) {
	svc := &fakeService{status: api.HealthWarning, fixWith: api.HealthOK}
	h, _ := healRunner(t, svc, restartFix) // critical only
	h.runDue(t.Context())
	if svc.fixes != 0 || len(h.takeReports()) != 0 {
		t.Fatal("fixed a warning with a critical-only rule")
	}
	svc.status = api.HealthCritical
	cmd := api.SelfHealingFix{Rule: "clean up", Check: "service myapp", MinStatus: api.HealthWarning,
		Fix: api.SelfHealingAct{Type: api.FixCommand, Command: []string{"/usr/local/bin/cleanup"}}, MaxAttempts: 3, CooldownMinutes: 10}
	h2, _ := healRunner(t, svc, cmd)
	h2.runDue(t.Context())
	reps := h2.takeReports()
	if svc.fixes != 0 || len(reps) != 1 || reps[0].Result != "skipped" || !strings.Contains(reps[0].Message, "allow_exec") {
		t.Fatalf("command fix without allow_exec: fixes %d, reports %+v", svc.fixes, reps)
	}
	h3, _ := healRunner(t, svc, cmd)
	h3.allowCommands = true
	h3.runDue(t.Context())
	if svc.fixes != 1 {
		t.Errorf("command fix with allow_exec: %d", svc.fixes)
	}
}

func TestSelfHealingReportsSurviveAFailedCheckIn(t *testing.T) {
	svc := &fakeService{status: api.HealthCritical, fixWith: api.HealthOK}
	h, _ := healRunner(t, svc, restartFix)
	h.runDue(t.Context())
	reps := h.takeReports()
	h.putBack(reps)
	if again := h.takeReports(); len(again) != 1 {
		t.Fatalf("reports after put back: %+v", again)
	}
}

func TestApplyFixRefusesOddServiceNames(t *testing.T) {
	for _, bad := range []string{"x; rm -rf /", "../etc", "-flag", "a'b"} {
		if _, err := applyFix(t.Context(), api.SelfHealingAct{Type: api.FixRestartService, Service: bad}); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("service %q: %v", bad, err)
		}
	}
}
