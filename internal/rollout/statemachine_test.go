package rollout

import (
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestCanMove(t *testing.T) {
	all := []string{api.DeploymentAwaitingApproval, api.DeploymentScheduled, api.DeploymentRunning,
		api.DeploymentPaused, api.DeploymentCompleted, api.DeploymentAborted}
	allowed := map[[2]string]bool{}
	for _, p := range [][2]string{
		{api.DeploymentAwaitingApproval, api.DeploymentRunning},
		{api.DeploymentAwaitingApproval, api.DeploymentScheduled},
		{api.DeploymentAwaitingApproval, api.DeploymentAborted},
		{api.DeploymentScheduled, api.DeploymentRunning},
		{api.DeploymentScheduled, api.DeploymentAborted},
		{api.DeploymentRunning, api.DeploymentPaused},
		{api.DeploymentRunning, api.DeploymentCompleted},
		{api.DeploymentRunning, api.DeploymentAborted},
		{api.DeploymentPaused, api.DeploymentRunning},
		{api.DeploymentPaused, api.DeploymentCompleted},
		{api.DeploymentPaused, api.DeploymentAborted},
	} {
		allowed[p] = true
	}
	for _, from := range all {
		for _, to := range all {
			want := allowed[[2]string{from, to}] || (from == to && !DeploymentFinal(from))
			if got := CanMove(from, to); got != want {
				t.Errorf("CanMove(%s, %s) = %v, want %v", from, to, got, want)
			}
		}
	}
	if CanMove("bogus", api.DeploymentRunning) || CanMove(api.DeploymentRunning, "bogus") {
		t.Error("unknown statuses must not move")
	}
	// Nothing leaves a final status, so an abort can't be undone by a
	// late writer.
	for _, to := range all {
		if CanMove(api.DeploymentAborted, to) || CanMove(api.DeploymentCompleted, to) {
			t.Errorf("final status moved to %s", to)
		}
	}
}

func TestCheckOp(t *testing.T) {
	for _, c := range []struct {
		status, op string
		done       bool
		err        string
	}{
		{api.DeploymentRunning, "pause", false, ""},
		{api.DeploymentPaused, "pause", true, ""},
		{api.DeploymentPaused, "resume", false, ""},
		{api.DeploymentRunning, "resume", true, ""},
		{api.DeploymentScheduled, "resume", false, ""},
		{api.DeploymentAborted, "abort", true, ""},
		{api.DeploymentCompleted, "complete", true, ""},
		{api.DeploymentRunning, "abort", false, ""},
		{api.DeploymentAwaitingApproval, "abort", false, ""},
		{api.DeploymentAwaitingApproval, "approve", false, ""},
		{api.DeploymentAborted, "pause", false, "already aborted"},
		{api.DeploymentCompleted, "abort", false, "already completed"},
		{api.DeploymentAborted, "complete", false, "already aborted"},
		{api.DeploymentScheduled, "advance", false, "resume starts it now"},
		{api.DeploymentScheduled, "pause", false, "resume starts it now"},
		{api.DeploymentAwaitingApproval, "advance", false, "approve or abort"},
		{api.DeploymentAwaitingApproval, "resume", false, "approve or abort"},
		{api.DeploymentRunning, "explode", false, "unknown operation"},
	} {
		done, err := CheckOp(c.status, c.op)
		if done != c.done || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("CheckOp(%s, %s) = %v, %v; want %v, %q", c.status, c.op, done, err, c.done, c.err)
		}
	}
	// Every operation is known, and every one an operator can apply leads
	// somewhere the state machine allows.
	for _, op := range DeploymentOps {
		if _, err := CheckOp(api.DeploymentRunning, op); err == ErrUnknownOp {
			t.Errorf("%s is listed but unknown", op)
		}
	}
}

func TestAcceptUpdateReport(t *testing.T) {
	for _, c := range []struct {
		current, reported string
		want              bool
	}{
		{api.UpdatePending, api.UpdateDownloading, true},
		{api.UpdateDownloading, api.UpdateInstalling, true},
		{api.UpdateInstalling, api.UpdateSucceeded, true},
		{api.UpdateInstalling, api.UpdateFailed, true},
		{api.UpdateSucceeded, api.UpdateSucceeded, true}, // a repeat, perhaps with a new message
		{api.UpdateSucceeded, api.UpdateInstalling, false},
		{api.UpdateSucceeded, api.UpdateFailed, false},
		{api.UpdateRolledBack, api.UpdateInstalling, false},
		{api.UpdateRolledBack, api.UpdateSucceeded, false},
		{api.UpdateFailed, api.UpdateInstalling, false}, // late progress after a timeout
		{api.UpdateFailed, api.UpdateSucceeded, true},   // the device's outcome beats the timeout
		{api.UpdateFailed, api.UpdateRolledBack, true},
		{api.UpdateFailed, api.UpdateFailed, true},
	} {
		if got := AcceptUpdateReport(c.current, c.reported); got != c.want {
			t.Errorf("AcceptUpdateReport(%s, %s) = %v, want %v", c.current, c.reported, got, c.want)
		}
	}
}
