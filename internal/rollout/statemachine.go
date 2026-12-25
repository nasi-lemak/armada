package rollout

import (
	"fmt"
	"slices"

	"github.com/nasi-lemak/armada/internal/api"
)

// The deployment state machine. Every change of a deployment's status, by
// an operator or by the engine, must be one of these.
//
//	awaiting_approval ──approve──▶ running | scheduled
//	scheduled ──start time / resume──▶ running
//	running ⇄ paused (pause, resume; the engine pauses on failures)
//	running | paused ──complete──▶ completed
//	any but completed ──abort──▶ aborted
//
// completed and aborted are final.
var transitions = map[string][]string{
	api.DeploymentAwaitingApproval: {api.DeploymentRunning, api.DeploymentScheduled, api.DeploymentAborted},
	api.DeploymentScheduled:        {api.DeploymentRunning, api.DeploymentAborted},
	api.DeploymentRunning:          {api.DeploymentPaused, api.DeploymentCompleted, api.DeploymentAborted},
	api.DeploymentPaused:           {api.DeploymentRunning, api.DeploymentCompleted, api.DeploymentAborted},
	api.DeploymentCompleted:        nil,
	api.DeploymentAborted:          nil,
}

// DeploymentFinal reports whether a deployment can no longer change.
func DeploymentFinal(status string) bool {
	return status == api.DeploymentCompleted || status == api.DeploymentAborted
}

// CanMove reports whether a deployment may go from one status to another.
// Staying in a status (a new stage, reason or approval) is allowed unless
// the status is final.
func CanMove(from, to string) bool {
	next, known := transitions[from]
	if !known {
		return false
	}
	if from == to {
		return !DeploymentFinal(from)
	}
	return slices.Contains(next, to)
}

// opStatuses: which statuses each operation applies to, and those where it
// is already done (repeating it succeeds and changes nothing, so a client
// can safely retry).
var opStatuses = map[string]struct{ applies, done []string }{
	"approve":  {applies: []string{api.DeploymentAwaitingApproval, api.DeploymentScheduled, api.DeploymentRunning, api.DeploymentPaused}},
	"pause":    {applies: []string{api.DeploymentRunning}, done: []string{api.DeploymentPaused}},
	"resume":   {applies: []string{api.DeploymentPaused, api.DeploymentScheduled}, done: []string{api.DeploymentRunning}},
	"advance":  {applies: []string{api.DeploymentRunning, api.DeploymentPaused}},
	"retry":    {applies: []string{api.DeploymentRunning, api.DeploymentPaused}},
	"complete": {applies: []string{api.DeploymentRunning, api.DeploymentPaused}, done: []string{api.DeploymentCompleted}},
	"abort": {applies: []string{api.DeploymentAwaitingApproval, api.DeploymentScheduled, api.DeploymentRunning, api.DeploymentPaused},
		done: []string{api.DeploymentAborted}},
}

// DeploymentOps lists the operations, for messages.
var DeploymentOps = []string{"approve", "pause", "resume", "advance", "retry", "complete", "abort"}

// ErrUnknownOp is returned by CheckOp for an operation that doesn't exist.
var ErrUnknownOp = fmt.Errorf("unknown operation; use approve, pause, resume, advance, retry, complete or abort")

// CheckOp says whether an operation can be applied to a deployment in a
// status: done means it already has been (nothing to do); an error explains
// why it can't.
func CheckOp(status, op string) (done bool, err error) {
	o, ok := opStatuses[op]
	if !ok {
		return false, ErrUnknownOp
	}
	if slices.Contains(o.done, status) {
		return true, nil
	}
	if slices.Contains(o.applies, status) {
		return false, nil
	}
	switch status {
	case api.DeploymentCompleted, api.DeploymentAborted:
		return false, fmt.Errorf("deployment is already %s", status)
	case api.DeploymentScheduled:
		return false, fmt.Errorf("deployment is scheduled; resume starts it now, abort cancels it")
	case api.DeploymentAwaitingApproval:
		return false, fmt.Errorf("deployment is waiting for approval; approve or abort it")
	}
	return false, fmt.Errorf("can't %s a deployment that is %s", op, status)
}

// AcceptUpdateReport decides whether a device's report may change the
// recorded status of its update. Reports can arrive late or twice (retries,
// an outbox flushed after a restart), so:
//
//   - progress (downloading, installing) never replaces a final status;
//   - succeeded and rolled_back are final: the device said how it ended;
//   - failed can still become succeeded or rolled_back: the server fails
//     updates that take too long, and the device's own outcome is better
//     evidence than the timeout.
//
// A retried update starts again from pending (the server resets it).
func AcceptUpdateReport(current, reported string) bool {
	if current == reported {
		return true // same status, perhaps a new message
	}
	switch current {
	case api.UpdateSucceeded, api.UpdateRolledBack:
		return false
	case api.UpdateFailed:
		return reported == api.UpdateSucceeded || reported == api.UpdateRolledBack
	}
	return true
}
