package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The action journal makes remote actions run at most once and their
// results survive restarts. Each action the server hands out is recorded
// (state_dir/actions/<id>.json) before the agent acknowledges it, its start
// before it runs, and its result before the result is sent. So:
//
//   - a check-in response that is lost isn't acknowledged, and the server
//     hands the action out again;
//   - an action handed out twice runs once;
//   - a result that can't be delivered is sent again at later check-ins;
//   - an action interrupted by a restart, crash or power loss is run again
//     only if that is harmless (logs, network check, screenshot); others
//     are reported "unknown" rather than risk running twice.

// idempotentActions may run again after an interruption.
var idempotentActions = map[string]bool{
	api.ActionLogs: true, api.ActionNetCheck: true, api.ActionScreenshot: true,
}

// reportedActionKeep is how long a delivered result's entry is kept, to
// recognise a late repeat of the action.
const reportedActionKeep = 24 * time.Hour

type actionEntry struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Args       []string          `json:"args,omitempty"` // to run it again after an interruption
	ReceivedAt time.Time         `json:"received_at"`
	StartedAt  *time.Time        `json:"started_at,omitempty"`
	Result     *api.ActionResult `json:"result,omitempty"`
	ReportedAt *time.Time        `json:"reported_at,omitempty"`
}

type actionJournal struct {
	dir     string
	mu      sync.Mutex
	running map[string]bool // in this process
	write   func(path string, b []byte) error
}

func newActionJournal(stateDir string) *actionJournal {
	return &actionJournal{dir: filepath.Join(stateDir, "actions"), running: map[string]bool{}, write: writeFileDurable}
}

func (j *actionJournal) path(id string) string { return filepath.Join(j.dir, safeFileName(id)+".json") }

// get returns the entry for an action, os.ErrNotExist if there is none.
func (j *actionJournal) get(id string) (*actionEntry, error) {
	b, err := os.ReadFile(j.path(id))
	if err != nil {
		return nil, err
	}
	var e actionEntry
	if err := json.Unmarshal(b, &e); err != nil || e.ID != id {
		return nil, errors.New("damaged action journal entry")
	}
	return &e, nil
}

func (j *actionJournal) put(e *actionEntry) error {
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return j.write(j.path(e.ID), b)
}

// list returns every readable entry.
func (j *actionJournal) list() []*actionEntry {
	des, err := os.ReadDir(j.dir)
	if err != nil {
		return nil
	}
	var out []*actionEntry
	for _, de := range des {
		name := de.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(j.dir, name))
		if err != nil {
			continue
		}
		var e actionEntry
		if json.Unmarshal(b, &e) == nil && e.ID != "" {
			out = append(out, &e)
		}
	}
	return out
}

// claim marks an action as running in this process; false if it already is.
func (j *actionJournal) claim(id string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running[id] {
		return false
	}
	j.running[id] = true
	return true
}

func (j *actionJournal) release(id string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.running, id)
}

// receiveActions journals the actions in a check-in response, acknowledges
// them and starts the new ones.
func (a *Agent) receiveActions(ctx context.Context, acts []api.Action) {
	var ack []string
	for _, act := range acts {
		e, err := a.actions.get(act.ID)
		switch {
		case errors.Is(err, os.ErrNotExist):
			e = &actionEntry{ID: act.ID, Type: act.Type, Args: act.Args, ReceivedAt: time.Now().UTC()}
			if err := a.actions.put(e); err != nil {
				// Not acknowledged: the server hands it out again later.
				a.log.Error("could not journal action; leaving it for a later check-in", "action", act.ID, "err", err)
				continue
			}
		case err != nil:
			// We can't tell whether it ran: don't run it again.
			a.log.Error("action journal entry is damaged; reporting the action as unknown", "action", act.ID, "err", err)
			e = &actionEntry{ID: act.ID, Type: act.Type, ReceivedAt: time.Now().UTC()}
			now := time.Now().UTC()
			e.StartedAt = &now
			e.Result = &api.ActionResult{Status: api.ActionUnknown, ExitCode: -1, Output: "the agent's record of this action was damaged; it may or may not have run, and was not run again"}
			if err := a.actions.put(e); err != nil {
				continue
			}
		}
		ack = append(ack, act.ID)
		if e.StartedAt == nil && a.actions.claim(act.ID) {
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				defer a.actions.release(act.ID)
				a.runJournaled(ctx, act)
			}()
		}
		// Already started: its result is (or will be) sent by
		// flushActionResults; an interrupted one by resolveInterrupted.
	}
	if len(ack) > 0 {
		if err := a.client.do(ctx, "POST", "/api/v1/agent/actions/ack", api.ActionAckRequest{IDs: ack}, nil); err != nil && !IsStatus(err, 404) {
			a.log.Warn("could not acknowledge actions; the server will hand them out again", "err", err)
		}
	}
}

// runJournaled records the action's start, runs it and records its result.
func (a *Agent) runJournaled(ctx context.Context, act api.Action) {
	e, err := a.actions.get(act.ID)
	if err != nil {
		e = &actionEntry{ID: act.ID, Type: act.Type, Args: act.Args, ReceivedAt: time.Now().UTC()}
	}
	now := time.Now().UTC()
	e.StartedAt = &now
	if err := a.actions.put(e); err != nil {
		a.log.Error("could not journal action start; not running it", "action", act.ID, "err", err)
		a.sendActionResult(ctx, act.ID, api.ActionResult{Status: api.ActionFailed, ExitCode: -1,
			Output: "not run: the agent could not record it first (" + err.Error() + "); check the state directory's disk"})
		return
	}
	a.runAction(ctx, act, func(r api.ActionResult) {
		e.Result = &r
		if err := a.actions.put(e); err != nil {
			a.log.Error("could not journal action result", "action", act.ID, "err", err)
		}
		if a.sendActionResult(ctx, act.ID, r) {
			a.markReported(e)
		}
	})
}

func (a *Agent) markReported(e *actionEntry) {
	now := time.Now().UTC()
	e.ReportedAt = &now
	if err := a.actions.put(e); err != nil {
		a.log.Warn("could not journal that an action result was delivered", "action", e.ID, "err", err)
	}
}

// sendActionResult posts a result; true if the server has it (including a
// server that no longer knows the action: there is nobody to tell).
func (a *Agent) sendActionResult(ctx context.Context, id string, r api.ActionResult) bool {
	err := a.client.do(ctx, "POST", "/api/v1/agent/actions/"+id+"/result", r, nil)
	var he *HTTPError
	switch {
	case err == nil:
		return true
	case errors.As(err, &he) && he.Status < 500:
		a.log.Warn("action result rejected", "action", id, "err", err)
		return he.Status == 404 || he.Status == 400
	}
	a.log.Warn("action result not delivered; will retry", "action", id, "err", err)
	return false
}

// flushActionResults sends results not yet delivered, settles actions an
// earlier run of the agent was interrupted in, and forgets old entries.
func (a *Agent) flushActionResults(ctx context.Context) {
	now := time.Now().UTC()
	for _, e := range a.actions.list() {
		switch {
		case e.ReportedAt != nil:
			if now.Sub(*e.ReportedAt) > reportedActionKeep {
				os.Remove(a.actions.path(e.ID))
			}
		case e.Result != nil:
			if a.sendActionResult(ctx, e.ID, *e.Result) {
				a.markReported(e)
			}
		case e.StartedAt != nil && a.actions.claim(e.ID):
			// Started by an earlier run of the agent and never finished.
			act := api.Action{ID: e.ID, Type: e.Type, Args: e.Args}
			if idempotentActions[e.Type] {
				a.log.Info("running an interrupted action again", "action", e.ID, "type", e.Type)
				a.wg.Add(1)
				go func() {
					defer a.wg.Done()
					defer a.actions.release(act.ID)
					a.runJournaled(ctx, act)
				}()
				continue
			}
			r := api.ActionResult{Status: api.ActionUnknown, ExitCode: -1,
				Output: "the agent stopped (restart, crash or power loss) while running this " + act.Type + " action; it may or may not have completed, and was not run again"}
			e.Result = &r
			if err := a.actions.put(e); err == nil && a.sendActionResult(ctx, e.ID, r) {
				a.markReported(e)
			}
			a.actions.release(e.ID)
		}
	}
}
