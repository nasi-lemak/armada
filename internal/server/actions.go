package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func (s *Server) handleListActions(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	acts, err := s.store.ListActions(r.Context(), d.ID, 100)
	if err != nil {
		s.internalError(w, err)
		return
	}
	acts = actionsSince(acts, principalFrom(r.Context()).historyFrom(d))
	if acts == nil {
		acts = []*api.Action{}
	}
	writeJSON(w, http.StatusOK, acts)
}

func (s *Server) handleCreateAction(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok || !needDeviceRole(w, r, d, api.RoleSupport) || !notRetired(w, d) {
		return
	}
	var req api.CreateActionRequest
	if !readJSON(w, r, &req) {
		return
	}
	if api.RoleRank(principalFrom(r.Context()).roleFor(d)) < api.RoleRank(api.RoleOperator) && !supportActions[req.Type] {
		writeError(w, http.StatusForbidden, "the support role can check in, reboot, restart the agent, run a network check, read logs and take screenshots; "+req.Type+" needs operator")
		return
	}
	if code, err := s.checkAction(r.Context(), principalFrom(r.Context()), d, &req); err != nil {
		writeError(w, code, err.Error())
		return
	}
	if what, ok := sensitiveAction(req.Type); ok && !s.requireStepUp(w, r, what) {
		return
	}
	a, err := s.queueAction(r.Context(), d, req, "")
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.push.wake(d.ID) // a connected agent runs it within a second or two
	writeJSON(w, http.StatusCreated, a)
}

// supportActions are what the support role may send: safe and reversible.
var supportActions = map[string]bool{
	api.ActionReboot: true, api.ActionRestartAgent: true, api.ActionNetCheck: true,
	api.ActionLogs: true, api.ActionScreenshot: true,
}

// checkAction validates an action for a device (normalizing its args) and
// checks the caller may send it. The caller has already checked the
// operator role on the device.
func (s *Server) checkAction(ctx context.Context, p *principal, d *api.Device, req *api.CreateActionRequest) (int, error) {
	bad := func(msg string) (int, error) { return http.StatusBadRequest, errors.New(msg) }
	if req.ExpiresInSeconds < 0 || req.ExpiresInSeconds > 90*24*3600 {
		return bad("expires_in_seconds must be between 0 (the server's default) and 90 days")
	}
	switch req.Type {
	case api.ActionReboot, api.ActionRestartAgent, api.ActionNetCheck:
		req.Args = nil
	case api.ActionScreenshot:
		if !s.cfg.Screenshots {
			return http.StatusForbidden, errors.New("screenshots are turned off on this server (start it with -screenshots)")
		}
		if strings.EqualFold(d.Info.OS, "android") {
			return bad("Android only allows screen capture after someone accepts a prompt on the device, so remote screenshots aren't available there")
		}
		req.Args = nil
	case api.ActionExec:
		if len(req.Args) == 0 {
			return bad("exec requires args (the command and its arguments)")
		}
	case api.ActionLogs:
		if err := validLogArgs(req.Args); err != nil {
			return bad(err.Error())
		}
	case api.ActionLock, api.ActionWipe:
		if !strings.EqualFold(d.Info.OS, "android") {
			return bad(req.Type + " is only available on Android devices")
		}
		if req.Type == api.ActionLock {
			req.Args = nil
		} else if len(req.Args) != 1 || req.Args[0] != "confirm="+d.ID {
			return bad("wipe erases the device: confirm with args [\"confirm=" + d.ID + "\"]")
		}
	case api.ActionOSUpdate:
		if _, _, err := osUpdateFilter(req.Args); err != nil {
			return bad(err.Error())
		}
	default:
		return bad("unknown action type; use reboot, restart-agent, netcheck, screenshot, exec, logs, os-update, lock or wipe")
	}
	if d.ParentID != "" {
		return bad("peripherals run no agent; send actions to their gateway")
	}
	if d.Lifecycle == api.LifecycleRetired {
		return http.StatusConflict, errors.New("this device is retired")
	}
	// Running commands as root and factory-resetting devices you supplied
	// are vendor powers: per-client operators can reboot, restart, lock
	// and read logs, but not these.
	if (req.Type == api.ActionExec || req.Type == api.ActionWipe) && api.RoleRank(p.fleetRole()) < api.RoleRank(api.RoleOperator) {
		return http.StatusForbidden, errors.New(req.Type + " needs the operator role on the whole fleet")
	}
	// The grant that lets them send it must also allow it.
	perm, minRole := actionPermission(req.Type), api.RoleOperator
	if supportActions[req.Type] {
		minRole = api.RoleSupport
	}
	if req.Type == api.ActionExec || req.Type == api.ActionWipe {
		if !p.allows(perm, minRole, true) {
			return http.StatusForbidden, errPermission(perm)
		}
	} else if !p.allowsOn(perm, minRole, d) {
		return http.StatusForbidden, errPermission(perm)
	}
	if req.Type == api.ActionOSUpdate {
		return s.resolveOSUpdate(ctx, d, req)
	}
	return 0, nil
}

// queueAction stores a checked action for a device and logs it. The caller wakes the device.
func (s *Server) queueAction(ctx context.Context, d *api.Device, req api.CreateActionRequest, batch string) (*api.Action, error) {
	now := s.now()
	a := &api.Action{ID: newID("act"), DeviceID: d.ID, Type: req.Type, Args: req.Args, Status: api.ActionQueued, CreatedAt: now, UpdatedAt: now, BatchID: batch}
	ttl := s.cfg.ActionTTL
	if req.ExpiresInSeconds > 0 {
		ttl = time.Duration(req.ExpiresInSeconds) * time.Second
	}
	if ttl > 0 {
		exp := now.Add(ttl)
		a.ExpiresAt = &exp
	}
	if err := s.store.CreateAction(ctx, a); err != nil {
		return nil, err
	}
	s.event(ctx, "action.queued", d.ID, "", fmt.Sprintf("%s queued for %s", describeAction(a), d.Name))
	return a, nil
}

func describeAction(a *api.Action) string {
	switch a.Type {
	case api.ActionExec:
		return "exec `" + truncate(strings.Join(a.Args, " "), 80) + "`"
	case api.ActionLogs:
		return "logs (" + truncate(strings.Join(a.Args, " "), 80) + ")"
	case api.ActionWipe:
		return "factory reset (wipe)"
	case api.ActionNetCheck:
		return "network check"
	case api.ActionScreenshot:
		return "screenshot"
	case api.ActionOSUpdate:
		return describeOSUpdate(a.Args)
	case api.ActionTunnel:
		if len(a.Args) == 2 {
			return "remote support tunnel to " + a.Args[1]
		}
		return "remote support tunnel"
	case api.ActionCertCSR, api.ActionCertInstall:
		var ref struct {
			Target string `json:"target"`
		}
		if len(a.Args) == 1 {
			json.Unmarshal([]byte(a.Args[0]), &ref)
		}
		if a.Type == api.ActionCertCSR {
			return "new key and CSR for " + ref.Target
		}
		return "install " + ref.Target + " certificate"
	}
	return a.Type
}

var (
	logUnitRe = regexp.MustCompile(`^[A-Za-z0-9@._:\\-]{1,128}$`)
	logNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// validLogArgs checks a logs action: a source, then key=value options.
func validLogArgs(args []string) error {
	if len(args) == 0 || (args[0] != "journal" && args[0] != "file") {
		return errors.New(`logs needs a source: "journal" (systemd journal) or "file" (a log file named in the agent's log_files)`)
	}
	seen := map[string]string{}
	for _, a := range args[1:] {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			return fmt.Errorf("logs option %q must be key=value", a)
		}
		seen[k] = v
		switch k {
		case "unit":
			if !logUnitRe.MatchString(v) {
				return errors.New("invalid unit name")
			}
		case "name":
			if !logNameRe.MatchString(v) {
				return errors.New("invalid log file name")
			}
		case "lines":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 5000 {
				return errors.New("lines must be 1-5000")
			}
		case "since":
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 || d > 31*24*time.Hour {
				return errors.New("since must be a duration such as 30m, 6h or 72h (up to 31 days)")
			}
		case "grep":
			if len(v) > 200 {
				return errors.New("grep pattern too long")
			}
		default:
			return fmt.Errorf("unknown logs option %q (use unit, name, lines, since, grep)", k)
		}
	}
	if args[0] == "file" && seen["name"] == "" {
		return errors.New("file logs need name=<log file name from the agent's log_files>")
	}
	return nil
}
