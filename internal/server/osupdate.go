package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/vuln"
)

// Security updates: an os-update action has the device's own package
// manager update the installed packages that have a known vulnerability
// with a published fix. The server works out which packages those are when
// it queues the action, and the action names them, so it is on record what
// was asked for. The device must allow it (allow_os_updates), and the
// packages come from the repositories it already uses.

var osPackageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)

// osUpdateSeverities are the least severities an update can be limited to.
var osUpdateSeverities = []string{vuln.SeverityCritical, vuln.SeverityHigh, vuln.SeverityMedium, vuln.SeverityLow}

// osUpdateFilter reads what an os-update request is limited to.
func osUpdateFilter(args []string) (severity string, packages []string, err error) {
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch {
		case k == "severity" && severity == "" && slices.Contains(osUpdateSeverities, v):
			severity = v
		case k == "package" && osPackageName.MatchString(v):
			packages = append(packages, v)
		default:
			return "", nil, fmt.Errorf("os-update doesn't take %q: use severity=critical, high, medium or low (that or worse), or package=NAME", truncate(a, 100))
		}
	}
	return severity, packages, nil
}

// resolveOSUpdate replaces a request's args with the packages to update on
// this device. An error says why there is nothing to do or it can't be done.
func (s *Server) resolveOSUpdate(ctx context.Context, d *api.Device, req *api.CreateActionRequest) (int, error) {
	severity, only, err := osUpdateFilter(req.Args)
	if err != nil {
		return http.StatusBadRequest, err
	}
	conflict := func(format string, a ...any) (int, error) { return http.StatusConflict, fmt.Errorf(format, a...) }
	if !d.Info.OSUpdates {
		return conflict("this device doesn't let the server update OS packages: it needs Linux and allow_os_updates in its agent config")
	}
	fz, err := s.activeFreezes(ctx, s.now())
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if f := fz.covering(d); f != nil {
		return conflict("%s", freezeText(f))
	}
	acts, err := s.store.ListActions(ctx, d.ID, 100)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if slices.ContainsFunc(acts, func(a *api.Action) bool { return a.Type == api.ActionOSUpdate && api.ActionPending(a.Status) }) {
		return conflict("security updates are already under way on this device")
	}
	hash, err := s.store.DeviceSoftwareHash(ctx, d.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if hash == "" {
		return conflict("this device hasn't reported its packages yet")
	}
	inv, err := s.store.SoftwareSet(ctx, hash)
	if err != nil || inv == nil {
		return http.StatusInternalServerError, errors.Join(errors.New("couldn't read this device's packages"), err)
	}
	findings, _, err := s.findingsFor(ctx, hash)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	wanted := slices.DeleteFunc(slices.Clone(findings), func(f api.VulnFinding) bool {
		return severity != "" && vuln.SeverityRank(f.Severity) < vuln.SeverityRank(severity)
	})
	names := vuln.Fixable(inv, wanted)
	if len(only) > 0 {
		names = slices.DeleteFunc(names, func(n string) bool { return !slices.Contains(only, n) })
	}
	// A device could report anything; only names that can be a package's go
	// back to it.
	names = slices.DeleteFunc(names, func(n string) bool { return !osPackageName.MatchString(n) })
	if len(names) == 0 {
		return http.StatusConflict, errors.New("no known vulnerability on this device that an update fixes" + osUpdateLimits(severity, only))
	}
	req.Args = make([]string, len(names))
	for i, n := range names {
		req.Args[i] = "package=" + n
	}
	return 0, nil
}

func osUpdateLimits(severity string, only []string) string {
	var out string
	if severity == vuln.SeverityCritical {
		out = ", critical only"
	} else if severity != "" {
		out = ", " + severity + " or worse"
	}
	if len(only) > 0 {
		out += ", in " + shortList(only, 5)
	}
	return out
}

func describeOSUpdate(args []string) string {
	severity, packages, err := osUpdateFilter(args)
	if err != nil {
		return "security updates"
	}
	return "security updates" + osUpdateLimits(severity, packages)
}

// shortList joins the first n names and counts the rest.
func shortList(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
}
