package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
)

// Permissions narrow what a role allows, per grant: an operator for one
// customer who may reboot and read logs but not run commands, a release
// manager who uploads and deploys but doesn't approve, an admin who runs the
// fleet but doesn't manage access. Roles stay the coarse gate on every
// route; a permission is checked on top of the role for the operations it
// names. A grant without a list has every permission its role allows, so
// existing users keep their access.

// routePermissions names the permission each route needs besides its role.
// Routes whose permission depends on the request (actions by type,
// deployment approve vs. other operations, command fixes) check it in the
// handler instead.
var routePermissions = map[string]string{
	"POST /api/v1/devices/{id}/wake": api.PermActions,

	"POST /api/v1/devices/{id}/tunnels": api.PermTunnels,
	"GET /api/v1/tunnels/{id}/connect":  api.PermTunnels,

	"GET /api/v1/releases/{id}/artifact":  api.PermReleases,
	"POST /api/v1/releases":               api.PermReleases,
	"PUT /api/v1/trust/root":              api.PermReleases,
	"PUT /api/v1/trust/delegations":       api.PermReleases,
	"DELETE /api/v1/releases/{id}":        api.PermReleases,
	"POST /api/v1/artifact-caches":        api.PermReleases,
	"DELETE /api/v1/artifact-caches/{id}": api.PermReleases,

	"POST /api/v1/deployments":         api.PermDeploy,
	"POST /api/v1/deployments/preview": api.PermDeploy,
	"POST /api/v1/freezes":             api.PermDeploy,
	"POST /api/v1/freezes/{id}/lift":   api.PermDeploy,

	"POST /api/v1/certificates/renew":                    api.PermCerts,
	"POST /api/v1/certificates/upload":                   api.PermCerts,
	"POST /api/v1/certificates/email":                    api.PermCerts,
	"POST /api/v1/certificates/{device}/{target}/cancel": api.PermCerts,
	"POST /api/v1/cert-policies":                         api.PermCerts,
	"PUT /api/v1/cert-policies/{id}":                     api.PermCerts,
	"DELETE /api/v1/cert-policies/{id}":                  api.PermCerts,
	"POST /api/v1/cert-policies/{id}/run":                api.PermCerts,

	"POST /api/v1/config-profiles":                                 api.PermConfig,
	"PUT /api/v1/config-profiles/{id}":                             api.PermConfig,
	"DELETE /api/v1/config-profiles/{id}":                          api.PermConfig,
	"POST /api/v1/config-profiles/{id}/versions/{version}/restore": api.PermConfig,

	"GET /api/v1/events":              api.PermAudit,
	"GET /api/v1/events/types":        api.PermAudit,
	"GET /api/v1/events/integrity":    api.PermAudit,
	"POST /api/v1/events/integrity":   api.PermAudit,
	"GET /api/v1/events/checkpoints":  api.PermAudit,
	"POST /api/v1/events/checkpoints": api.PermAudit,
	"GET /api/v1/events/chain":        api.PermAudit,

	"POST /api/v1/offboarding":                     api.PermAccess,
	"POST /api/v1/devices/{id}/transfer":           api.PermAccess,
	"POST /api/v1/devices/{id}/identity/clear":     api.PermAccess,
	"POST /api/v1/devices/{id}/hardware-key/reset": api.PermAccess,
	"GET /api/v1/offboarding/export":               api.PermAccess,
	"GET /api/v1/users":                            api.PermAccess,
	"POST /api/v1/users":                           api.PermAccess,
	"PATCH /api/v1/users/{id}":                     api.PermAccess,
	"DELETE /api/v1/users/{id}":                    api.PermAccess,
	"GET /api/v1/group-mappings":                   api.PermAccess,
	"POST /api/v1/group-mappings":                  api.PermAccess,
	"PUT /api/v1/group-mappings/{id}":              api.PermAccess,
	"DELETE /api/v1/group-mappings/{id}":           api.PermAccess,
	"GET /api/v1/scim/tokens":                      api.PermAccess,
	"POST /api/v1/scim/tokens":                     api.PermAccess,
	"DELETE /api/v1/scim/tokens/{id}":              api.PermAccess,
	"POST /api/v1/sites":                           api.PermAccess,
	"DELETE /api/v1/sites/{id}":                    api.PermAccess,
	"POST /api/v1/sites/{id}/token":                api.PermAccess,
}

// grantAllows reports whether g's role reaches perm and g doesn't leave it out.
func grantAllows(g api.Grant, perm string) bool {
	if api.RoleRank(g.Role) < api.RoleRank(api.PermissionRole(perm)) {
		return false
	}
	return len(g.Permissions) == 0 || slices.Contains(g.Permissions, perm)
}

// allows reports whether one grant with at least minRole (on the whole
// fleet when fleet is set) allows perm. The permission must come with the
// role that opens the operation: a fleet-wide viewer grant plus a
// per-customer operator grant without exec doesn't add up to exec.
func (p *principal) allows(perm, minRole string, fleet bool) bool {
	if p == nil {
		return true
	}
	for _, g := range p.grants {
		if api.RoleRank(g.Role) >= api.RoleRank(minRole) && (!fleet || scopeEmpty(g.Scope)) && grantAllows(g, perm) {
			return true
		}
	}
	return false
}

// grantCovers reports whether g applies to d.
func grantCovers(g api.Grant, d *api.Device) bool {
	return scopeEmpty(g.Scope) || rollout.Matches(g.Scope, d)
}

// allowsOn is allows for one device: a grant covering d.
func (p *principal) allowsOn(perm, minRole string, d *api.Device) bool {
	if p == nil {
		return true
	}
	for _, g := range p.grants {
		if api.RoleRank(g.Role) >= api.RoleRank(minRole) && grantCovers(g, d) && grantAllows(g, perm) {
			return true
		}
	}
	return false
}

// permissions lists what any of p's grants allows.
func (p *principal) permissions() []string {
	out := []string{}
	for _, perm := range api.Permissions {
		if p.allows(perm, "", false) {
			out = append(out, perm)
		}
	}
	return out
}

func errPermission(perm string) error {
	return errors.New("your access doesn't include the " + perm + " permission")
}

// needPermission answers 403 unless p has perm with minRole (fleet-wide if fleet).
func needPermission(w http.ResponseWriter, r *http.Request, perm, minRole string, fleet bool) bool {
	if !principalFrom(r.Context()).allows(perm, minRole, fleet) {
		writeError(w, http.StatusForbidden, errPermission(perm).Error())
		return false
	}
	return true
}

// needDevicePermission answers 403 unless p has perm with minRole on d.
func needDevicePermission(w http.ResponseWriter, r *http.Request, d *api.Device, perm, minRole string) bool {
	if !principalFrom(r.Context()).allowsOn(perm, minRole, d) {
		writeError(w, http.StatusForbidden, errPermission(perm).Error())
		return false
	}
	return true
}

// actionPermission is the permission an action type needs.
func actionPermission(typ string) string {
	switch typ {
	case api.ActionExec:
		return api.PermExec
	case api.ActionWipe:
		return api.PermWipe
	case api.ActionLogs:
		return api.PermLogs
	case api.ActionScreenshot:
		return api.PermScreenshots
	}
	return api.PermActions
}

// checkPermissions validates a grant's permission list against its role
// and returns it sorted in catalog order without repeats.
func checkPermissions(role string, perms []string) ([]string, error) {
	if len(perms) == 0 {
		return nil, nil
	}
	want := map[string]bool{}
	for _, perm := range perms {
		min := api.PermissionRole(perm)
		if min == "" {
			return nil, errors.New("unknown permission " + perm + "; use " + strings.Join(api.Permissions, ", "))
		}
		if api.RoleRank(role) < api.RoleRank(min) {
			return nil, errors.New("the " + perm + " permission needs the " + min + " role or higher")
		}
		want[perm] = true
	}
	var out []string
	for _, perm := range api.Permissions {
		if want[perm] {
			out = append(out, perm)
		}
	}
	return out, nil
}
