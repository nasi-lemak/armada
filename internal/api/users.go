package api

import (
	"encoding/json"
	"time"
)

// Roles, from least to most privileged.
const (
	RoleViewer = "viewer" // read-only
	// RoleSupport is first-line support (L1): read-only, plus the safe,
	// reversible device actions (check in now, reboot, restart the agent,
	// network check, logs, screenshots) and acknowledging alerts.
	RoleSupport  = "support"
	RoleOperator = "operator" // device actions, rollouts, releases, monitors, enrollment
	RoleAdmin    = "admin"    // everything, including users, apps, alerting and backups
)

// RoleRank orders roles.
func RoleRank(r string) int {
	switch r {
	case RoleViewer:
		return 1
	case RoleSupport:
		return 2
	case RoleOperator:
		return 3
	case RoleAdmin:
		return 4
	}
	return 0
}

// Permissions narrow what a grant's role allows. A grant without any has
// every permission its role allows; one with a list has only those. Each
// permission needs at least its role (PermissionRole).
const (
	PermActions     = "actions"     // reboot, restart the agent, network check, wake, lock
	PermLogs        = "logs"        // fetch logs and support bundles
	PermScreenshots = "screenshots" // take and view screenshots
	PermExec        = "exec"        // run commands: exec actions, command fixes and checks
	PermWipe        = "wipe"        // factory-reset Android devices
	PermTunnels     = "tunnels"     // open remote support tunnels to devices
	PermReleases    = "releases"    // upload, delete and download releases
	PermDeploy      = "deploy"      // start, preview and steer rollouts; freezes
	PermApprove     = "approve"     // approve rollouts (second person)
	PermCerts       = "certs"       // renew, upload and email certificates; certificate policies
	PermConfig      = "config"      // change configuration profiles
	PermAudit       = "audit"       // read the activity log
	PermAccess      = "access"      // users, group mappings, provisioning tokens, sites, offboarding
)

// Permissions lists every permission, in display order.
var Permissions = []string{PermActions, PermLogs, PermScreenshots, PermExec, PermWipe, PermTunnels, PermReleases,
	PermDeploy, PermApprove, PermCerts, PermConfig, PermAudit, PermAccess}

// PermissionRole is the least role a permission can be given with ("" for
// an unknown permission).
func PermissionRole(perm string) string {
	switch perm {
	case PermAudit:
		return RoleViewer
	case PermActions, PermLogs, PermScreenshots:
		return RoleSupport
	case PermExec, PermWipe, PermTunnels, PermReleases, PermDeploy, PermApprove, PermCerts, PermConfig:
		return RoleOperator
	case PermAccess:
		return RoleAdmin
	}
	return ""
}

// TransferRequest moves a device to another customer (Customer is the new
// value of the server's customer label; empty removes it).
type TransferRequest struct {
	Customer string `json:"customer"`
	Reason   string `json:"reason"`
}

// TransferResult is the device after a transfer.
type TransferResult struct {
	Device *Device `json:"device"`
	// CancelledActions counts actions the device hadn't received yet.
	CancelledActions int `json:"cancelled_actions"`
}

// User is a person who signs in to the dashboard or uses the CLI.
type User struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	// Scope limits the user to matching devices (e.g. labels customer=acme).
	// Empty means the whole fleet. Scoped users never see fleet-wide pages.
	Scope       Selector   `json:"scope"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// TwoFactor is true once the user has set up an authenticator app.
	TwoFactor bool `json:"two_factor"`
	// SSO is true once the user has signed in with single sign-on.
	SSO bool `json:"sso"`
	// NoPassword marks users who can only sign in with single sign-on.
	NoPassword bool `json:"no_password,omitempty"`
	// Passkeys is how many passkeys (or security keys) the user has.
	Passkeys int `json:"passkeys"`
	// Provisioned users are managed by your directory over SCIM: it sets
	// their name, active state and (with group mapping) their role.
	Provisioned bool `json:"provisioned,omitempty"`
	// Groups are the user's directory groups (from SCIM, or the SSO groups
	// claim at sign-in).
	Groups        []string `json:"groups,omitempty"`
	GroupsFromSSO bool     `json:"groups_from_sso,omitempty"`
	// GroupManaged means role and device access come from group mappings.
	GroupManaged bool `json:"group_managed,omitempty"`
	// Grants give per-client access: a role on the devices matching each
	// grant's scope (an empty scope is the whole fleet). Set by group
	// mappings for group-managed users, or by an admin. When empty, Role
	// and Scope are the user's single grant.
	Grants []Grant `json:"grants,omitempty"`
	// NoGroupAccess means the user is in no mapped group and can't sign in.
	NoGroupAccess bool       `json:"no_group_access,omitempty"`
	ExternalID    string     `json:"external_id,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// Grant is a role on some devices: those matching Scope, or the whole
// fleet when Scope is empty. On a device, the highest matching grant wins.
type Grant struct {
	Role  string   `json:"role"`
	Scope Selector `json:"scope"`
	// Permissions, if set, limit the grant to these (see Permissions);
	// empty means everything the role allows.
	Permissions []string `json:"permissions,omitempty"`
}

// GroupMapping gives members of a directory group a role and, optionally,
// limits them to some devices (client accounts).
type GroupMapping struct {
	ID    string `json:"id"`
	Group string `json:"group"` // matched case-insensitively
	Role  string `json:"role"`
	// Scope limits members to matching devices; empty means the whole fleet.
	Scope Selector `json:"scope"`
	// Permissions, if set, limit what the role allows (see Grant).
	Permissions []string  `json:"permissions,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	// FromFlag marks mappings set with -oidc-group-roles (read-only here).
	FromFlag bool `json:"from_flag,omitempty"`
}

// SCIMToken authenticates an identity provider's SCIM client.
type SCIMToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Token      string     `json:"token,omitempty"` // only in the create response
	// URL is the SCIM base URL to give the identity provider (create response).
	URL string `json:"url,omitempty"`
}

// SCIMGroup is a directory group pushed over SCIM. Groups named in the
// group-to-role mapping set their members' roles.
type SCIMGroup struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	ExternalID  string    `json:"external_id,omitempty"`
	Members     []string  `json:"members"` // user IDs
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Passkey is a registered passkey or security key.
type Passkey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// Synced passkeys are backed up by a password manager or platform
	// (iCloud Keychain, Google Password Manager…); others live on one device.
	Synced bool `json:"synced"`
}

// PasskeyCeremony starts a WebAuthn registration or sign-in: pass Options
// to navigator.credentials.create() or .get(), then send the result back
// with Ceremony.
type PasskeyCeremony struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

// PasskeyFinish completes a WebAuthn ceremony.
type PasskeyFinish struct {
	Ceremony   string          `json:"ceremony"`
	Challenge  string          `json:"challenge,omitempty"` // second-factor sign-in only
	Name       string          `json:"name,omitempty"`      // registration only
	Credential json.RawMessage `json:"credential"`
}

// CreateUserRequest creates a user (admin only).
type CreateUserRequest struct {
	Email string   `json:"email"`
	Name  string   `json:"name"`
	Role  string   `json:"role"`
	Scope Selector `json:"scope"`
	// Grants, if set, give per-client roles instead of Role and Scope.
	Grants   []Grant `json:"grants,omitempty"`
	Password string  `json:"password"`
}

// LoginRequest signs in with email and password.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	// Code is an authenticator or recovery code, for one-step sign-in from
	// scripts. The dashboard sends it in a second step instead.
	Code string `json:"code,omitempty"`
}

// LoginResponse returns a session token for the Authorization header.
type LoginResponse struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	User      User      `json:"user"`
	// TwoFactorRequired means the password was right and a code is needed:
	// send it with Challenge to POST /api/v1/auth/2fa (or retry the login
	// with "code" set).
	TwoFactorRequired bool   `json:"two_factor_required,omitempty"`
	Challenge         string `json:"challenge,omitempty"`
	// TwoFactorMethods lists what the user can use: "code" and/or "passkey".
	TwoFactorMethods []string `json:"two_factor_methods,omitempty"`
	// CSRFToken is set instead of Token when the sign-in asked for a
	// cookie session (header X-Armada-Session: cookie): the session is in
	// an HttpOnly cookie, and state-changing requests send this in
	// X-CSRF-Token.
	CSRFToken string `json:"csrf_token,omitempty"`
}

// TwoFactorLoginRequest completes a sign-in with an authenticator or recovery code.
type TwoFactorLoginRequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

// AuthConfig tells the sign-in page which methods are available.
type AuthConfig struct {
	PasswordLogin bool `json:"password_login"`
	// Passkeys means passwordless passkey sign-in is available.
	Passkeys bool   `json:"passkeys"`
	SSO      bool   `json:"sso"`
	SSOName  string `json:"sso_name,omitempty"` // e.g. "Google" or "Okta"
}

// TwoFactorSetup starts authenticator setup. Confirm with a code to enable.
type TwoFactorSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`    // otpauth:// link
	QRPNG  []byte `json:"qr_png"` // the link as a QR code
}

// RecoveryCodes are shown once; each signs in a single time without the app.
type RecoveryCodes struct {
	Codes []string `json:"codes"`
}

// Me describes the signed-in principal.
// Session is one of your dashboard sessions.
type Session struct {
	ID        string    `json:"id"`
	Method    string    `json:"method"` // password, passkey, sso
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt moves forward while the session is used.
	ExpiresAt time.Time `json:"expires_at"`
	Current   bool      `json:"current"` // the session making this request
}

type Me struct {
	User *User `json:"user,omitempty"` // nil for the server's admin token
	// CSRFToken is the session's CSRF token when signed in with the
	// dashboard's session cookie (send it in X-CSRF-Token).
	CSRFToken string `json:"csrf_token,omitempty"`
	// Name is who actions are attributed to.
	Name   string   `json:"name"`
	Role   string   `json:"role"`
	Scope  Selector `json:"scope"`
	Scoped bool     `json:"scoped"`
	// Scopes lists every device scope the user has (any one matching is
	// enough). Scope is the first, for older clients.
	Scopes []Selector `json:"scopes,omitempty"`
	// Grants is the full picture: a role per set of devices. Role is the
	// highest of them; FleetRole the role on the whole fleet ("" if none).
	Grants    []Grant `json:"grants"`
	FleetRole string  `json:"fleet_role"`
	// Permissions are those any of the grants allows (for showing and
	// hiding controls; the server checks each request).
	Permissions []string `json:"permissions"`
	// SignInMethod is "password", "sso", "token" or "admin-token".
	SignInMethod string `json:"sign_in_method"`
	// TwoFactorSetupRequired means the server requires two-factor sign-in
	// and this user must set it up before doing anything else.
	TwoFactorSetupRequired bool `json:"two_factor_setup_required,omitempty"`
	// Features the server has turned on that the dashboard should offer.
	Features ServerFeatures `json:"features"`
}

// ServerFeatures are optional server features.
type ServerFeatures struct {
	Screenshots bool `json:"screenshots"`
	// Tunnels: remote support tunnels are turned on (-tunnels).
	Tunnels bool `json:"tunnels,omitempty"`
	// CustomerLabel is the device label that says which customer owns a
	// device ("" when the server doesn't protect one). It changes only
	// through a transfer.
	CustomerLabel string `json:"customer_label,omitempty"`
}

// APIToken is a personal token for scripts and the CLI.
type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Token      string     `json:"token,omitempty"` // only in the create response
}
