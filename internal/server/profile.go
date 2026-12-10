package server

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// Profiles. The standard profile starts with any settings and lists what
// to fix on the setup check page; the production profile refuses to start
// with settings that are unsafe for a production fleet, and makes the
// setup check stricter.
const (
	ProfileStandard   = "standard"
	ProfileProduction = "production"
)

// productionProblems lists the settings the production profile refuses.
// users decides whether the admin token must be off: it may stay on until
// the first admin user exists, so a new server can be set up.
func productionProblems(cfg Config, users []*api.User) []string {
	var out []string
	u, err := url.Parse(cfg.Android.PublicURL)
	switch {
	case cfg.Android.PublicURL == "" || err != nil:
		out = append(out, "-public-url isn't set: set it to the server's https:// address")
	case u.Scheme != "https":
		out = append(out, "-public-url "+cfg.Android.PublicURL+" isn't HTTPS: device keys, sessions and updates would travel unencrypted")
	case isLoopback(u.Hostname()):
		out = append(out, "-public-url "+cfg.Android.PublicURL+" is this machine only: devices elsewhere can't reach it")
	}
	if cfg.ServingCert == nil && len(cfg.TrustedProxies) == 0 {
		out = append(out, "the server serves plain HTTP and trusts no proxy: serve TLS with -tls-cert, or set -trusted-proxies to the reverse proxy that does")
	}
	if cfg.RolloutApproval != "second-person" {
		out = append(out, "-rollout-approval is off: one operator account could push code to the whole fleet; use second-person")
	}
	switch {
	case !cfg.Backup.enabled():
		out = append(out, "automatic backups are off: set -backup-dir (another disk) and/or -backup-s3-url")
	case len(cfg.Backup.EncryptTo) == 0:
		out = append(out, "backups aren't encrypted, and they hold the server's signing and secrets keys: set -backup-encrypt-to")
	}
	if cfg.CheckpointEvery <= 0 {
		out = append(out, "activity log checkpoints are off (-audit-checkpoint-every 0): truncating the log wouldn't be detected")
	}
	if !cfg.AdminTokenDisabled && activeAdmins(users) > 0 {
		out = append(out, "the admin token is still on although an admin user exists: start with -disable-admin-token so every change is tied to a person")
	}
	return out
}

// checkProfile reports the server's profile on the setup check page.
func (s *Server) checkProfile() api.SetupCheck {
	const id, title = "profile", "Production profile"
	if s.cfg.Profile == ProfileProduction {
		detail := "On: the server refuses to start with settings unsafe for production, and this page is stricter."
		if !s.cfg.AdminTokenDisabled {
			detail += " The admin token stays on only until the first admin user exists."
		}
		return setupCheck(id, title, api.SetupOK, detail, "", "")
	}
	return setupCheck(id, title, api.SetupInfo, "Off: the server starts with any settings.",
		"Once this page is clear, start the server with -profile production so unsafe settings can't come back unnoticed.", "")
}

// productionStrict makes the setup check stricter under the production
// profile: what is only a warning on a trial server fails.
func productionStrict(c api.SetupCheck) api.SetupCheck {
	switch c.ID {
	case "two-factor", "audit-copy", "backups", "tls":
		// A warning fails; so does having no copy of the activity log
		// off the server (an "info" on a trial server).
		if c.Status == api.SetupWarn || (c.Status == api.SetupInfo && c.ID == "audit-copy") {
			c.Status = api.SetupFail
			c.Detail += " (The production profile requires this.)"
		}
	}
	return c
}

func profileError(problems []string) error {
	return fmt.Errorf("the production profile refuses to start:\n  - %s\n(fix these, or start with -profile standard)", strings.Join(problems, "\n  - "))
}
