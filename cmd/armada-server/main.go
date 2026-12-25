// Command armada-server runs the Armada fleet control plane.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"

	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/store"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "armada-server:", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDur(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	switch strings.ToLower(os.Getenv(key)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func run() error {
	cfg := server.DefaultConfig()
	cfg.Version = version
	var (
		listen      = flag.String("listen", env("ARMADA_LISTEN", ":8080"), "address to listen on (ARMADA_LISTEN)")
		debugListen = flag.String("debug-listen", env("ARMADA_DEBUG_LISTEN", ""), "serve Go's profiler (pprof) on this loopback address, e.g. 127.0.0.1:6060, to diagnose slowness (ARMADA_DEBUG_LISTEN)")
		adminToken  = flag.String("admin-token", os.Getenv("ARMADA_ADMIN_TOKEN"), "admin API token; generated into <data-dir>/admin-token if unset (ARMADA_ADMIN_TOKEN)")
		tlsCert     = flag.String("tls-cert", os.Getenv("ARMADA_TLS_CERT"), "TLS certificate file (ARMADA_TLS_CERT)")
		tlsKey      = flag.String("tls-key", os.Getenv("ARMADA_TLS_KEY"), "TLS key file (ARMADA_TLS_KEY)")
		stages      = flag.String("default-stages", env("ARMADA_DEFAULT_STAGES", "5,25,50,100"), "default rollout stages, cumulative percentages")
		showVersion = flag.Bool("version", false, "print version and exit")
		migStatus   = flag.Bool("migrate-status", false, "print the database schema version and pending migrations, change nothing, and exit")
		restoreFrom = flag.String("restore", "", "restore a backup (.tar.gz, or - for stdin) into -data-dir, which must be new or empty, check it, and exit")
		verifyFile  = flag.String("verify-backup", "", "check that a backup (.tar.gz, or - for stdin) restores and runs, without changing anything, and exit")
		maxArtifact = flag.Int64("max-artifact-mb", 2048, "maximum release artifact size in MiB")
		jsonLogs    = flag.Bool("json-logs", os.Getenv("ARMADA_JSON_LOGS") != "", "log as JSON (ARMADA_JSON_LOGS)")
	)
	flag.StringVar(&cfg.DataDir, "data-dir", env("ARMADA_DATA_DIR", "./data"), "directory for the database, artifacts and keys (ARMADA_DATA_DIR)")
	flag.DurationVar(&cfg.HeartbeatInterval, "heartbeat-interval", envDur("ARMADA_HEARTBEAT_INTERVAL", cfg.HeartbeatInterval), "how often agents check in")
	flag.DurationVar(&cfg.OfflineAfter, "offline-after", envDur("ARMADA_OFFLINE_AFTER", cfg.OfflineAfter), "mark devices offline after this long without a heartbeat")
	flag.DurationVar(&cfg.EngineInterval, "engine-interval", envDur("ARMADA_ENGINE_INTERVAL", cfg.EngineInterval), "how often rollouts are evaluated")
	flag.DurationVar(&cfg.HistoryResolution, "history-resolution", envDur("ARMADA_HISTORY_RESOLUTION", cfg.HistoryResolution), "how often health history is sampled per check (0 disables history)")
	flag.DurationVar(&cfg.HistoryRawRetention, "history-raw-retention", envDur("ARMADA_HISTORY_RAW_RETENTION", cfg.HistoryRawRetention), "keep full-resolution history this long; older history is kept hourly")
	flag.DurationVar(&cfg.DeviceKeyMaxAge, "device-key-max-age", envDur("ARMADA_DEVICE_KEY_MAX_AGE", 0), "give devices a new key when theirs is older than this, e.g. 2160h for 90 days (0: only on request) (ARMADA_DEVICE_KEY_MAX_AGE)")
	flag.StringVar(&cfg.DeviceCloneAction, "device-clone-action", env("ARMADA_DEVICE_CLONE_ACTION", "alert"), "when a device's identity is in question (two copies checking in, different hardware): alert, or block (also refuse it until an admin clears it)")
	flag.StringVar(&cfg.DeviceHardwareKeys, "device-hardware-keys", env("ARMADA_DEVICE_HARDWARE_KEYS", "optional"), "optional, or required: refuse every device that isn't bound to a key in its own hardware (a TPM, Android's Keystore)")
	flag.DurationVar(&cfg.EventRetention, "event-retention", envDur("ARMADA_EVENT_RETENTION", cfg.EventRetention), "keep the activity log this long (e.g. 8760h for a year)")
	flag.DurationVar(&cfg.CheckpointEvery, "audit-checkpoint-every", envDur("ARMADA_AUDIT_CHECKPOINT_EVERY", cfg.CheckpointEvery), "sign a checkpoint of the activity log this often, if anything happened (0 turns checkpoints off)")
	flag.StringVar(&cfg.CheckpointDir, "audit-checkpoint-dir", env("ARMADA_AUDIT_CHECKPOINT_DIR", ""), "also append each activity log checkpoint to armada-checkpoints.jsonl in this folder (best on storage the server's administrators can't change)")
	flag.StringVar(&cfg.Syslog.URL, "audit-syslog", env("ARMADA_AUDIT_SYSLOG", ""), "forward every activity log event to this syslog collector: tls://host:6514 or tcp://host:514")
	flag.StringVar(&cfg.Syslog.CA, "audit-syslog-ca", env("ARMADA_AUDIT_SYSLOG_CA", ""), "PEM file of CA certificates for the syslog collector (default: the system's)")
	flag.StringVar(&cfg.Syslog.Hostname, "audit-syslog-hostname", env("ARMADA_AUDIT_SYSLOG_HOSTNAME", ""), "HOSTNAME in forwarded syslog messages (default: this machine's name)")
	flag.DurationVar(&cfg.HistoryRetention, "history-retention", envDur("ARMADA_HISTORY_RETENTION", cfg.HistoryRetention), "keep hourly history this long")
	flag.DurationVar(&cfg.PushHold, "push-hold", envDur("ARMADA_PUSH_HOLD", cfg.PushHold), "how long agents' long-poll connections are held open, so actions reach them instantly (0 disables; keep below proxy idle timeouts)")
	flag.DurationVar(&cfg.SessionTTL, "session-ttl", envDur("ARMADA_SESSION_TTL", cfg.SessionTTL), "sign users out of the dashboard after this long without activity")
	flag.DurationVar(&cfg.UpdateTimeout, "update-timeout", envDur("ARMADA_UPDATE_TIMEOUT", cfg.UpdateTimeout), "fail device updates stuck downloading/installing this long")
	flag.DurationVar(&cfg.StepUpWindow, "step-up-window", envDur("ARMADA_STEP_UP_WINDOW", cfg.StepUpWindow), "dashboard users must have signed in or confirmed it's them this recently for sensitive operations (wipes, commands across devices, access changes); 0 turns it off")
	flag.StringVar(&cfg.CustomerLabel, "customer-label", env("ARMADA_CUSTOMER_LABEL", cfg.CustomerLabel), "the device label that says which customer owns a device: it changes only with an audited transfer (empty: any operator may edit it)")
	flag.IntVar(&cfg.StepUpBulkDevices, "step-up-bulk-devices", envInt("ARMADA_STEP_UP_BULK_DEVICES", cfg.StepUpBulkDevices), "bulk operations on more devices than this need a recent confirmation too (0: only always-sensitive ones)")
	flag.IntVar(&cfg.MaxConcurrentUpdates, "max-concurrent-updates", envInt("ARMADA_MAX_CONCURRENT_UPDATES", 0), "at most this many devices updating at once across all rollouts (0: no limit)")
	perLabel := flag.String("max-concurrent-updates-per", env("ARMADA_MAX_CONCURRENT_UPDATES_PER", ""), "at most N devices sharing a label value updating at once, e.g. site=2,customer=10")
	flag.IntVar(&cfg.NotifyWorkers, "notify-workers", envInt("ARMADA_NOTIFY_WORKERS", cfg.NotifyWorkers), "alert notifications sent at once (one per channel at a time); the same again for event webhook deliveries")
	flag.IntVar(&cfg.NotifyMaxAttempts, "notify-max-attempts", envInt("ARMADA_NOTIFY_MAX_ATTEMPTS", cfg.NotifyMaxAttempts), "give up on an alert notification or event webhook delivery after this many failed attempts")
	flag.DurationVar(&cfg.NotifyMaxAge, "notify-max-age", envDur("ARMADA_NOTIFY_MAX_AGE", cfg.NotifyMaxAge), "give up on an alert notification or event webhook delivery not made within this long")
	flag.DurationVar(&cfg.ActionTTL, "action-ttl", envDur("ARMADA_ACTION_TTL", cfg.ActionTTL), "expire remote actions not delivered to their device within this long")
	flag.DurationVar(&cfg.ActionResultTimeout, "action-result-timeout", envDur("ARMADA_ACTION_RESULT_TIMEOUT", cfg.ActionResultTimeout), "mark remote actions unknown when a device received them this long ago and sent no result")
	var stageDur time.Duration
	flag.DurationVar(&stageDur, "default-stage-duration", envDur("ARMADA_DEFAULT_STAGE_DURATION", time.Duration(cfg.DefaultStrategy.StageDurationSeconds)*time.Second), "default soak time per rollout stage")
	flag.Float64Var(&cfg.DefaultStrategy.MaxFailureRate, "default-max-failure-rate", cfg.DefaultStrategy.MaxFailureRate, "default failure rate (0-1) that auto-pauses a rollout")
	flag.StringVar(&cfg.Android.AgentPackage, "android-agent-package", env("ARMADA_ANDROID_AGENT_PACKAGE", cfg.Android.AgentPackage), "application ID of the Android agent")
	flag.StringVar(&cfg.Android.AdminReceiver, "android-admin-receiver", cfg.Android.AdminReceiver, "Android agent DeviceAdminReceiver class (for provisioning QR codes)")
	flag.StringVar(&cfg.MetricsToken, "metrics-token", os.Getenv("ARMADA_METRICS_TOKEN"), "token a Prometheus scraper sends (Authorization: Bearer) to read /metrics; signed-in fleet viewers can always read it (ARMADA_METRICS_TOKEN)")
	flag.StringVar(&cfg.Android.PublicURL, "public-url", os.Getenv("ARMADA_PUBLIC_URL"), "URL devices use to reach this server, e.g. https://fleet.example.com (ARMADA_PUBLIC_URL)")
	allowUnverified := flag.Bool("android-allow-unverified-boot", false, "accept Android devices with an unlocked bootloader or custom OS (development only)")
	allowNoAttest := flag.Bool("android-allow-unattested", false, "accept Android enrollments without hardware key attestation (development only; such devices cannot get licenses)")
	allowADB := flag.Bool("android-allow-adb", false, "do not disable USB debugging on Android devices")
	flag.BoolVar(&cfg.Android.RequireStrongBox, "android-require-strongbox", false, "require attested keys to live in a StrongBox security chip, not just the TEE")
	flag.StringVar(&cfg.Android.StatusURL, "attestation-status-url", cfg.Android.StatusURL, "Google attestation revocation list URL; empty disables revocation checks")
	flag.StringVar(&cfg.Android.StatusFile, "attestation-status-file", env("ARMADA_ATTESTATION_STATUS_FILE", ""), "for servers without internet: a downloaded copy of Google's attestation revocation list (re-read when it changes; replaces -attestation-status-url)")
	envBool := func(k string, def bool) bool {
		if v := os.Getenv(k); v != "" {
			b, err := strconv.ParseBool(v)
			if err == nil {
				return b
			}
		}
		return def
	}
	flag.BoolVar(&cfg.PasswordLogin, "password-login", envBool("ARMADA_PASSWORD_LOGIN", true), "allow email and password sign-in; turn off when everyone uses single sign-on (the admin token still works) (ARMADA_PASSWORD_LOGIN)")
	flag.BoolVar(&cfg.Require2FA, "require-2fa", envBool("ARMADA_REQUIRE_2FA", false), "make password users set up an authenticator app before using the dashboard or API (ARMADA_REQUIRE_2FA)")
	flag.StringVar(&cfg.TOTPIssuer, "totp-issuer", env("ARMADA_TOTP_ISSUER", "Armada"), "name shown in authenticator apps")
	flag.BoolVar(&cfg.CheckPublicCert, "check-public-cert", envBool("ARMADA_CHECK_PUBLIC_CERT", true), "behind a reverse proxy, check hourly the TLS certificate -public-url presents and warn before it expires")
	flag.StringVar(&cfg.ReportBrand, "report-brand", env("ARMADA_REPORT_BRAND", "Armada"), "name on customer reports and their emails (your company or product)")
	flag.StringVar(&cfg.Backup.Dir, "backup-dir", env("ARMADA_BACKUP_DIR", ""), "make automatic backups into this folder (ideally another disk)")
	flag.DurationVar(&cfg.Backup.Every, "backup-every", envDur("ARMADA_BACKUP_EVERY", 24*time.Hour), "how often to make automatic backups")
	flag.IntVar(&cfg.Backup.Keep, "backup-keep", 14, "how many automatic backups to keep in each place")
	flag.StringVar(&cfg.Backup.S3URL, "backup-s3-url", env("ARMADA_BACKUP_S3_URL", ""), "also upload automatic backups to S3-compatible storage: https://host/bucket/prefix/ (keys in ARMADA_BACKUP_S3_ACCESS_KEY and ARMADA_BACKUP_S3_SECRET_KEY)")
	encryptTo := flag.String("backup-encrypt-to", env("ARMADA_BACKUP_ENCRYPT_TO", ""), "encrypt automatic backups for these age recipients (age1..., comma-separated, or a file of them); required with -backup-s3-url")
	backupIdentity := flag.String("backup-identity", env("ARMADA_BACKUP_IDENTITY", ""), "with -restore or -verify-backup: the age identity file that decrypts an encrypted backup")
	flag.StringVar(&cfg.Backup.S3Region, "backup-s3-region", env("ARMADA_BACKUP_S3_REGION", "us-east-1"), "region for -backup-s3-url")
	flag.BoolVar(&cfg.VulnUpdates.Enabled, "vuln-updates", envBool("ARMADA_VULN_UPDATES", false), "download vulnerability data from osv.dev for the Linux distributions devices run, and keep it up to date (off: import it by hand)")
	flag.DurationVar(&cfg.VulnUpdates.Every, "vuln-updates-every", envDur("ARMADA_VULN_UPDATES_EVERY", 24*time.Hour), "how often to check for new vulnerability data (at least 1h)")
	flag.StringVar(&cfg.VulnUpdates.URL, "vuln-updates-url", env("ARMADA_VULN_UPDATES_URL", server.DefaultVulnUpdatesURL), "where to download vulnerability data: osv.dev's exports or a mirror with the same layout")
	flag.StringVar(&cfg.Central.URL, "central-url", env("ARMADA_CENTRAL_URL", ""), "report this server's overview to a central Armada server (its URL); the site token goes in ARMADA_CENTRAL_TOKEN")
	flag.DurationVar(&cfg.Central.Every, "central-every", envDur("ARMADA_CENTRAL_EVERY", 5*time.Minute), "how often to report to the central server")
	flag.BoolVar(&cfg.Screenshots, "screenshots", envBool("ARMADA_SCREENSHOTS", false), "allow remote screenshots (devices must also set allow_screenshots in their agent config)")
	flag.BoolVar(&cfg.Tunnels, "tunnels", envBool("ARMADA_TUNNELS", false), "allow remote support tunnels (devices must also list the targets in tunnel_targets in their agent config)")
	flag.DurationVar(&cfg.ScreenshotRetention, "screenshot-retention", envDur("ARMADA_SCREENSHOT_RETENTION", 7*24*time.Hour), "delete screenshots after this long")
	groupLabels := flag.String("group-labels", env("ARMADA_GROUP_LABELS", "customer,project"), "label keys the dashboard's customer/project picker offers, comma-separated")
	flag.StringVar(&cfg.OIDC.Issuer, "oidc-issuer", os.Getenv("ARMADA_OIDC_ISSUER"), "OpenID Connect issuer URL for single sign-on, e.g. https://accounts.google.com (ARMADA_OIDC_ISSUER)")
	flag.StringVar(&cfg.OIDC.ClientID, "oidc-client-id", os.Getenv("ARMADA_OIDC_CLIENT_ID"), "OIDC client ID (ARMADA_OIDC_CLIENT_ID)")
	flag.StringVar(&cfg.OIDC.RedirectURL, "oidc-redirect-url", os.Getenv("ARMADA_OIDC_REDIRECT_URL"), "OIDC redirect URL; default <public-url>/api/v1/auth/sso/callback")
	flag.StringVar(&cfg.OIDC.Name, "oidc-name", env("ARMADA_OIDC_NAME", ""), "name on the sign-in button, e.g. Google or Okta")
	oidcScopes := flag.String("oidc-scopes", env("ARMADA_OIDC_SCOPES", ""), "comma-separated scopes (default openid,email,profile; add groups if your provider needs it)")
	oidcDomains := flag.String("oidc-allowed-domains", env("ARMADA_OIDC_ALLOWED_DOMAINS", ""), "comma-separated email domains allowed to sign in with SSO")
	flag.StringVar(&cfg.OIDC.CreateRole, "oidc-create-role", env("ARMADA_OIDC_CREATE_ROLE", ""), "create unknown SSO users with this role (viewer, support, operator or admin); empty: only users an admin added")
	flag.StringVar(&cfg.OIDC.GroupsClaim, "oidc-groups-claim", env("ARMADA_OIDC_GROUPS_CLAIM", "groups"), "ID token claim with the user's groups")
	flag.StringVar(&cfg.SCIMDefaultRole, "scim-default-role", env("ARMADA_SCIM_DEFAULT_ROLE", "viewer"), "role of users your directory provisions over SCIM while no group mappings exist (with mappings, access comes only from mapped groups)")
	oidcGroupRoles := flag.String("oidc-group-roles", env("ARMADA_OIDC_GROUP_ROLES", ""), "map groups to roles, e.g. fleet-admins=admin,fleet-ops=operator,support=viewer; users in none can't sign in")
	flag.StringVar(&cfg.Profile, "profile", env("ARMADA_PROFILE", "standard"), "standard, or production: refuse to start with settings unsafe for production (plain HTTP, no backups or unencrypted ones, rollout approval off, the admin token on once admin users exist, checkpoints off) and make the setup check stricter (ARMADA_PROFILE)")
	flag.BoolVar(&cfg.AdminTokenDisabled, "disable-admin-token", envBool("ARMADA_DISABLE_ADMIN_TOKEN", false), "turn the admin token off once admin users exist, so every action is tied to a person (ARMADA_DISABLE_ADMIN_TOKEN)")
	rotateToken := flag.Bool("rotate-admin-token", false, "replace the generated admin token with a new one at startup (the old one stops working)")
	trusted := flag.String("trusted-proxies", env("ARMADA_TRUSTED_PROXIES", ""), "comma-separated IPs/CIDRs of reverse proxies whose X-Forwarded-* headers are trusted, e.g. 10.0.0.0/8 (ARMADA_TRUSTED_PROXIES)")
	flag.StringVar(&cfg.RolloutApproval, "rollout-approval", env("ARMADA_ROLLOUT_APPROVAL", "second-person"), "second-person: rollouts stop after their canary until someone other than their creator approves; off: no approval")
	flag.IntVar(&cfg.UnapprovedMaxPercent, "unapproved-max-percent", 10, "largest first stage a rollout may run before approval")
	flag.StringVar(&cfg.SMTPRelay.Host, "smtp-host", env("ARMADA_SMTP_HOST", ""), "SMTP relay for email alerts, including clients' email channels (ARMADA_SMTP_HOST)")
	smtpPort := flag.Int("smtp-port", 587, "SMTP relay port (587 STARTTLS, 465 TLS)")
	flag.StringVar(&cfg.SMTPRelay.Username, "smtp-username", env("ARMADA_SMTP_USERNAME", ""), "SMTP relay user name")
	flag.StringVar(&cfg.SMTPRelay.From, "smtp-from", env("ARMADA_SMTP_FROM", ""), "From address for relayed alert email, e.g. alerts@fleet.example.com")
	flag.Parse()
	limits, err := parseLabelLimits(*perLabel)
	if err != nil {
		return fmt.Errorf("-max-concurrent-updates-per: %w", err)
	}
	cfg.MaxConcurrentPerLabel = limits
	cfg.GroupLabels = nil
	for _, k := range strings.Split(*groupLabels, ",") {
		if k = strings.TrimSpace(k); k != "" {
			cfg.GroupLabels = append(cfg.GroupLabels, k)
		}
	}
	cfg.Central.Token = os.Getenv("ARMADA_CENTRAL_TOKEN") // environment only, never argv
	if cfg.Central.URL != "" && cfg.Central.Token == "" {
		return errors.New("-central-url needs the site token in ARMADA_CENTRAL_TOKEN (add the site on the central server's Sites page)")
	}
	if *encryptTo != "" {
		src := *encryptTo
		if !strings.HasPrefix(strings.TrimSpace(src), "age1") {
			b, err := os.ReadFile(src)
			if err != nil {
				return fmt.Errorf("-backup-encrypt-to: %w", err)
			}
			src = string(b)
		}
		rs, err := age.ParseRecipients(strings.NewReader(strings.ReplaceAll(src, ",", "\n")))
		if err != nil {
			return fmt.Errorf("-backup-encrypt-to: %w", err)
		}
		cfg.Backup.EncryptTo = rs
	}
	if cfg.Backup.S3URL != "" {
		if len(cfg.Backup.EncryptTo) == 0 {
			return errors.New("-backup-s3-url needs -backup-encrypt-to: backups hold the server's private keys, so they leave this machine encrypted (make a key with age-keygen)")
		}
		if !server.SecureURL(cfg.Backup.S3URL) {
			return errors.New("-backup-s3-url must be https (http only to localhost)")
		}
	}
	if cfg.VulnUpdates.Enabled && !server.SecureURL(cfg.VulnUpdates.URL) {
		return errors.New("-vuln-updates-url must be https (http only to localhost): the data isn't signed")
	}
	if cfg.VulnUpdates.Enabled && cfg.VulnUpdates.Every < time.Hour {
		return errors.New("-vuln-updates-every must be at least 1h")
	}
	if cfg.Central.URL != "" && !server.SecureURL(cfg.Central.URL) {
		return errors.New("-central-url must be https (http only to localhost): the site token travels with every report")
	}
	cfg.Backup.S3AccessKey = os.Getenv("ARMADA_BACKUP_S3_ACCESS_KEY") // environment only, never argv
	cfg.Backup.S3SecretKey = os.Getenv("ARMADA_BACKUP_S3_SECRET_KEY")
	if cfg.Backup.S3URL != "" && (cfg.Backup.S3AccessKey == "" || cfg.Backup.S3SecretKey == "") {
		return errors.New("-backup-s3-url needs ARMADA_BACKUP_S3_ACCESS_KEY and ARMADA_BACKUP_S3_SECRET_KEY in the environment")
	}
	cfg.SMTPRelay.Port = *smtpPort
	cfg.SMTPRelay.Password = os.Getenv("ARMADA_SMTP_PASSWORD") // environment only, never argv
	if cfg.SMTPRelay.Host != "" && cfg.SMTPRelay.From == "" {
		return errors.New("-smtp-from is required with -smtp-host")
	}
	if cfg.RolloutApproval == "off" || cfg.RolloutApproval == "none" {
		cfg.RolloutApproval = ""
	}
	var perr error
	if cfg.TrustedProxies, perr = server.ParseTrustedProxies(*trusted); perr != nil {
		return perr
	}
	// The client secret only comes from the environment, never argv (visible in ps).
	cfg.OIDC.ClientSecret = os.Getenv("ARMADA_OIDC_CLIENT_SECRET")
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	cfg.OIDC.Scopes, cfg.OIDC.AllowedDomains = split(*oidcScopes), split(*oidcDomains)
	for _, kv := range split(*oidcGroupRoles) {
		g, r, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("invalid -oidc-group-roles entry %q (want group=role)", kv)
		}
		if cfg.OIDC.GroupRoles == nil {
			cfg.OIDC.GroupRoles = map[string]string{}
		}
		cfg.OIDC.GroupRoles[strings.TrimSpace(g)] = strings.TrimSpace(r)
	}
	cfg.Android.RequireVerifiedBoot = !*allowUnverified
	cfg.Android.RequireAttestation = !*allowNoAttest
	cfg.Android.DisableDebugging = !*allowADB

	if *restoreFrom != "" || *verifyFile != "" {
		return restoreOrVerify(*restoreFrom, *verifyFile, cfg.DataDir, *backupIdentity)
	}

	if *migStatus {
		path := filepath.Join(cfg.DataDir, "armada.db")
		cur, pending, err := store.SchemaStatus(path)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("no database at %s yet; the first start creates schema version %d\n", path, store.LatestSchemaVersion())
			return nil
		} else if err != nil {
			return err
		}
		fmt.Printf("database: %s\nschema version: %d (this build: %d)\n", path, cur, store.LatestSchemaVersion())
		switch {
		case cur > store.LatestSchemaVersion():
			fmt.Println("the database is NEWER than this build: run a newer armada-server")
		case len(pending) == 0:
			fmt.Println("up to date")
		default:
			fmt.Println("pending (applied at next start, after an automatic backup):")
			for _, p := range pending {
				fmt.Println("  " + p)
			}
		}
		return nil
	}
	if *showVersion {
		fmt.Println("armada-server", version)
		return nil
	}

	var handler slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *jsonLogs {
		handler = slog.NewJSONHandler(os.Stderr, nil)
	}
	log := slog.New(handler)
	cfg.Logger = log
	cfg.MaxArtifactBytes = *maxArtifact << 20
	cfg.DefaultStrategy.StageDurationSeconds = int64(stageDur.Seconds())
	cfg.DefaultStrategy.Stages = nil
	for _, p := range strings.Split(*stages, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return fmt.Errorf("invalid -default-stages: %w", err)
		}
		cfg.DefaultStrategy.Stages = append(cfg.DefaultStrategy.Stages, n)
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if *rotateToken {
		if *adminToken != "" {
			return errors.New("-rotate-admin-token only applies to the generated token in <data-dir>/admin-token; change ARMADA_ADMIN_TOKEN yourself")
		}
		if err := os.Remove(filepath.Join(cfg.DataDir, "admin-token")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		log.Warn("admin token rotated: the old one no longer works")
	}
	if cfg.Android.PublicURL == "" && (cfg.OIDC.Issuer != "" || cfg.PasswordLogin) {
		log.Warn("-public-url is not set: single sign-on and passkeys stay off until it is")
	}
	if t := cfg.MetricsToken; t != "" && len(t) < 20 {
		return errors.New("-metrics-token must be at least 20 characters (e.g. openssl rand -hex 16)")
	}
	if !cfg.AdminTokenDisabled {
		tok, err := resolveAdminToken(*adminToken, cfg.DataDir, log)
		if err != nil {
			return err
		}
		cfg.AdminTokens = []string{tok}
	} else {
		log.Info("admin token disabled; sign in as an admin user")
	}

	if *tlsCert != "" {
		// Reloaded when the files change (e.g. after certbot renews) or on SIGHUP.
		sc, err := server.LoadServingCert(*tlsCert, *tlsKey, log)
		if err != nil {
			return err
		}
		cfg.ServingCert = sc
	}

	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	defer srv.Close()
	if m := srv.Migration(); len(m.Applied) > 0 {
		log.Info("database schema migrated", "from", m.From, "to", m.To, "applied", strings.Join(m.Applied, "; "), "backup", m.Backup)
	} else {
		log.Info("database schema up to date", "version", m.To)
	}

	if *debugListen != "" {
		if _, err := startDebug(*debugListen, log); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)

	hs := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if sc := cfg.ServingCert; sc != nil {
		hs.TLSConfig = &tls.Config{GetCertificate: sc.GetCertificate, MinVersion: tls.VersionTLS12}
		go sc.Watch(ctx, time.Minute)
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			for range hup {
				if err := sc.Reload(); err != nil {
					log.Warn("SIGHUP: TLS certificate not reloaded; still serving the previous one", "err", err)
				} else {
					log.Info("SIGHUP: TLS certificate reloaded")
				}
			}
		}()
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("armada-server listening", "addr", *listen, "version", version, "data_dir", cfg.DataDir, "tls", *tlsCert != "")
		if *tlsCert != "" {
			errc <- hs.ListenAndServeTLS("", "") // certificate from cfg.ServingCert
		} else {
			errc <- hs.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
	return nil
}

func resolveAdminToken(flagVal, dataDir string, log *slog.Logger) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	path := filepath.Join(dataDir, "admin-token")
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := "at_" + base64.RawURLEncoding.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	log.Info("generated admin token; use it to sign in to the dashboard and CLI", "file", path)
	fmt.Fprintf(os.Stderr, "\n  Admin token: %s\n\n", tok)
	return tok, nil
}

// restoreOrVerify handles -restore and -verify-backup.
func restoreOrVerify(restoreFrom, verifyFile, dataDir, identityFile string) error {
	if restoreFrom != "" && verifyFile != "" {
		return errors.New("use -restore or -verify-backup, not both")
	}
	name := restoreFrom + verifyFile
	var in io.Reader = os.Stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	var ids []byte
	if identityFile != "" {
		b, err := os.ReadFile(identityFile)
		if err != nil {
			return err
		}
		ids = b
	}
	in, err := server.MaybeDecrypt(in, ids)
	if err != nil {
		return err
	}
	if verifyFile != "" {
		info, err := server.VerifyBackup(in, "")
		if err != nil {
			return fmt.Errorf("backup check failed: %w", err)
		}
		fmt.Println("backup OK:", info)
		return nil
	}
	info, err := server.RestoreBackup(in, dataDir)
	if err != nil {
		return fmt.Errorf("restore failed: %w", err)
	}
	fmt.Printf("restored into %s: %s\nStart the server with -data-dir %s. Devices keep their keys and reconnect by themselves.\n", dataDir, info, dataDir)
	return nil
}

// parseLabelLimits reads "site=2,customer=10".
func parseLabelLimits(s string) (map[string]int, error) {
	out := map[string]int{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if k = strings.TrimSpace(k); !ok || k == "" || err != nil || n < 1 {
			return nil, fmt.Errorf("%q: want label=number, e.g. site=2", part)
		}
		out[k] = n
	}
	return out, nil
}
