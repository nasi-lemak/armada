// Package server implements the Armada control plane: the agent protocol,
// the admin REST API, the rollout engine and the embedded dashboard.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/attestation"
	"github.com/nasi-lemak/armada/internal/eventchain"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/store"
	"github.com/nasi-lemak/armada/web"
	"github.com/nasi-lemak/armada/web/installer"
)

// Config configures a Server.
type Config struct {
	clock func() time.Time // tests: the time, from the start on

	DataDir           string
	AdminTokens       []string
	HeartbeatInterval time.Duration
	// OfflineAfter is how long without a heartbeat before a device shows as offline.
	OfflineAfter time.Duration
	// PeripheralOfflineAfter is the same for peripherals, which gateways report less often.
	PeripheralOfflineAfter time.Duration
	// MaxConcurrentUpdates caps devices updating at once across the fleet;
	// 0: no limit.
	MaxConcurrentUpdates int
	// StepUpWindow is how recently a dashboard user must have signed in or
	// confirmed who they are for sensitive operations (0 turns it off).
	StepUpWindow time.Duration
	// StepUpBulkDevices: bulk operations over more devices than this need
	// a step-up too (0: only the always-sensitive ones).
	StepUpBulkDevices int
	// MaxConcurrentPerLabel caps devices updating at once that share a
	// label value, e.g. {"site": 2}.
	MaxConcurrentPerLabel map[string]int
	// UpdateTimeout fails updates stuck downloading/installing for this long.
	UpdateTimeout time.Duration
	// ActionTTL: a remote action not delivered within this long expires
	// (requests may ask for less or more).
	ActionTTL time.Duration
	// ActionLease: an action sent to an agent that acknowledges actions is
	// handed out again if the acknowledgement doesn't arrive within this.
	ActionLease time.Duration
	// ActionResultTimeout: an action received (or, for agents that don't
	// acknowledge, sent) this long ago without a result is marked unknown.
	ActionResultTimeout time.Duration
	// NotifyWorkers caps alert notifications being sent at once (one per
	// channel at a time).
	NotifyWorkers int
	// NotifyMaxAttempts and NotifyMaxAge: a notification not delivered
	// after this many attempts or this long is dead-lettered.
	NotifyMaxAttempts int
	NotifyMaxAge      time.Duration
	// NotifyRetryBase and NotifyRetryMax shape the backoff between attempts.
	NotifyRetryBase time.Duration
	NotifyRetryMax  time.Duration
	// EngineInterval is how often rollouts are evaluated.
	EngineInterval time.Duration
	// MaxArtifactBytes caps release uploads.
	MaxArtifactBytes int64
	// EventRetention bounds the activity log.
	EventRetention time.Duration
	// CheckpointEvery is how often the activity log's head is signed (if
	// anything happened); 0 turns checkpoints off. CheckpointDir, if set,
	// is a folder (best on other storage) each checkpoint is appended to.
	CheckpointEvery time.Duration
	CheckpointDir   string
	// Syslog forwards every activity-log event to a syslog collector
	// (a SIEM), see SyslogConfig.
	Syslog SyslogConfig
	// DeviceKeyMaxAge, if set, rotates device keys older than this.
	DeviceKeyMaxAge time.Duration
	// DeviceCloneAction is what happens when a device's identity comes
	// into question (two copies checking in, different hardware):
	// "alert" (the default) raises an alert; "block" also refuses the
	// device until an admin clears it.
	DeviceCloneAction string
	// DeviceHardwareKeys is api.HardwareKeysOptional (the default) or
	// HardwareKeysRequired, which refuses devices not bound to a hardware key.
	DeviceHardwareKeys string
	// HistoryResolution is how often a sample of each check/metric is kept (0 disables history).
	HistoryResolution time.Duration
	// HistoryRawRetention keeps full-resolution samples; older data is kept as hourly summaries.
	HistoryRawRetention time.Duration
	// HistoryRetention is how long hourly summaries are kept.
	HistoryRetention time.Duration
	// PushHold is how long an agent's long-poll is held open (0 disables
	// push). Keep it under any proxy's idle timeout.
	PushHold time.Duration
	// PasswordLogin allows email and password sign-in (default true). Turn
	// it off when everyone uses single sign-on; the admin token still works.
	PasswordLogin bool
	// Require2FA makes password users set up an authenticator before they
	// can do anything else. Single sign-on users are exempt (their identity
	// provider handles it).
	Require2FA bool
	// AdminTokenDisabled turns the admin token off, so every action is tied
	// to a person who went through SSO, 2FA and SCIM rules. New refuses to
	// start without an enabled admin user.
	AdminTokenDisabled bool
	// SMTPRelay sends email for channels that don't name their own server,
	// including every client email channel. Empty Host means none.
	SMTPRelay api.EmailConfig
	// ReportBrand names the sender of customer reports (your company or product).
	ReportBrand string
	// Backups: automatic backups go to BackupDir and/or S3-compatible
	// storage every BackupEvery, keeping the newest BackupKeep.
	Backup BackupConfig
	// VulnUpdates downloads vulnerability data from osv.dev (off by default).
	VulnUpdates VulnUpdatesConfig
	// Screenshots allows the screenshot action (devices must allow it too);
	// images are kept for ScreenshotRetention.
	Screenshots         bool
	ScreenshotRetention time.Duration
	// Tunnels allows remote support tunnels (devices must list the
	// targets they allow in tunnel_targets too).
	Tunnels bool
	// CustomerLabel is the device label that says which customer owns a
	// device; it changes only through a transfer ("" turns that off).
	CustomerLabel string
	// Version is this server's version, reported to a central server.
	Version string
	// MetricsToken, if set, lets a Prometheus scraper read /metrics without
	// signing in as a user.
	MetricsToken string
	// Central, if set, is a central Armada server this one reports to as a site.
	Central CentralConfig
	// GroupLabels are the label keys the dashboard's picker offers, e.g.
	// customer and project.
	GroupLabels []string
	// ServingCert is the certificate the server serves itself (-tls-cert),
	// reloaded when its files change. Nil behind a reverse proxy.
	ServingCert *ServingCert
	// CheckPublicCert checks the certificate -public-url presents (hourly)
	// when the server doesn't terminate TLS itself.
	CheckPublicCert bool
	// TrustedProxies are reverse proxies whose X-Forwarded-For/-Proto/-Host
	// headers are believed. Headers from anyone else are ignored.
	TrustedProxies []*net.IPNet
	// Profile is ProfileStandard (or empty) or ProfileProduction, which
	// refuses to start with settings unsafe for production.
	Profile string
	// RolloutApproval "second-person" stops every rollout after its first
	// (canary) stage until someone other than its creator approves it.
	// Empty turns approval off.
	RolloutApproval string
	// UnapprovedMaxPercent is the largest first stage that may run before
	// approval (default 10). Larger first stages wait for approval.
	UnapprovedMaxPercent int
	// SCIMDefaultRole is the role of users the directory provisions, unless
	// their groups map to another (default viewer).
	SCIMDefaultRole string
	// TOTPIssuer is the name authenticator apps show (default "Armada").
	TOTPIssuer string
	// OIDC configures single sign-on; empty Issuer disables it.
	OIDC OIDCConfig
	// SessionTTL is how long a dashboard sign-in lasts without activity.
	SessionTTL time.Duration
	// DefaultStrategy is used for deployments created without one (including auto-deploys).
	DefaultStrategy api.Strategy
	Logger          *slog.Logger

	// Android.
	Android AndroidConfig
}

// AndroidConfig controls Android enrollment, licensing and provisioning.
type AndroidConfig struct {
	// AgentPackage is the Android agent's application ID. Its attested keys
	// must be created by this package, and it is the only Android package
	// served publicly for provisioning downloads.
	AgentPackage string
	// AdminReceiver is the agent's DeviceAdminReceiver class, used in the
	// provisioning QR code (e.g. ".AdminReceiver").
	AdminReceiver string
	// RequireAttestation rejects Android enrollments without hardware key attestation.
	RequireAttestation bool
	// RequireVerifiedBoot rejects devices with an unlocked bootloader or modified OS.
	RequireVerifiedBoot bool
	// RequireStrongBox requires keys in a dedicated security chip rather than the TEE.
	RequireStrongBox bool
	// ExtraRootsPEM adds attestation roots (tests or private PKI).
	ExtraRootsPEM []byte
	// StatusFile, for servers without internet access, is a downloaded copy
	// of Google's revocation list; it's re-read when it changes and used
	// instead of StatusURL.
	StatusFile string
	// StatusURL is Google's attestation revocation list; empty disables checking.
	StatusURL string
	// DisableDebugging tells agents to turn off USB debugging.
	DisableDebugging bool
	// PublicURL is the server URL devices use (for provisioning QR codes).
	// If empty it is derived from the request.
	PublicURL string
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		DataDir:                "./data",
		HeartbeatInterval:      30 * time.Second,
		OfflineAfter:           2 * time.Minute,
		PeripheralOfflineAfter: 20 * time.Minute,
		UpdateTimeout:          time.Hour,
		ActionTTL:              7 * 24 * time.Hour,
		ActionLease:            2 * time.Minute,
		ActionResultTimeout:    6 * time.Hour,
		NotifyWorkers:          8,
		StepUpWindow:           10 * time.Minute,
		StepUpBulkDevices:      25,
		CustomerLabel:          "customer",
		NotifyMaxAttempts:      20,
		NotifyMaxAge:           24 * time.Hour,
		NotifyRetryBase:        10 * time.Second,
		NotifyRetryMax:         30 * time.Minute,
		EngineInterval:         10 * time.Second,
		MaxArtifactBytes:       2 << 30,
		EventRetention:         30 * 24 * time.Hour,
		CheckpointEvery:        time.Hour,
		HistoryResolution:      5 * time.Minute,
		HistoryRawRetention:    72 * time.Hour,
		HistoryRetention:       90 * 24 * time.Hour,
		SessionTTL:             12 * time.Hour,
		PasswordLogin:          true,
		TOTPIssuer:             "Armada",
		ReportBrand:            "Armada",
		GroupLabels:            []string{"customer", "project"},
		SCIMDefaultRole:        api.RoleViewer,
		PushHold:               50 * time.Second,
		DefaultStrategy: api.Strategy{
			Stages:               []int{5, 25, 50, 100},
			StageDurationSeconds: 15 * 60,
			AutoAdvance:          true,
			MaxFailureRate:       0.2,
			MinSamples:           3,
		},
		Android: AndroidConfig{
			AgentPackage:        "dev.armada.agent",
			AdminReceiver:       ".AdminReceiver",
			RequireAttestation:  true,
			RequireVerifiedBoot: true,
			StatusURL:           attestation.GoogleStatusURL,
			DisableDebugging:    true,
		},
	}
}

// Server is the Armada control plane.
type Server struct {
	flush        func() error // the database, to disk; tests replace it
	blind        blindSpots
	editMu       sync.Mutex // one edit of a rule, profile, schedule, … at a time
	bulkMu       sync.Mutex // guards what follows; also held while a repeatable operation gets on record
	bulkUnsaved  []*api.BulkOperation
	bulkFault    func() // called before each device's change; tests
	lock         *dirLock
	stageCutoffs sync.Map // deployment ID -> stageCutoff (see progression.go)
	stageSizing  stageSizing
	// offerMu serialises new update offers while a concurrency limit
	// applies, so two check-ins can't both take the last slot.
	offerMu sync.Mutex
	// trustMu serialises changes to the release root and delegations;
	// trustCache holds the checked set-up for a little while.
	trustMu      sync.Mutex
	trustCache   atomic.Pointer[cachedTrust]
	configSince  sync.Map // device ID, key and state -> when a config problem was first seen (config alerts)
	driftNoted   sync.Map // device ID, key and message -> time.Time of the last drift event
	cfg          Config
	store        *store.Store
	signKey      ed25519.PrivateKey
	deviceMACKey []byte             // for device sessions; derived from signKey
	auditKey     ed25519.PrivateKey // signs activity log checkpoints; derived from signKey
	pubKey       ed25519.PublicKey
	log          *slog.Logger
	now          func() time.Time
	artifactDir  string

	licenseKey  ed25519.PrivateKey
	verifier    *attestation.Verifier
	revocations *attestation.RevocationList
	challenges  *challengeStore

	history      historyState
	logins       loginLimiter
	outbox       outboxState
	notifyClient *http.Client
	// clientNotifyClient sends client-configured webhooks: public HTTPS
	// addresses only, checked at connect time.
	clientNotifyClient *http.Client
	// allowPrivateClientTargets lets tests point client webhooks at
	// httptest servers on 127.0.0.1.
	allowPrivateClientTargets bool
	push                      *pushHub
	caches                    cacheSet // site artifact caches
	forecasts                 forecastCache
	tunnels                   *tunnelHub
	vulns                     vulnState
	chunks                    chunkIndexes
	secrets                   *secretBox
	mfa                       mfaChallenges
	passkeys                  passkeyState
	closeOnce                 sync.Once
	// serverCert tracks checks of the server's own TLS certificate.
	serverCert serverCertState
	// serverCertRoots overrides the system roots for the public-URL check (tests).
	serverCertRoots *x509.CertPool
	// Certificate renewal policies: when they last ran, and one run at a time.
	certPolicyMu      sync.Mutex
	certPolicyLastRun time.Time
	certPolicyRunMu   sync.Mutex
	adminSeen         struct {
		sync.Mutex
		m map[string]time.Time
	}
	sso *ssoState
	bg  sync.WaitGroup // background work Close waits for
	// bgCtx ends when the server closes, for background work that may take
	// long and can be cut short.
	bgCtx  context.Context
	stopBg context.CancelFunc

	vulnFeeds       vulnFeeds
	vulnFeedClient  *http.Client
	vulnFeedBackoff time.Duration
	vulnScan        vulnScanState
	// hooks delivers events to event webhooks.
	hooks eventHookState
	// apiRoutes is the admin API's route table, for the OpenAPI document.
	apiRoutes []apiRoute
	// backupMu allows one automatic backup at a time.
	backupMu sync.Mutex
	// central is how pushes to the central server (-central-url) are doing.
	central centralState
	// metrics counts requests, check-ins and engine passes for /metrics.
	metrics *metrics
	// eventChain is the last check of the activity log's hash chain.
	eventChain eventChainState
	// checkpoints signs and exports activity log checkpoints.
	checkpoints checkpointState
	// forward sends activity-log events to a syslog collector.
	forward forwardState
}

// New opens the data directory (creating the database and signing key if
// needed) and returns a ready Server.
func New(cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if len(cfg.AdminTokens) == 0 && !cfg.AdminTokenDisabled {
		return nil, errors.New("at least one admin token is required (or disable it once admin users exist)")
	}
	if err := rollout.ValidateStrategy(&cfg.DefaultStrategy); err != nil {
		return nil, fmt.Errorf("default rollout strategy: %w", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if err := checkRestoreMarker(cfg.DataDir); err != nil {
		return nil, err
	}
	lock, err := lockDataDir(cfg.DataDir, cfg.Logger)
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			lock.release()
		}
	}()
	artifactDir := filepath.Join(cfg.DataDir, "artifacts")
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "armada.db"))
	if err != nil {
		return nil, err
	}
	if err := checkServerKeys(context.Background(), st, cfg.DataDir); err != nil {
		st.Close()
		return nil, err
	}
	key, err := loadOrCreateSigningKey(filepath.Join(cfg.DataDir, "signing.key"))
	if err != nil {
		st.Close()
		return nil, err
	}
	// Licenses use their own key so a leak of one key does not compromise the other.
	licKey, err := loadOrCreateSigningKey(filepath.Join(cfg.DataDir, "license.key"))
	if err != nil {
		st.Close()
		return nil, err
	}
	switch cfg.Profile {
	case "", ProfileStandard:
		cfg.Profile = ProfileStandard
	case ProfileProduction:
		users, err := st.ListUsers(context.Background())
		if err != nil {
			st.Close()
			return nil, err
		}
		if problems := productionProblems(cfg, users); len(problems) > 0 {
			st.Close()
			return nil, profileError(problems)
		}
		if !cfg.AdminTokenDisabled {
			cfg.Logger.Warn("production profile: the admin token is on until the first admin user exists; then restart with -disable-admin-token")
		}
	default:
		st.Close()
		return nil, fmt.Errorf("profile must be standard or production, not %q", cfg.Profile)
	}
	if cfg.AdminTokenDisabled {
		cfg.AdminTokens = nil
		users, err := st.ListUsers(context.Background())
		if err != nil {
			st.Close()
			return nil, err
		}
		ok := false
		for _, u := range users {
			ok = ok || (u.Role == api.RoleAdmin && !u.Disabled && !u.NoGroupAccess)
		}
		if !ok {
			st.Close()
			return nil, errors.New("the admin token can't be disabled until an enabled admin user exists (add one under Users first)")
		}
	}
	secrets, err := loadSecretBox(filepath.Join(cfg.DataDir, "secrets.key"))
	if err != nil {
		st.Close()
		return nil, err
	}
	if err := noteServerKeys(context.Background(), st, cfg.DataDir, cfg.Logger); err != nil {
		st.Close()
		return nil, err
	}
	removeLeftovers(cfg, artifactDir, cfg.Logger)
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = "Armada"
	}
	switch cfg.DeviceCloneAction {
	case "":
		cfg.DeviceCloneAction = CloneAlert
	case CloneAlert, CloneBlock:
	default:
		st.Close()
		return nil, fmt.Errorf("device clone action must be alert or block, not %q", cfg.DeviceCloneAction)
	}
	switch cfg.DeviceHardwareKeys {
	case "":
		cfg.DeviceHardwareKeys = api.HardwareKeysOptional
	case api.HardwareKeysOptional, api.HardwareKeysRequired:
	default:
		st.Close()
		return nil, fmt.Errorf("device hardware keys must be optional or required, not %q", cfg.DeviceHardwareKeys)
	}
	deviceMACKey, err := hkdf.Key(sha256.New, key.Seed(), nil, "armada device sessions v1", 32)
	if err != nil {
		st.Close()
		return nil, err
	}
	if cfg.RolloutApproval != "" && cfg.RolloutApproval != "second-person" {
		st.Close()
		return nil, fmt.Errorf("rollout approval must be second-person or off, not %q", cfg.RolloutApproval)
	}
	if cfg.UnapprovedMaxPercent <= 0 {
		cfg.UnapprovedMaxPercent = 10
	}
	if cfg.SCIMDefaultRole == "" {
		cfg.SCIMDefaultRole = api.RoleViewer
	}
	if !validRole(cfg.SCIMDefaultRole) {
		st.Close()
		return nil, fmt.Errorf("invalid SCIM default role %q", cfg.SCIMDefaultRole)
	}
	revocations := &attestation.RevocationList{}
	verifier, err := attestation.NewVerifier(cfg.Android.ExtraRootsPEM, revocations.IsRevoked)
	if err != nil {
		st.Close()
		return nil, err
	}
	s := &Server{
		cfg:          cfg,
		store:        st,
		signKey:      key,
		deviceMACKey: deviceMACKey,
		auditKey:     eventchain.DeriveKey(key.Seed()),
		pubKey:       key.Public().(ed25519.PublicKey),
		log:          cfg.Logger,
		now:          func() time.Time { return time.Now().UTC() },
		artifactDir:  artifactDir,
		licenseKey:   licKey,
		verifier:     verifier,
		revocations:  revocations,
		challenges:   newChallengeStore(),
		push:         newPushHub(),
		tunnels:      newTunnelHub(),
		metrics:      newMetrics(),
		secrets:      secrets,
		flush:        st.Flush,
		lock:         lock,
	}
	if cfg.OIDC.Issuer != "" {
		if s.sso, err = newSSO(cfg.OIDC); err != nil {
			st.Close()
			return nil, err
		}
	}
	s.history.last = map[string]time.Time{}
	s.notifyClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: noTLSDowngrade}
	s.clientNotifyClient = s.newClientNotifyClient()
	s.bgCtx, s.stopBg = context.WithCancel(context.Background())
	s.vulnFeedClient = &http.Client{CheckRedirect: noTLSDowngrade} // vulnGet bounds the time
	s.vulnFeedBackoff = 2 * time.Second
	def := DefaultConfig()
	if s.cfg.NotifyWorkers < 1 {
		s.cfg.NotifyWorkers = def.NotifyWorkers
	}
	if s.cfg.NotifyMaxAttempts < 1 {
		s.cfg.NotifyMaxAttempts = def.NotifyMaxAttempts
	}
	if s.cfg.NotifyMaxAge <= 0 {
		s.cfg.NotifyMaxAge = def.NotifyMaxAge
	}
	if s.cfg.NotifyRetryBase <= 0 {
		s.cfg.NotifyRetryBase = def.NotifyRetryBase
	}
	s.cfg.MaxConcurrentUpdates = max(s.cfg.MaxConcurrentUpdates, 0)
	s.cfg.StepUpWindow, s.cfg.StepUpBulkDevices = max(s.cfg.StepUpWindow, 0), max(s.cfg.StepUpBulkDevices, 0)
	for k, n := range s.cfg.MaxConcurrentPerLabel {
		if n <= 0 || k == "" {
			delete(s.cfg.MaxConcurrentPerLabel, k)
		}
	}
	if s.cfg.NotifyRetryMax < s.cfg.NotifyRetryBase {
		s.cfg.NotifyRetryMax = max(def.NotifyRetryMax, s.cfg.NotifyRetryBase)
	}
	if s.cfg.CheckpointDir != "" {
		if err := os.MkdirAll(s.cfg.CheckpointDir, 0o755); err != nil {
			st.Close()
			return nil, fmt.Errorf("checkpoint folder: %w", err)
		}
	}
	if cfg.clock != nil {
		s.now = cfg.clock
	}
	if err := s.loadBlindSpot(context.Background(), s.now()); err != nil {
		st.Close()
		return nil, err
	}
	if err := s.recoverBulk(context.Background()); err != nil {
		st.Close()
		return nil, fmt.Errorf("interrupted bulk operations: %w", err)
	}
	s.checkpoints.exported = -1
	s.startOutbox()
	if err := s.startEventHooks(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.startForwarder(); err != nil {
		s.Close()
		return nil, err
	}
	started = true
	return s, nil
}

// Close releases resources.
// Close is safe to call more than once.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closeAllTunnels()
		s.push.close()
		s.stopBg()
		s.bg.Wait()
		s.stopOutbox()
		s.stopEventHooks()
		s.stopForwarder()
		err = s.store.Close()
		s.lock.release()
	})
	return err
}

// PublicKey returns the base64 release-signing public key.
func (s *Server) PublicKey() string { return base64.StdEncoding.EncodeToString(s.pubKey) }

func loadOrCreateSigningKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("signing key %s is corrupt", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
	if err := writeFileDurable(path, []byte(enc)); err != nil {
		return nil, err
	}
	return priv, nil
}

// Handler returns the HTTP handler for the whole server.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Unlike /healthz, which says that the process runs (restarting it
	// wouldn't free a full disk), this says whether it can do its work.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if p := s.storageProblem(); p != "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready", "problem": p})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	// Device onboarding (public: the agent binary is not secret; enrollment still needs a token).
	mux.HandleFunc("GET /install.sh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		_, _ = w.Write(installer.Shell)
	})
	mux.HandleFunc("GET /install.ps1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(installer.PowerShell)
	})
	mux.HandleFunc("GET /api/v1/agent/download", s.handleAgentDownload)
	mux.HandleFunc("POST /api/v1/agent/challenge", s.handleChallenge)
	mux.HandleFunc("GET /api/v1/license/jwks", s.handleJWKS)

	// Agent protocol.
	mux.HandleFunc("POST /api/v1/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		offerGzip(w, r)
		s.handleEnroll(w, r)
	})
	mux.Handle("POST /api/v1/agent/heartbeat", s.deviceAuth(s.handleHeartbeat))
	mux.Handle("POST /api/v1/agent/updates", s.deviceAuth(s.handleUpdateReport))
	mux.Handle("POST /api/v1/agent/actions/ack", s.deviceAuth(s.handleActionAck))
	mux.Handle("GET /api/v1/agent/releases/{id}/artifact", s.deviceAuth(s.handleAgentArtifact))
	mux.Handle("GET /api/v1/agent/cache/artifacts/{sha256}", s.deviceAuth(s.handleCacheArtifact))
	mux.Handle("POST /api/v1/agent/actions/{id}/result", s.deviceAuth(s.handleActionResult))
	mux.Handle("GET /api/v1/agent/wait", s.deviceAuth(s.handleAgentWait))
	mux.Handle("GET /api/v1/agent/whoami", s.deviceAuth(func(w http.ResponseWriter, r *http.Request, dev *api.Device) {
		writeJSON(w, http.StatusOK, api.AgentWhoami{DeviceID: dev.ID, Name: dev.Name, Lifecycle: dev.Lifecycle, ServerTime: s.now().UTC()})
	}))
	mux.Handle("GET /api/v1/agent/session", s.deviceKeyAuth(s.handleSessionChallenge))
	mux.Handle("POST /api/v1/agent/session", s.deviceKeyAuth(s.handleSession))
	mux.Handle("PUT /api/v1/agent/hardware-key", s.deviceKeyAuth(s.handleBindHardwareKey))
	mux.Handle("GET /api/v1/agent/releases/{id}/chunks", s.deviceAuth(s.handleAgentChunks))
	mux.Handle("POST /api/v1/agent/license", s.deviceAuth(s.handleLicense))
	mux.Handle("GET /api/v1/agent/trust", s.deviceAuth(s.handleAgentTrust))
	mux.Handle("PUT /api/v1/agent/actions/{id}/attachment", s.deviceAuth(s.handleActionAttachment))
	mux.Handle("GET /api/v1/agent/tunnels/{id}", s.deviceAuth(s.handleAgentTunnel))
	mux.Handle("GET /api/v1/agent/tunnels/{id}/conns/{conn}", s.deviceAuth(s.handleAgentTunnelConn))

	// Admin API. Each route states the least role it needs and whether users
	// limited to some devices (client accounts) may use it.
	const scopedOK, fleetOnly = true, false
	s.apiRoutes = s.apiRoutes[:0]
	route := func(minRole string, scoped bool, pattern string, h http.HandlerFunc) {
		perm := routePermissions[pattern]
		name := handlerName(h)
		if kind, ok := strings.CutPrefix(pattern, "PUT /api/v1/"); ok && editables[kind] != nil {
			limit := int64(maxJSONBody)
			if kind == "config-profiles/{id}" {
				limit = 4 * maxConfigBytes
			}
			h = s.guardEdit(editables[kind], limit, h)
		}
		mux.Handle(pattern, gzipResponses(s.guard(minRole, scoped, perm, h)))
		s.apiRoutes = append(s.apiRoutes, apiRoute{pattern: pattern, minRole: minRole, clients: scoped, permission: perm, handler: name})
	}
	viewer := func(scoped bool, pattern string, h http.HandlerFunc) { route(api.RoleViewer, scoped, pattern, h) }
	operator := func(scoped bool, pattern string, h http.HandlerFunc) { route(api.RoleOperator, scoped, pattern, h) }
	admin := func(pattern string, h http.HandlerFunc) { route(api.RoleAdmin, fleetOnly, pattern, h) }

	mux.Handle("GET /metrics", s.metricsAuth(s.guard(api.RoleViewer, fleetOnly, "", s.handleMetrics)))
	mux.HandleFunc("POST /api/v1/sites/report", s.handleSiteReport) // site servers, with a site token
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/2fa", s.handleTwoFactorLogin)
	mux.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	mux.HandleFunc("GET /api/v1/auth/sso/login", s.handleSSOLogin)
	mux.HandleFunc("GET /api/v1/auth/sso/callback", s.handleSSOCallback)
	mux.HandleFunc("POST /api/v1/auth/sso/exchange", s.handleSSOExchange)
	scim := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.scimAuth(h)) }
	scim("GET /scim/v2/ServiceProviderConfig", s.handleSCIMServiceProviderConfig)
	scim("GET /scim/v2/ResourceTypes", s.handleSCIMResourceTypes)
	scim("GET /scim/v2/Schemas", s.handleSCIMSchemas)
	scim("GET /scim/v2/Users", s.handleSCIMListUsers)
	scim("POST /scim/v2/Users", s.handleSCIMCreateUser)
	scim("GET /scim/v2/Users/{id}", s.handleSCIMGetUser)
	scim("PUT /scim/v2/Users/{id}", s.handleSCIMReplaceUser)
	scim("PATCH /scim/v2/Users/{id}", s.handleSCIMPatchUser)
	scim("DELETE /scim/v2/Users/{id}", s.handleSCIMDeleteUser)
	scim("GET /scim/v2/Groups", s.handleSCIMListGroups)
	scim("POST /scim/v2/Groups", s.handleSCIMCreateGroup)
	scim("GET /scim/v2/Groups/{id}", s.handleSCIMGetGroup)
	scim("PUT /scim/v2/Groups/{id}", s.handleSCIMReplaceGroup)
	scim("PATCH /scim/v2/Groups/{id}", s.handleSCIMPatchGroup)
	scim("DELETE /scim/v2/Groups/{id}", s.handleSCIMDeleteGroup)
	mux.HandleFunc("POST /api/v1/auth/passkey/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/passkey/finish", s.handlePasskeyLoginFinish)
	mux.HandleFunc("POST /api/v1/auth/2fa/passkey/begin", s.handlePasskeyTwoFactorBegin)
	mux.HandleFunc("POST /api/v1/auth/2fa/passkey/finish", s.handlePasskeyTwoFactorFinish)
	viewer(scopedOK, "GET /api/v1/me/passkeys", s.handleListPasskeys)
	viewer(scopedOK, "POST /api/v1/me/passkeys/register/begin", s.handlePasskeyRegisterBegin)
	viewer(scopedOK, "POST /api/v1/me/passkeys/register/finish", s.handlePasskeyRegisterFinish)
	viewer(scopedOK, "DELETE /api/v1/me/passkeys/{id}", s.stepUp("remove a passkey", s.handleDeletePasskey))
	viewer(scopedOK, "POST /api/v1/me/2fa/setup", s.handleTwoFactorSetup)
	viewer(scopedOK, "POST /api/v1/me/2fa/enable", s.handleTwoFactorEnable)
	viewer(scopedOK, "POST /api/v1/me/2fa/disable", s.handleTwoFactorDisable)
	viewer(scopedOK, "POST /api/v1/me/2fa/recovery-codes", s.handleRecoveryCodes)
	viewer(scopedOK, "POST /api/v1/auth/logout", s.handleLogout)
	viewer(scopedOK, "POST /api/v1/auth/step-up", s.handleStepUp)
	viewer(scopedOK, "POST /api/v1/auth/step-up/passkey/begin", s.handleStepUpPasskeyBegin)
	viewer(scopedOK, "POST /api/v1/auth/step-up/passkey/finish", s.handleStepUpPasskeyFinish)
	viewer(scopedOK, "GET /api/v1/me", s.handleMe)
	viewer(scopedOK, "POST /api/v1/me/password", s.handleChangePassword)
	viewer(scopedOK, "GET /api/v1/me/sessions", s.handleListMySessions)
	viewer(scopedOK, "DELETE /api/v1/me/sessions/{id}", s.handleEndMySession)
	viewer(scopedOK, "GET /api/v1/me/tokens", s.handleListMyTokens)
	viewer(scopedOK, "POST /api/v1/me/tokens", s.stepUp("create an API token", s.handleCreateMyToken))
	viewer(scopedOK, "DELETE /api/v1/me/tokens/{id}", s.handleDeleteMyToken)

	viewer(scopedOK, "GET /api/v1/summary", s.handleSummary)
	viewer(scopedOK, "GET /api/v1/search", s.handleSearch)
	viewer(scopedOK, "GET /api/v1/devices", s.handleListDevices)
	viewer(scopedOK, "GET /api/v1/devices/{id}", s.handleGetDevice)
	viewer(scopedOK, "GET /api/v1/devices/{id}/history", s.handleDeviceHistory)
	viewer(scopedOK, "GET /api/v1/devices/{id}/forecasts", s.handleDeviceForecasts)
	viewer(scopedOK, "GET /api/v1/devices/{id}/actions", s.handleListActions)
	operator(scopedOK, "GET /api/v1/actions/{id}/attachment", s.handleGetAttachment)
	operator(scopedOK, "PATCH /api/v1/devices/{id}", s.handlePatchDevice)
	support := func(scoped bool, pattern string, h http.HandlerFunc) { route(api.RoleSupport, scoped, pattern, h) }
	support(scopedOK, "POST /api/v1/devices/{id}/actions", s.handleCreateAction)
	support(scopedOK, "POST /api/v1/devices/{id}/wake", s.handleWakeDevice)
	support(scopedOK, "GET /api/v1/devices/{id}/support-bundle", s.handleSupportBundle)
	operator(scopedOK, "POST /api/v1/devices/{id}/rotate-key", s.handleRotateKey)
	operator(fleetOnly, "POST /api/v1/devices/{id}/tunnels", s.handleCreateTunnel)
	viewer(scopedOK, "GET /api/v1/tunnels", s.handleListTunnels)
	viewer(scopedOK, "GET /api/v1/tunnels/{id}", s.handleGetTunnel)
	operator(scopedOK, "DELETE /api/v1/tunnels/{id}", s.handleCloseTunnel)
	operator(fleetOnly, "GET /api/v1/tunnels/{id}/connect", s.handleTunnelConnect)
	viewer(scopedOK, "GET /api/v1/devices/{id}/software", s.handleDeviceSoftware)
	viewer(scopedOK, "GET /api/v1/devices/{id}/vulnerabilities", s.handleDeviceVulns)
	viewer(scopedOK, "GET /api/v1/vulnerabilities", s.handleFleetVulns)
	viewer(scopedOK, "GET /api/v1/vulnerabilities/status", s.handleVulnStatus)
	admin("POST /api/v1/vulnerabilities/import", s.stepUp("import vulnerability data", s.handleVulnImport))
	admin("POST /api/v1/vulnerabilities/update", s.handleVulnUpdate)
	operator(fleetOnly, "DELETE /api/v1/devices/{id}", s.handleDeleteDevice)
	operator(fleetOnly, "POST /api/v1/devices/{id}/lifecycle", s.handleSetLifecycle)
	operator(fleetOnly, "POST /api/v1/devices/{id}/replace", s.handleReplaceDevice)
	viewer(scopedOK, "GET /api/v1/devices/{id}/snapshots", s.handleListSnapshots)
	viewer(scopedOK, "GET /api/v1/devices/{id}/snapshots/{sid}", s.handleGetSnapshot)
	operator(scopedOK, "POST /api/v1/devices/{id}/snapshots", s.handleTakeSnapshot)
	operator(scopedOK, "DELETE /api/v1/devices/{id}/snapshots/{sid}", s.handleDeleteSnapshot)
	operator(fleetOnly, "POST /api/v1/devices/{id}/restore", s.handleRestoreDevice)
	admin("POST /api/v1/devices/{id}/hardware-key/reset", s.stepUp("unbind a device from its hardware key", s.handleResetHardwareKey))
	admin("POST /api/v1/devices/{id}/identity/clear", s.stepUp("clear a device identity alert", s.handleClearIdentity))
	admin("POST /api/v1/devices/{id}/transfer", s.stepUp("move a device to another customer", s.handleTransferDevice))
	// Bulk operations: every device is checked as if changed on its own.
	operator(scopedOK, "POST /api/v1/bulk", s.handleBulk)
	// Certificates: anyone sees their devices'; operators on a device
	// renew it and install its certificate (checked per device).
	viewer(scopedOK, "GET /api/v1/certificates", s.handleListCerts)
	viewer(scopedOK, "GET /api/v1/certificates/csrs", s.handleDownloadCSRs)
	operator(scopedOK, "POST /api/v1/certificates/renew", s.handleRenewCerts)
	operator(scopedOK, "POST /api/v1/certificates/upload", s.handleUploadCerts)
	operator(scopedOK, "POST /api/v1/certificates/email", s.handleEmailCSRs)
	operator(scopedOK, "POST /api/v1/certificates/{device}/{target}/cancel", s.handleCancelRenewal)
	// Renewal policies follow the client-alert rules: admins manage all,
	// client operators their client's.
	viewer(scopedOK, "GET /api/v1/cert-policies", s.handleListCertPolicies)
	operator(scopedOK, "POST /api/v1/cert-policies", s.handleCreateCertPolicy)
	operator(scopedOK, "PUT /api/v1/cert-policies/{id}", s.handleUpdateCertPolicy)
	operator(scopedOK, "DELETE /api/v1/cert-policies/{id}", s.handleDeleteCertPolicy)
	operator(scopedOK, "POST /api/v1/cert-policies/{id}/run", s.handleRunCertPolicy)
	viewer(scopedOK, "GET /api/v1/bulk", s.handleListBulk)
	viewer(scopedOK, "GET /api/v1/bulk/{id}", s.handleGetBulk)
	viewer(scopedOK, "GET /api/v1/events", s.handleListEvents)
	viewer(scopedOK, "GET /api/v1/events/types", s.handleEventTypes)
	admin("GET /api/v1/events/integrity", s.handleEventIntegrity)
	admin("POST /api/v1/offboarding", s.stepUp("offboard a customer", s.handleOffboard))
	admin("GET /api/v1/offboarding/export", s.handleOffboardExport)
	admin("POST /api/v1/events/integrity", s.handleCheckEventIntegrity)
	admin("GET /api/v1/events/checkpoints", s.handleListCheckpoints)
	admin("POST /api/v1/events/checkpoints", s.handleMakeCheckpoint)
	admin("GET /api/v1/events/chain", s.handleEventChain)
	viewer(scopedOK, "GET /api/v1/devices/{id}/timeline", s.handleDeviceTimeline)
	viewer(scopedOK, "GET /api/v1/registrations", s.handleListRegistrations)
	viewer(scopedOK, "GET /api/v1/labels", s.handleLabels)
	viewer(scopedOK, "GET /api/v1/groupings", s.handleGroupings)
	viewer(scopedOK, "GET /api/v1/insights", s.handleInsights)
	viewer(scopedOK, "GET /api/v1/forecasts", s.handleForecasts)
	viewer(scopedOK, "GET /api/v1/attention", s.handleAttention)
	viewer(scopedOK, "GET /api/v1/devices/{id}/outages", s.handleDeviceOutages)
	viewer(scopedOK, "GET /api/v1/openapi.json", s.handleOpenAPI)
	viewer(scopedOK, "GET /api/v1/event-hooks", s.handleListHooks)
	operator(scopedOK, "POST /api/v1/event-hooks", s.handleCreateHook)
	operator(scopedOK, "PUT /api/v1/event-hooks/{id}", s.handleUpdateHook)
	operator(scopedOK, "DELETE /api/v1/event-hooks/{id}", s.handleDeleteHook)
	operator(scopedOK, "POST /api/v1/event-hooks/{id}/test", s.handleTestHook)
	viewer(scopedOK, "GET /api/v1/event-hooks/{id}/deliveries", s.handleListHookDeliveries)
	viewer(scopedOK, "GET /api/v1/event-hooks/{id}/deliveries/{delivery}", s.handleGetHookDelivery)
	operator(scopedOK, "POST /api/v1/event-hooks/{id}/deliveries/retry", s.handleRetryHookDeliveries)
	operator(scopedOK, "POST /api/v1/event-hooks/{id}/deliveries/{delivery}/retry", s.handleRetryHookDelivery)
	viewer(scopedOK, "GET /api/v1/scheduled-actions", s.handleListSchedules)
	operator(scopedOK, "POST /api/v1/scheduled-actions", s.handleCreateSchedule)
	operator(scopedOK, "PUT /api/v1/scheduled-actions/{id}", s.handleUpdateSchedule)
	operator(scopedOK, "POST /api/v1/scheduled-actions/{id}/run", s.handleRunSchedule)
	operator(scopedOK, "DELETE /api/v1/scheduled-actions/{id}", s.handleDeleteSchedule)
	operator(scopedOK, "POST /api/v1/registrations/import", s.handleImportRegistrations)
	operator(scopedOK, "DELETE /api/v1/registrations/{serial}", s.handleDeleteRegistration)
	viewer(scopedOK, "GET /api/v1/alerts", s.handleListAlerts)
	// Reports: anyone, about the devices they can see. Schedules follow
	// the client-alert rules (admins manage all; client operators theirs).
	viewer(scopedOK, "GET /api/v1/reports", s.handleReport)
	viewer(scopedOK, "GET /api/v1/report-schedules", s.handleListReportSchedules)
	operator(scopedOK, "POST /api/v1/report-schedules", s.handleCreateReportSchedule)
	operator(scopedOK, "DELETE /api/v1/report-schedules/{id}", s.handleDeleteReportSchedule)
	operator(scopedOK, "POST /api/v1/report-schedules/{id}/send", s.handleSendReportNow)
	route(api.RoleSupport, scopedOK, "POST /api/v1/alerts/{id}/ack", s.handleAckAlert)
	route(api.RoleSupport, scopedOK, "POST /api/v1/alerts/ack", s.handleBulkAck)
	viewer(scopedOK, "GET /api/v1/incidents", s.handleListIncidents)
	viewer(scopedOK, "GET /api/v1/incidents/{alert}", s.handleGetIncident)
	route(api.RoleSupport, scopedOK, "POST /api/v1/incidents/{alert}/notes", s.handleAddIncidentNote)
	viewer(fleetOnly, "GET /api/v1/groups", s.handleListGroups)
	operator(fleetOnly, "POST /api/v1/groups", s.handleSaveGroup)
	operator(fleetOnly, "PUT /api/v1/groups/{id}", s.handleSaveGroup)
	operator(fleetOnly, "DELETE /api/v1/groups/{id}", s.handleDeleteGroup)
	viewer(fleetOnly, "GET /api/v1/self-healing", s.handleListSelfHealing)
	operator(fleetOnly, "POST /api/v1/self-healing", s.handleSaveSelfHealing)
	operator(fleetOnly, "PUT /api/v1/self-healing/{id}", s.handleSaveSelfHealing)
	operator(fleetOnly, "DELETE /api/v1/self-healing/{id}", s.handleDeleteSelfHealing)
	viewer(scopedOK, "GET /api/v1/runbooks", s.handleListRunbooks)
	viewer(scopedOK, "GET /api/v1/runbooks/{name}", s.handleGetRunbook)
	operator(scopedOK, "POST /api/v1/alerts/{id}/unack", s.handleUnackAlert)
	// Maintenance: fleet operators manage all; client operators their
	// client's (checked per object in the handlers).
	viewer(scopedOK, "GET /api/v1/maintenance", s.handleListMaintenance)
	operator(scopedOK, "POST /api/v1/maintenance", s.handleCreateMaintenance)
	operator(scopedOK, "POST /api/v1/maintenance/{id}/end", s.handleEndMaintenance)
	operator(scopedOK, "DELETE /api/v1/maintenance/{id}", s.handleDeleteMaintenance)
	// Planned servicing: plans like maintenance; the support role on a
	// device records work on it (checked per object in the handlers).
	viewer(scopedOK, "GET /api/v1/servicing", s.handleServicing)
	viewer(scopedOK, "GET /api/v1/devices/{id}/servicing", s.handleDeviceServicing)
	viewer(scopedOK, "GET /api/v1/service-plans", s.handleListServicePlans)
	operator(scopedOK, "POST /api/v1/service-plans", s.handleCreateServicePlan)
	operator(scopedOK, "PUT /api/v1/service-plans/{id}", s.handleUpdateServicePlan)
	operator(scopedOK, "DELETE /api/v1/service-plans/{id}", s.handleDeleteServicePlan)
	support(scopedOK, "POST /api/v1/service-records", s.handleCreateServiceRecords)
	operator(scopedOK, "DELETE /api/v1/service-records/{id}", s.handleDeleteServiceRecord)
	viewer(scopedOK, "GET /api/v1/history/checks", s.handleHistoryChecks)
	viewer(scopedOK, "GET /api/v1/history/compare", s.handleHistoryCompare)
	viewer(fleetOnly, "GET /api/v1/history/fleet", s.handleFleetHistory)

	operator(scopedOK, "POST /api/v1/tokens", s.handleCreateToken)
	operator(fleetOnly, "GET /api/v1/tokens", s.handleListTokens)
	operator(fleetOnly, "DELETE /api/v1/tokens/{id}", s.handleRevokeToken)
	operator(fleetOnly, "POST /api/v1/android/provisioning", s.handleProvisioning)

	viewer(fleetOnly, "GET /api/v1/releases", s.handleListReleases)
	viewer(fleetOnly, "GET /api/v1/releases/{id}", s.handleGetRelease)
	operator(fleetOnly, "GET /api/v1/releases/{id}/artifact", s.handleAdminArtifact)
	viewer(fleetOnly, "GET /api/v1/artifact-caches", s.handleListCaches)
	admin("POST /api/v1/artifact-caches", s.handleAddCache)
	admin("DELETE /api/v1/artifact-caches/{id}", s.handleDeleteCache)
	operator(fleetOnly, "POST /api/v1/releases", s.handleUploadRelease)
	operator(fleetOnly, "DELETE /api/v1/releases/{id}", s.handleDeleteRelease)
	viewer(fleetOnly, "GET /api/v1/deployments", s.handleListDeployments)
	viewer(fleetOnly, "GET /api/v1/deployments/{id}", s.handleGetDeployment)
	operator(fleetOnly, "POST /api/v1/deployments", s.handleCreateDeployment)
	operator(fleetOnly, "POST /api/v1/deployments/preview", s.handlePreviewDeployment)
	operator(fleetOnly, "POST /api/v1/deployments/{id}/{op}", s.handleDeploymentOp)
	viewer(fleetOnly, "GET /api/v1/freezes", s.handleListFreezes)
	operator(fleetOnly, "POST /api/v1/freezes", s.handleCreateFreeze)
	operator(fleetOnly, "POST /api/v1/freezes/{id}/lift", s.handleLiftFreeze)
	viewer(fleetOnly, "GET /api/v1/config/drift", s.handleConfigDrift)
	viewer(fleetOnly, "GET /api/v1/config-profiles", s.handleListConfigProfiles)
	viewer(fleetOnly, "GET /api/v1/config-profiles/{id}", s.handleGetConfigProfile)
	operator(fleetOnly, "POST /api/v1/config-profiles", s.handlePutConfigProfile)
	operator(fleetOnly, "POST /api/v1/config-profiles/preview", s.handlePreviewConfigProfile)
	operator(fleetOnly, "POST /api/v1/config-profiles/{id}/trial/finish", s.handleFinishConfigTrial)
	operator(fleetOnly, "POST /api/v1/config-profiles/{id}/trial/undo", s.handleUndoConfigTrial)
	operator(fleetOnly, "PUT /api/v1/config-profiles/{id}", s.handlePutConfigProfile)
	operator(fleetOnly, "DELETE /api/v1/config-profiles/{id}", s.handleDeleteConfigProfile)
	viewer(fleetOnly, "GET /api/v1/config-profiles/{id}/versions", s.handleListConfigVersions)
	viewer(fleetOnly, "GET /api/v1/config-profiles/{id}/versions/{version}", s.handleGetConfigVersion)
	viewer(fleetOnly, "GET /api/v1/config-profiles/{id}/versions/{version}/diff", s.handleDiffConfigVersion)
	operator(fleetOnly, "POST /api/v1/config-profiles/{id}/versions/{version}/restore", s.handleRestoreConfigVersion)
	viewer(fleetOnly, "GET /api/v1/monitors", s.handleListMonitors)
	operator(fleetOnly, "POST /api/v1/monitors", s.handleCreateMonitor)
	operator(fleetOnly, "PUT /api/v1/monitors/{id}", s.handleUpdateMonitor)
	operator(fleetOnly, "DELETE /api/v1/monitors/{id}", s.handleDeleteMonitor)
	viewer(scopedOK, "GET /api/v1/alert-rules", s.handleListAlertRules)
	viewer(fleetOnly, "GET /api/v1/apps", s.handleListApps)

	admin("GET /api/v1/signing-key", s.handleSigningKey)
	viewer(fleetOnly, "GET /api/v1/trust", s.handleTrustStatus)
	admin("PUT /api/v1/trust/root", s.stepUp("change the release root", s.handlePutTrustRoot))
	admin("PUT /api/v1/trust/delegations", s.stepUp("change the release signing keys", s.handlePutTrustDelegations))
	admin("GET /api/v1/backup", s.stepUp("download a backup (it holds the server's keys)", s.handleBackup))
	admin("GET /api/v1/backup/status", s.handleBackupStatus)
	admin("GET /api/v1/setup-check", s.handleSetupCheck)
	admin("GET /api/v1/sites", s.handleListSites)
	admin("POST /api/v1/sites", s.stepUp("add a site", s.handleCreateSite))
	admin("DELETE /api/v1/sites/{id}", s.handleDeleteSite)
	admin("POST /api/v1/sites/{id}/token", s.stepUp("make a new site token", s.handleRotateSiteToken))
	admin("POST /api/v1/sites/{id}/import", s.handleImportSnapshot)
	admin("GET /api/v1/site/snapshot", s.handleSiteSnapshot)
	admin("GET /api/v1/site/central", s.handleCentralStatus)
	admin("POST /api/v1/backup/run", s.handleRunBackup)
	// Rules and channels: admins manage all; client operators manage their
	// client's (checked per object in the handlers).
	viewer(scopedOK, "GET /api/v1/channels", s.handleListChannels)
	operator(scopedOK, "POST /api/v1/channels", s.handleSaveChannel)
	operator(scopedOK, "PUT /api/v1/channels/{id}", s.handleSaveChannel)
	operator(scopedOK, "DELETE /api/v1/channels/{id}", s.handleDeleteChannel)
	operator(scopedOK, "POST /api/v1/channels/{id}/test", s.handleTestChannel)
	viewer(scopedOK, "GET /api/v1/notifications", s.handleListDeliveries)
	viewer(scopedOK, "GET /api/v1/notifications/{id}", s.handleGetDelivery)
	operator(scopedOK, "POST /api/v1/notifications/{id}/retry", s.handleRetryDelivery)
	operator(scopedOK, "POST /api/v1/alert-rules", s.handleSaveAlertRule)
	operator(scopedOK, "PUT /api/v1/alert-rules/{id}", s.handleSaveAlertRule)
	operator(scopedOK, "DELETE /api/v1/alert-rules/{id}", s.handleDeleteAlertRule)
	admin("PUT /api/v1/apps/{package}", s.handlePutApp)
	admin("DELETE /api/v1/apps/{package}", s.handleDeleteApp)
	admin("GET /api/v1/group-mappings", s.handleListGroupMappings)
	admin("POST /api/v1/group-mappings", s.stepUp("change sign-in group mappings", s.handlePutGroupMapping))
	admin("PUT /api/v1/group-mappings/{id}", s.stepUp("change sign-in group mappings", s.handlePutGroupMapping))
	admin("DELETE /api/v1/group-mappings/{id}", s.stepUp("change sign-in group mappings", s.handleDeleteGroupMapping))
	admin("GET /api/v1/scim/tokens", s.handleListSCIMTokens)
	admin("POST /api/v1/scim/tokens", s.stepUp("create a provisioning token", s.handleCreateSCIMToken))
	admin("DELETE /api/v1/scim/tokens/{id}", s.handleDeleteSCIMToken)
	admin("GET /api/v1/users", s.handleListUsers)
	admin("POST /api/v1/users", s.stepUp("add a user", s.handleCreateUser))
	admin("PATCH /api/v1/users/{id}", s.stepUp("change a user's access", s.handlePatchUser))
	admin("DELETE /api/v1/users/{id}", s.stepUp("delete a user", s.handleDeleteUser))

	// Dashboard.
	static, _ := fs.Sub(web.FS, "static")
	mux.Handle("GET /", securityHeaders(http.FileServerFS(static)))

	return logRequests(s.log, s.metrics, s.durable(mux))
}

// ---- auth ----

type ctxKey int

const deviceCtxKey ctxKey = 1

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

// deviceAuth serves a device: its key, and a session if it is bound to a
// hardware key.
func (s *Server) deviceAuth(next func(http.ResponseWriter, *http.Request, *api.Device)) http.Handler {
	return s.deviceKeyAuth(func(w http.ResponseWriter, r *http.Request, dev *api.Device) {
		if s.proved(w, r, dev) {
			next(w, r, dev)
		}
	})
}

// deviceKeyAuth wants the device key alone. Only the requests that get a
// session use it directly.
func (s *Server) deviceKeyAuth(next func(http.ResponseWriter, *http.Request, *api.Device)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offerGzip(w, r)
		tok := bearer(r)
		if tok == "" {
			writeError(w, http.StatusUnauthorized, "device key required")
			return
		}
		dev, err := s.store.GetDeviceByKeyHash(r.Context(), hashSecret(tok))
		if errors.Is(err, store.ErrNotFound) {
			// The device's newly issued key: using it completes the
			// rotation, and the old key stops working.
			if dev, err = s.store.CompleteKeyRotation(r.Context(), hashSecret(tok), s.now()); err == nil {
				s.event(r.Context(), "device.key_rotated", dev.ID, "", dev.Name+" now uses a new key; the old one no longer works")
			}
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unknown device key")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		if s.cfg.DeviceCloneAction == CloneBlock {
			if a, err := s.store.IdentityAlert(r.Context(), dev.ID); err != nil {
				s.internalError(w, err)
				return
			} else if a != nil {
				refuseIdentity(w, a.Reason)
				return
			}
		}
		next(w, r, dev)
	})
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func newID(prefix string) string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + idEncoding.EncodeToString(b)
}

func newSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(b)
}

// ---- engine ----

// Run evaluates rollouts until ctx is cancelled.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.EngineInterval)
	defer t.Stop()
	lastPrune := time.Time{}
	lastRevocations := time.Time{}
	var statusFileMod time.Time
	for {
		if f := s.cfg.Android.StatusFile; f != "" {
			if fi, err := os.Stat(f); err != nil {
				if statusFileMod.IsZero() || time.Since(lastRevocations) > 12*time.Hour {
					lastRevocations = time.Now()
					s.log.Warn("attestation revocation list file unreadable", "file", f, "err", err)
				}
			} else if !fi.ModTime().Equal(statusFileMod) {
				statusFileMod = fi.ModTime()
				if err := s.loadRevocationFile(f); err != nil {
					s.log.Warn("could not load attestation revocation list file", "file", f, "err", err)
				} else {
					s.log.Info("attestation revocation list loaded from file", "file", f, "revoked", s.revocations.Len(), "file_time", fi.ModTime())
				}
			}
		} else if s.cfg.Android.StatusURL != "" && time.Since(lastRevocations) > 12*time.Hour {
			lastRevocations = time.Now()
			fctx, cancel := context.WithTimeout(ctx, time.Minute)
			if err := s.revocations.Fetch(fctx, s.notifyClient, s.cfg.Android.StatusURL); err != nil && ctx.Err() == nil {
				s.log.Warn("could not refresh attestation revocation list; will retry", "err", err)
				lastRevocations = time.Now().Add(-11 * time.Hour) // retry in an hour
			} else if err == nil {
				s.log.Info("attestation revocation list refreshed", "revoked", s.revocations.Len())
			}
			cancel()
		}
		tickStart := time.Now()
		err := s.Tick(ctx)
		s.metrics.observeTick(time.Since(tickStart), err)
		if err != nil && ctx.Err() == nil {
			s.log.Error("rollout engine tick failed", "err", err)
		}
		if time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			s.pruneAttachments()
			if err := s.store.PruneOutages(ctx, s.now().Add(-s.cfg.HistoryRetention)); err != nil && ctx.Err() == nil {
				s.log.Error("prune outages failed", "err", err)
			}
			if pruned, err := s.store.PruneEvents(ctx, s.now().Add(-s.cfg.EventRetention)); err != nil && ctx.Err() == nil {
				s.log.Error("prune events failed", "err", err)
			} else if pruned && s.cfg.CheckpointEvery > 0 {
				// Attest the chain's new start right away.
				if _, err := s.makeCheckpoint(ctx); err != nil && ctx.Err() == nil && !errors.As(err, new(errChainBroken)) {
					s.log.Error("activity log checkpoint failed", "err", err)
				}
			}
			if err := s.store.PruneNotificationOutbox(ctx, time.Now().Add(-outboxDeliveredRetention), time.Now().Add(-outboxDeadRetention)); err != nil && ctx.Err() == nil {
				s.log.Error("prune notification outbox failed", "err", err)
			}
			if err := s.store.PruneHookOutbox(ctx, time.Now().Add(-hookDeliveredRetention), time.Now().Add(-outboxDeadRetention)); err != nil && ctx.Err() == nil {
				s.log.Error("prune webhook outbox failed", "err", err)
			}
			if err := s.pruneFreezes(ctx, s.now()); err != nil && ctx.Err() == nil {
				s.log.Error("prune rollout freezes failed", "err", err)
			}
			s.eventChainTick(ctx) // daily, and on start
			s.keyAgeTick(ctx)
		}
		s.checkpointTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs one evaluation pass over all running deployments.
func (s *Server) Tick(ctx context.Context) error {
	now := s.now()
	if err := s.noteAlive(ctx, now); err != nil {
		return err // nothing below could be recorded, and none of it would be sure
	}
	if err := s.saveBulk(ctx); err != nil {
		return err
	}
	if err := s.startScheduled(ctx, now); err != nil {
		return err
	}
	stale, err := s.store.FailStaleUpdates(ctx, now.Add(-s.patience(now, s.cfg.UpdateTimeout)), now)
	if err != nil {
		return err
	}
	for _, u := range stale {
		s.event(ctx, "update.failed", u.DeviceID, u.DeploymentID, fmt.Sprintf("%s %s update %s", u.Package, u.Version, u.Message))
	}
	if err := s.sweepActions(ctx, now); err != nil {
		return err
	}
	s.sweepTunnels(ctx, now)
	deps, err := s.store.ListDeployments(ctx, api.DeploymentRunning)
	if err != nil {
		return err
	}
	for _, d := range deps {
		if err := s.evaluateDeployment(ctx, d, now); err != nil {
			return err
		}
	}
	if err := s.evaluateTrials(ctx, now); err != nil {
		return err
	}
	if err := s.scheduleTick(ctx, now); err != nil {
		return err
	}
	if err := s.evaluateAlerts(ctx, now); err != nil {
		return err
	}
	if err := s.escalateAlerts(ctx, now); err != nil {
		return err
	}
	if err := s.flushHeld(ctx, now); err != nil {
		return err
	}
	if err := s.reportTick(ctx, now); err != nil {
		return err
	}
	if err := s.certPolicyTick(ctx, now); err != nil {
		return err
	}
	s.serverCertTick(ctx, now)
	s.backupTick(ctx, now)
	s.centralTick(ctx, now)
	s.vulnFeedTick(ctx, now)
	if err := s.vulnScanTick(ctx, now); err != nil {
		return err
	}
	if err := s.store.PruneSessions(ctx, now); err != nil {
		return err
	}
	if err := s.store.PruneBulkOperations(ctx, now.Add(-bulkRetention)); err != nil {
		return err
	}
	return s.historyTick(ctx, now)
}

// loadRevocationFile replaces the revocation list with a file's contents
// (the JSON Google publishes, copied in by hand on an offline network).
func (s *Server) loadRevocationFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.revocations.Load(f)
}

// Migration reports what opening the database did to its schema.
func (s *Server) Migration() store.MigrationInfo { return s.store.Migration() }
