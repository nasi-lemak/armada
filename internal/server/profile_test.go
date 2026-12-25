package server

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/nasi-lemak/armada/internal/api"
)

// productionConfig is a config the production profile accepts.
func productionConfig(t *testing.T, dir string) Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DataDir = dir
	cfg.AdminTokens = []string{admin}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.Profile = ProfileProduction
	cfg.Android.PublicURL = "https://fleet.example.com"
	proxies, err := ParseTrustedProxies("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedProxies = proxies
	cfg.RolloutApproval = "second-person"
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Backup = BackupConfig{Dir: t.TempDir(), EncryptTo: []age.Recipient{id.Recipient()}}
	return cfg
}

func TestProductionProfile(t *testing.T) {
	dir := t.TempDir()
	// A new server: the admin token may stay on until there's an admin user.
	s, err := New(productionConfig(t, dir))
	if err != nil {
		t.Fatalf("a safe config was refused: %v", err)
	}
	rep, err := s.setupCheck(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	last := rep.Checks[len(rep.Checks)-1]
	if rep.Profile != ProfileProduction || last.ID != "profile" || last.Status != api.SetupOK {
		t.Errorf("setup check: profile %q, profile check %+v", rep.Profile, last)
	}
	// Stricter: no copy of the activity log off the server fails.
	for _, c := range rep.Checks {
		if c.ID == "audit-copy" && (c.Status != api.SetupFail || !strings.Contains(c.Detail, "production profile requires")) {
			t.Errorf("audit copy under the production profile: %+v", c)
		}
	}
	if err := s.store.CreateUser(context.Background(), &api.User{ID: "usr_1", Email: "ops@example.com", Role: api.RoleAdmin}, "x"); err != nil {
		t.Fatal(err)
	}
	s.Close()

	refused := func(name string, mod func(*Config), want string) {
		t.Helper()
		cfg := productionConfig(t, dir)
		cfg.AdminTokenDisabled = true // an admin user exists now
		mod(&cfg)
		s, err := New(cfg)
		if err == nil {
			s.Close()
			t.Errorf("%s: started", name)
			return
		}
		if !strings.Contains(err.Error(), "production profile refuses") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", name, err, want)
		}
	}
	refused("admin token on with an admin user", func(c *Config) { c.AdminTokenDisabled = false }, "-disable-admin-token")
	refused("no public URL", func(c *Config) { c.Android.PublicURL = "" }, "-public-url isn't set")
	refused("plain HTTP", func(c *Config) { c.Android.PublicURL = "http://fleet.example.com" }, "isn't HTTPS")
	refused("loopback", func(c *Config) { c.Android.PublicURL = "https://127.0.0.1:8443" }, "this machine only")
	refused("no TLS, no proxy", func(c *Config) { c.TrustedProxies = nil }, "-tls-cert")
	refused("approval off", func(c *Config) { c.RolloutApproval = "" }, "-rollout-approval")
	refused("no backups", func(c *Config) { c.Backup = BackupConfig{} }, "backups are off")
	refused("unencrypted backups", func(c *Config) { c.Backup.EncryptTo = nil }, "-backup-encrypt-to")
	refused("checkpoints off", func(c *Config) { c.CheckpointEvery = 0 }, "checkpoints are off")
	// Every problem is listed at once.
	cfg := productionConfig(t, dir)
	cfg.Android.PublicURL, cfg.RolloutApproval = "http://x.example.com", ""
	if _, err := New(cfg); err == nil || strings.Count(err.Error(), "\n  - ") != 3 {
		t.Errorf("several problems: %v", err)
	}

	// With everything fixed it starts again.
	cfg = productionConfig(t, dir)
	cfg.AdminTokenDisabled = true
	s, err = New(cfg)
	if err != nil {
		t.Fatalf("fixed config: %v", err)
	}
	s.Close()

	// Unknown profiles are refused; the standard profile starts with anything.
	cfg = productionConfig(t, dir)
	cfg.Profile = "prod"
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "standard or production") {
		t.Errorf("unknown profile: %v", err)
	}
	st, _ := setup(t)
	if st.cfg.Profile != ProfileStandard {
		t.Errorf("default profile %q", st.cfg.Profile)
	}
	if c := st.checkProfile(); c.Status != api.SetupInfo || !strings.Contains(c.Fix, "-profile production") {
		t.Errorf("standard profile check: %+v", c)
	}
}

func TestProductionStrict(t *testing.T) {
	for _, tc := range []struct {
		in   api.SetupCheck
		want string
	}{
		{api.SetupCheck{ID: "two-factor", Status: api.SetupWarn}, api.SetupFail},
		{api.SetupCheck{ID: "two-factor", Status: api.SetupInfo}, api.SetupInfo}, // no users yet
		{api.SetupCheck{ID: "audit-copy", Status: api.SetupInfo}, api.SetupFail},
		{api.SetupCheck{ID: "backups", Status: api.SetupWarn}, api.SetupFail},
		{api.SetupCheck{ID: "tls", Status: api.SetupWarn}, api.SetupFail},
		{api.SetupCheck{ID: "tls", Status: api.SetupInfo}, api.SetupInfo},
		{api.SetupCheck{ID: "agents", Status: api.SetupWarn}, api.SetupWarn},
		{api.SetupCheck{ID: "backups", Status: api.SetupOK}, api.SetupOK},
	} {
		if got := productionStrict(tc.in); got.Status != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.in.ID, tc.in.Status, got.Status, tc.want)
		}
	}
}
