package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

// Release trust on the device (see internal/trust). Until the device has a
// release root it checks releases against the server's single signing key,
// as before. Once it has one, taken from the release_root pin in its
// configuration or, without a pin, from the server the first time it
// offers one, every release must come with a manifest signed by a key that
// root delegates, and security versions never go down.
//
// The trust state lives in trust.json, apart from state.json, so starting
// over (removing state.json to enroll again, or recovering from a corrupt
// state) never drops the root and falls back to the weaker check. If
// trust.json can't be read the agent installs nothing until it can: it
// fails closed. Removing trust.json on purpose lets the device take a root
// again.

var rootPinRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type trustFile struct {
	mu    sync.Mutex
	path  string
	st    trust.State
	err   error // set if the file exists but can't be used
	write func(path string, b []byte) error
}

func loadTrustFile(dir string) *trustFile {
	tf := &trustFile{path: filepath.Join(dir, "trust.json"), write: writeFileDurable}
	b, err := os.ReadFile(tf.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		tf.err = fmt.Errorf("read %s: %w", tf.path, err)
	default:
		if err := json.Unmarshal(b, &tf.st); err != nil {
			tf.err = fmt.Errorf("%s is damaged (%v); fix or remove it to take the release root again", tf.path, err)
		}
	}
	return tf
}

// get returns a copy of the trust state (and why it can't be used, if so).
func (tf *trustFile) get() (trust.State, error) {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	return tf.st, tf.err
}

// update changes the state with fn and saves it durably if fn says it
// changed something. On a failed save the state is unchanged.
func (tf *trustFile) update(fn func(*trust.State) (bool, error)) error {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	if tf.err != nil {
		return tf.err
	}
	// Work on a deep copy: fn must not touch the live state if saving fails.
	var next trust.State
	b, _ := json.Marshal(tf.st)
	_ = json.Unmarshal(b, &next)
	changed, ferr := fn(&next)
	if changed {
		b, err := json.MarshalIndent(&next, "", "  ")
		if err != nil {
			return err
		}
		if err := tf.write(tf.path, b); err != nil {
			return fmt.Errorf("save %s: %w", tf.path, err)
		}
		tf.st = next
	}
	return ferr
}

// refreshTrust fetches the root chain and delegations from the server and
// moves the trust state forward. A server without release trust (older, or
// not set up) is not an error.
func (a *Agent) refreshTrust(ctx context.Context) error {
	var b trust.Bundle
	if err := a.client.do(ctx, http.MethodGet, "/api/v1/agent/trust", nil, &b); err != nil {
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != http.StatusNotFound {
			return errors.Join(fmt.Errorf("fetch release trust: %w", err), a.root().offerTrust(ctx, &trust.Bundle{}, a.signingKey()))
		}
		b = trust.Bundle{}
	}
	return errors.Join(a.trust.offer(&b, a.cfg.ReleaseRoot, a.Now(), a.log), a.root().offerTrust(ctx, &b, a.signingKey()))
}

// signingKey is the server's release-signing key: from the config, or
// taken at enrollment.
func (a *Agent) signingKey() string {
	if a.cfg.SigningPublicKey != "" {
		return a.cfg.SigningPublicKey
	}
	return a.state.get().SigningPublicKey
}

// offer moves the trust state forward with what the server offers.
func (tf *trustFile) offer(b *trust.Bundle, pin string, now time.Time, log *slog.Logger) error {
	return tf.update(func(st *trust.State) (bool, error) {
		had := st.Root
		changed, err := st.Update(b, pin, now)
		if errors.Is(err, trust.ErrNoRoot) && pin == "" {
			err = nil // nothing to take yet
		}
		if had == nil && st.Root != nil {
			log.Info("release root taken: releases must now be signed by its delegated keys", "root", st.Root.Hash(), "pinned", pin != "")
		}
		return changed, err
	})
}

// verifyRelease checks that an update may be installed before anything is
// downloaded: a manifest signed under the device's root (raising the
// package's security-version floor), or, for a device without a root, the
// server key's signature.
func (a *Agent) verifyRelease(ctx context.Context, u api.UpdateInstruction) error {
	st, err := a.trust.get()
	if err != nil {
		return fmt.Errorf("release trust unusable, refusing to install: %w", err)
	}
	if st.Active() || a.cfg.ReleaseRoot != "" || len(u.Manifest) > 0 || a.cfg.helper != nil {
		if err := a.refreshTrust(ctx); err != nil {
			a.log.Warn("release trust not refreshed", "err", err)
		}
	}
	return a.trust.check(u, a.cfg.ReleaseRoot, a.signingKey(), a.Now())
}

// check verifies an update against the trust state, or against the
// server's signing key while there is no release root.
func (tf *trustFile) check(u api.UpdateInstruction, pin, signingKey string, now time.Time) error {
	st, err := tf.get()
	if err != nil {
		return fmt.Errorf("release trust unusable, refusing to install: %w", err)
	}
	if !st.Active() {
		if pin != "" {
			return fmt.Errorf("release_root %s is pinned but the server doesn't offer it; refusing to install", pin)
		}
		return verifyLegacy(u, signingKey)
	}
	if len(u.Manifest) == 0 {
		return errors.New("release has no signed manifest and this device requires one (sign it with a delegated key); refusing to install")
	}
	var e trust.Envelope
	if err := json.Unmarshal(u.Manifest, &e); err != nil {
		return fmt.Errorf("release manifest: %w; refusing to install", err)
	}
	return tf.update(func(st *trust.State) (bool, error) {
		m, err := st.Verify(&e, now)
		if err != nil {
			return false, fmt.Errorf("release manifest: %w; refusing to install", err)
		}
		if msg := m.Matches(u.Package, u.Version, u.SHA256, u.Size); msg != "" {
			return false, errors.New(msg + "; refusing to install")
		}
		if u.Peripheral == nil && ((m.OS != "" && m.OS != runtime.GOOS) || (m.Arch != "" && m.Arch != runtime.GOARCH)) {
			return false, fmt.Errorf("release is for %s/%s, not this %s/%s device; refusing to install", m.OS, m.Arch, runtime.GOOS, runtime.GOARCH)
		}
		// Raise the floor before installing: if saving it fails, nothing is
		// installed, so the floor can never lag behind what is installed.
		return st.Accept(m), nil
	})
}

// doctorTrust reports the device's release trust.
func doctorTrust(cfg *Config, now time.Time, add func(status, title, detail, fix string)) {
	tf := loadTrustFile(cfg.rootDir())
	st, err := tf.get()
	switch {
	case err != nil:
		add(DoctorFail, "Release trust", err.Error()+". Updates are refused until this is fixed.",
			"Restore "+tf.path+" from a backup, or remove it so the device takes the release root again.")
		return
	case !st.Active() && cfg.ReleaseRoot != "":
		add(DoctorInfo, "Release trust", "release_root is pinned to "+cfg.ReleaseRoot+"; the agent takes it from the server at its next start or update.", "")
		return
	case !st.Active():
		add(DoctorInfo, "Release trust", "Releases are checked against the server's signing key (the server has no release root, or the agent hasn't asked yet).", "")
		return
	}
	detail := "Releases must be signed under release root " + st.Root.Hash()
	var d trust.Delegations
	if st.Delegations == nil || json.Unmarshal(st.Delegations.Signed, &d) != nil {
		add(DoctorWarn, "Release trust", detail+", but no release keys are delegated yet: updates are refused.",
			"On the server: armadactl trust delegate.")
		return
	}
	detail += fmt.Sprintf(" by %d delegated key(s) (version %d, until %s)", len(d.Keys), d.Version, d.Expires.Format("2006-01-02"))
	if len(st.SecurityVersions) > 0 {
		b, _ := json.Marshal(st.SecurityVersions)
		detail += "; security versions " + string(b)
	}
	switch left := d.Expires.Sub(now); {
	case left <= 0:
		add(DoctorFail, "Release trust", detail+". The delegations have expired: updates are refused.", "On the server: armadactl trust delegate (needs the root key).")
	case left < 14*24*time.Hour:
		add(DoctorWarn, "Release trust", detail+". The delegations expire soon.", "On the server: armadactl trust delegate (needs the root key).")
	default:
		add(DoctorOK, "Release trust", detail+".", "")
	}
}
