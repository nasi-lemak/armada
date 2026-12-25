package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey"
)

// Hardware-bound device key (ADR-8). With hardware_key in the config the
// agent makes a signing key in the device's TPM and has the server bind the
// device to it. From then on its device key is worth nothing without a
// session, which takes a signature by the TPM. The session is only ever in
// memory, so a copy of the state directory or the disk can't check in.

// hardwareKeyFile is what is kept of the key: the TPM's wrapped form, apart
// from state.json so that an agent too old to know it leaves it alone.
const hardwareKeyFile = "hardware-key.json"

type savedHardwareKey struct {
	hwkey.Key
	// BoundTo is the device ID the server bound to it ("" if none yet).
	BoundTo string `json:"bound_to,omitempty"`
}

// readHardwareKey reads the saved key (nil if there is none).
func readHardwareKey(stateDir string) (*savedHardwareKey, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, hardwareKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var k savedHardwareKey
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", hardwareKeyFile, err)
	}
	return &k, nil
}

func (o *localOps) hardwareKeyCreate(context.Context) (*hwkey.Key, error) {
	return hwkey.Create(o.cfg.TPMDevice)
}

func (o *localOps) hardwareKeySign(_ context.Context, k *hwkey.Key, msg []byte) ([]byte, error) {
	// The TPM would sign anything: only what proves this device's identity
	// to its server is asked of it.
	if !strings.HasPrefix(string(msg), api.HardwareKeyInputPrefix) {
		return nil, denied("the hardware key only signs in to the server")
	}
	return k.Sign(o.cfg.TPMDevice, msg)
}

const (
	// signRetry spaces attempts to use a TPM that just failed.
	signRetry = 30 * time.Second
	// bindRetry spaces attempts to bind, and noTPMRetry when there is no TPM.
	bindRetry  = time.Minute
	noTPMRetry = time.Hour
)

// hardwareKeyError: the device can't prove it is itself, so its requests
// aren't sent.
type hardwareKeyError struct{ err error }

func (e *hardwareKeyError) Error() string { return "hardware key: " + e.err.Error() }
func (e *hardwareKeyError) Unwrap() error { return e.err }

// prover holds this device's hardware key and its current session.
type prover struct {
	stateDir string
	root     func() rootOps
	deviceID func() string
	client   *client
	log      *slog.Logger
	// quiet: don't tell the server about a failure to sign (doctor, which
	// changes nothing).
	quiet bool

	// mu is held while a session is fetched: the requests that need it wait.
	mu       sync.Mutex
	key      *savedHardwareKey
	session  string
	renewAt  time.Time
	failed   error
	failedAt time.Time

	nextBind time.Time
	bindErr  string // the last one logged
}

func newProver(cfg *Config, c *client, root func() rootOps, deviceID func() string, log *slog.Logger) *prover {
	p := &prover{stateDir: cfg.StateDir, root: root, deviceID: deviceID, client: c, log: log}
	k, err := readHardwareKey(cfg.StateDir)
	if err != nil {
		log.Error("could not read the hardware key", "err", err)
	}
	p.key = k
	return p
}

func (p *prover) saveLocked(k *savedHardwareKey) error {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(p.stateDir, hardwareKeyFile), b); err != nil {
		return err
	}
	p.key = k
	return nil
}

func (p *prover) boundLocked() bool {
	return p.key != nil && p.key.BoundTo != "" && p.key.BoundTo == p.deviceID()
}

func (p *prover) setSessionLocked(s api.SessionResponse, asked time.Time) {
	p.session = s.Session
	p.renewAt = asked.Add(time.Duration(s.ExpiresIn) * time.Second * 4 / 5)
	p.failed = nil
}

// proof returns the session to send with a request: "" if the device isn't
// bound to its hardware key. drop is a session the server didn't take.
func (p *prover) proof(ctx context.Context, drop string) (string, error) {
	if p == nil {
		return "", nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.boundLocked() {
		return "", nil
	}
	if drop != "" && p.session == drop {
		p.session = ""
	}
	if p.session != "" && time.Now().Before(p.renewAt) {
		return p.session, nil
	}
	if p.failed != nil && time.Since(p.failedAt) < signRetry {
		return "", p.failed
	}
	return p.signInLocked(ctx)
}

// signInLocked gets a session from the server.
func (p *prover) signInLocked(ctx context.Context) (string, error) {
	asked := time.Now()
	var ch api.SessionChallenge
	if err := p.client.plain(ctx, "GET", "/api/v1/agent/session", nil, &ch); IsStatus(err, http.StatusNotFound) {
		// An older server, restored from before the device was bound.
		return "", nil
	} else if err != nil {
		return "", err
	}
	if ch.PublicKey == "" {
		p.log.Info("the server no longer binds this device to its hardware key")
		k := *p.key
		k.BoundTo = ""
		p.session, p.nextBind = "", time.Time{}
		return "", p.saveLocked(&k)
	}
	sig, err := []byte(nil), error(nil)
	if ch.PublicKey != p.key.PublicKey {
		err = errors.New("the server has bound this device to another hardware key")
	} else {
		sig, err = p.root().hardwareKeySign(ctx, &p.key.Key, api.SessionInput(p.deviceID(), ch.Challenge))
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if !p.quiet {
			// Tell the server, so that people see why the device went quiet.
			_ = p.client.plain(ctx, "POST", "/api/v1/agent/session", api.SessionRequest{Challenge: ch.Challenge, Failure: truncateStr(err.Error(), 300)}, nil)
		}
		p.failed, p.failedAt = &hardwareKeyError{err}, time.Now()
		return "", p.failed
	}
	var s api.SessionResponse
	if err := p.client.plain(ctx, "POST", "/api/v1/agent/session",
		api.SessionRequest{Challenge: ch.Challenge, Signature: base64.StdEncoding.EncodeToString(sig)}, &s); err != nil {
		return "", err
	}
	p.setSessionLocked(s, asked)
	return p.session, nil
}

// bind has the server bind this device to its hardware key, making one
// first if need be. It does nothing once bound.
func (p *prover) bind(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.deviceID() == "" || p.boundLocked() || time.Now().Before(p.nextBind) {
		return
	}
	err := p.bindLocked(ctx)
	p.nextBind = time.Now().Add(bindRetry)
	switch {
	case err == nil:
		p.log.Info("this device's key now only works together with its hardware key", "tpm", p.key.Maker)
		p.bindErr = ""
		return
	case ctx.Err() != nil:
		return
	case errors.Is(err, hwkey.ErrNoTPM), IsStatus(err, http.StatusNotFound):
		p.nextBind = time.Now().Add(noTPMRetry)
		if IsStatus(err, http.StatusNotFound) {
			err = errors.New("the server is too old for hardware keys")
		}
	}
	if m := err.Error(); m != p.bindErr {
		p.bindErr = m
		p.log.Warn("not bound to a hardware key; the device key alone still identifies this device", "err", err)
	}
}

func (p *prover) bindLocked(ctx context.Context) error {
	asked := time.Now()
	var ch api.SessionChallenge
	if err := p.client.plain(ctx, "GET", "/api/v1/agent/session", nil, &ch); err != nil {
		return err
	}
	if ch.PublicKey != "" && (p.key == nil || p.key.PublicKey != ch.PublicKey) {
		return errors.New("the server has bound this device to another hardware key: an administrator can unbind it on the device's page")
	}
	sign := func() ([]byte, error) {
		return p.root().hardwareKeySign(ctx, &p.key.Key, api.HardwareKeyBindInput(p.deviceID(), ch.Challenge, p.key.PublicKey))
	}
	var sig []byte
	err := errors.New("no key yet")
	if p.key != nil {
		// One not (or no longer) in use may still be good; if not, it is
		// replaced, unless the server insists on it.
		if sig, err = sign(); err != nil && (ch.PublicKey != "" || !errors.Is(err, hwkey.ErrOtherTPM) && p.key.Kind != "") {
			return err
		}
	}
	if err != nil {
		k, err := p.root().hardwareKeyCreate(ctx)
		if err != nil {
			return err
		}
		if err := p.saveLocked(&savedHardwareKey{Key: *k}); err != nil {
			return fmt.Errorf("save the hardware key: %w", err)
		}
		if sig, err = sign(); err != nil {
			return err
		}
	}
	var s api.SessionResponse
	if err := p.client.plain(ctx, "PUT", "/api/v1/agent/hardware-key", api.HardwareKeyBind{Kind: api.HardwareKeyTPM, Detail: p.key.Maker,
		PublicKey: p.key.PublicKey, Challenge: ch.Challenge, Signature: base64.StdEncoding.EncodeToString(sig)}, &s); err != nil {
		return err
	}
	// Bound, whether or not this can be saved; if not, it is asked again.
	k := *p.key
	k.BoundTo = p.deviceID()
	if err := p.saveLocked(&k); err != nil {
		p.key = &k
		p.log.Error("could not save that the hardware key is bound", "err", err)
	}
	p.setSessionLocked(s, asked)
	return nil
}

// provingTransport adds the session to the requests that carry the device
// key, and gets a new one if the server wants it.
type provingTransport struct {
	base http.RoundTripper
	c    *client
}

func (t *provingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" { // not for our server (a redirect away from it)
		return t.base.RoundTrip(req)
	}
	s, err := t.c.prover.proof(req.Context(), "")
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	if s == "" {
		return t.base.RoundTrip(req)
	}
	with := func(s string) *http.Request {
		r := req.Clone(req.Context())
		r.Header.Set(api.SessionHeader, s)
		return r
	}
	resp, err := t.base.RoundTrip(with(s))
	if err != nil || resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(api.ProofHeader) == "" {
		return resp, err
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody && req.GetBody == nil {
		return resp, nil
	}
	// The session ended (the device slept, or the server's keys changed).
	next, err := t.c.prover.proof(req.Context(), s)
	if err != nil || next == "" {
		return resp, nil
	}
	again := with(next)
	if hasBody {
		if again.Body, err = req.GetBody(); err != nil {
			return resp, nil
		}
	}
	resp.Body.Close()
	return t.base.RoundTrip(again)
}

// bindHardwareKey binds this device to a hardware key, if the config wants
// it. Not while a self-update is on trial: the agent it may go back to
// could be one that doesn't know hardware keys, and would be locked out.
func (a *Agent) bindHardwareKey(ctx context.Context) {
	if !a.cfg.HardwareKey {
		return
	}
	a.mu.Lock()
	must := a.mustBind
	a.mu.Unlock()
	if a.state.get().SelfUpdate != nil && !must {
		return
	}
	a.client.prover.bind(ctx)
}

// proofWanted is what the server wants besides the device key.
func proofWanted(err error) string {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Proof
	}
	return ""
}
