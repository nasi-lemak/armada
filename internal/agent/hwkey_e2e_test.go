package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/hwkey/tpmtest"
	"github.com/nasi-lemak/armada/internal/server"
)

func (h *harness) device(id string) (out struct {
	Device   api.Device
	Identity *api.IdentityAlert
}) {
	h.t.Helper()
	h.admin("GET", "/api/v1/devices/"+id, nil, &out)
	return out
}

// copyState copies a state directory, as an image of the disk would.
func copyState(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	return to
}

// TestHardwareKeyCopied: with a hardware key, a copy of everything the
// agent keeps is worth nothing on another machine, and the device it was
// copied from doesn't notice.
func TestHardwareKeyCopied(t *testing.T) {
	h := startHarness(t)
	ctx := context.Background()
	tpm, dir := tpmtest.New(t), t.TempDir()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: dir, HardwareKey: true, TPMDevice: tpm.Path})
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	checkIn(t, a)
	id := a.DeviceID()
	k := h.device(id).Device.HardwareKey
	if k == nil || k.Kind != "tpm" || k.Detail != "TEST" {
		t.Fatalf("not bound at the first check-in: %+v", k)
	}
	if n := tpm.Signed(); n != 1 {
		t.Errorf("%d signatures for binding and two check-ins, want 1", n)
	}

	// A restart signs in again, with the same key.
	a = newTestAgent(t, h, &Config{StateDir: dir, HardwareKey: true, TPMDevice: tpm.Path})
	checkIn(t, a)
	if n := tpm.Signed(); n != 2 || h.device(id).Device.HardwareKey.PublicKey != k.PublicKey {
		t.Errorf("after a restart: %d signatures, key %+v", n, h.device(id).Device.HardwareKey)
	}

	// The copy, on a machine with a TPM of its own, and on one without.
	other := tpmtest.New(t)
	for _, m := range [][2]string{{"another TPM", other.Path}, {"no TPM", filepath.Join(t.TempDir(), "none")}} {
		name, dev := m[0], m[1]
		clone := newTestAgent(t, h, &Config{StateDir: copyState(t, dir), HardwareKey: true, TPMDevice: dev})
		if clone.DeviceID() != id {
			t.Fatal("the copy isn't one")
		}
		// Looking into it changes nothing, not even on the server.
		if name == "another TPM" {
			before := h.device(id).Device.HardwareKey.Refused
			if c := doctorChecks(t, clone.cfg)["Device key"]; c.Status != DoctorFail {
				t.Errorf("doctor: %+v", c)
			}
			if after := h.device(id).Device.HardwareKey.Refused; (before == nil) != (after == nil) {
				t.Errorf("doctor reported a refusal: %+v", after)
			}
		}
		var hk *hardwareKeyError
		if err := clone.CheckIn(ctx); !errors.As(err, &hk) {
			t.Fatalf("%s: the copy checked in: %v", name, err)
		}
		if clone.conn.report() != nil {
			t.Errorf("%s: a refusal counted as an outage", name)
		}
	}
	if other.Signed() != 0 {
		t.Error("the other TPM signed something")
	}
	if al := h.device(id).Identity; al == nil || !strings.Contains(al.Reason, "can't use the hardware key") {
		t.Fatalf("identity: %+v", al)
	}
	// Nor does the device key alone do anything.
	bare, err := newClient(&Config{ServerURL: h.ts.URL}, func() string { return a.state.get().DeviceKey })
	if err != nil {
		t.Fatal(err)
	}
	if err := bare.do(ctx, "GET", "/api/v1/agent/whoami", nil, nil); !IsStatus(err, 401) || proofWanted(err) != "required" {
		t.Fatalf("the device key alone: %v", err)
	}
	checkIn(t, a) // the device itself is fine
}

// TestHardwareKeyReplacedBoard: a device whose TPM is gone is locked out
// until an administrator unbinds it, and then takes a new key by itself.
func TestHardwareKeyReplacedBoard(t *testing.T) {
	h := startHarness(t)
	ctx := context.Background()
	tpm, dir := tpmtest.New(t), t.TempDir()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: dir, HardwareKey: true, TPMDevice: tpm.Path})
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	id, old := a.DeviceID(), h.device(a.DeviceID()).Device.HardwareKey.PublicKey

	tpm.Clear()
	a = newTestAgent(t, h, &Config{StateDir: dir, HardwareKey: true, TPMDevice: tpm.Path})
	err := a.CheckIn(ctx)
	if !errors.Is(err, hwkey.ErrOtherTPM) {
		t.Fatalf("after the TPM was cleared: %v", err)
	}
	find := doctorChecks(t, a.cfg)
	if c := find["Hardware key"]; c.Status != DoctorFail || !strings.Contains(c.Detail, "the TPM was cleared") {
		t.Errorf("doctor: %+v", c)
	}
	if c := find["Device key"]; c.Status != DoctorFail || !strings.Contains(c.Fix, "unbind") {
		t.Errorf("doctor: %+v", c)
	}

	h.admin("POST", "/api/v1/devices/"+id+"/hardware-key/reset", api.HardwareKeyResetRequest{Reason: "board replaced"}, nil)
	a.client.prover.failedAt = time.Time{} // instead of waiting signRetry
	checkIn(t, a)                          // the server says it isn't bound any more
	checkIn(t, a)                          // so it is bound again
	k := h.device(id).Device.HardwareKey
	if k == nil || k.PublicKey == old || h.device(id).Identity != nil {
		t.Fatalf("after unbinding: %+v", k)
	}
	find = doctorChecks(t, a.cfg)
	if c := find["Hardware key"]; c.Status != DoctorOK {
		t.Errorf("doctor: %+v", c)
	}
	if c := find["Device key"]; c.Status != DoctorOK {
		t.Errorf("doctor: %+v", c)
	}

	// Turned off in the config, a bound device still proves itself, and
	// once unbound stays so.
	a = newTestAgent(t, h, &Config{StateDir: dir, TPMDevice: tpm.Path})
	checkIn(t, a)
	h.admin("POST", "/api/v1/devices/"+id+"/hardware-key/reset", api.HardwareKeyResetRequest{Reason: "no longer wanted"}, nil)
	a.client.prover.session = ""
	checkIn(t, a)
	checkIn(t, a)
	if k := h.device(id).Device.HardwareKey; k != nil {
		t.Fatalf("bound again although it is off: %+v", k)
	}
}

func doctorChecks(t *testing.T, cfg *Config) map[string]DoctorCheck {
	t.Helper()
	out := map[string]DoctorCheck{}
	for _, c := range Doctor(context.Background(), cfg, filepath.Join(t.TempDir(), "none.json")) {
		out[c.Title] = c
	}
	return out
}

// TestHardwareKeyWithoutTPM: hardware_key on a device without a TPM leaves
// it as it was; where the server insists, it says what is missing.
func TestHardwareKeyWithoutTPM(t *testing.T) {
	h := startHarness(t)
	ctx := context.Background()
	tpm := tpmtest.New(t)
	tpm.Break(true)
	dir := t.TempDir()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: dir, HardwareKey: true, TPMDevice: tpm.Path})
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	if k := h.device(a.DeviceID()).Device.HardwareKey; k != nil {
		t.Fatalf("bound without a TPM: %+v", k)
	}
	if c := doctorChecks(t, a.cfg)["Hardware key"]; c.Status != DoctorWarn {
		t.Errorf("doctor: %+v", c)
	}
	// The TPM is turned on later.
	tpm.Break(false)
	a.client.prover.nextBind = time.Time{}
	checkIn(t, a)
	if k := h.device(a.DeviceID()).Device.HardwareKey; k == nil {
		t.Fatal("not bound once there is a TPM")
	}
}

func TestHardwareKeyRequiredByServer(t *testing.T) {
	h := startHarness(t, func(c *server.Config) { c.DeviceHardwareKeys = api.HardwareKeysRequired })
	ctx := context.Background()
	soft := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir()})
	if err := soft.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := soft.CheckIn(ctx); !IsStatus(err, 403) || proofWanted(err) != "bind" {
		t.Fatalf("a device without a hardware key: %v", err)
	}
	if c := doctorChecks(t, soft.cfg)["Device key"]; c.Status != DoctorFail || !strings.Contains(c.Fix, "hardware_key") {
		t.Errorf("doctor: %+v", c)
	}
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), HardwareKey: true, TPMDevice: tpmtest.New(t).Path})
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)

	// An agent on trial after a self-update doesn't bind the device: the
	// one it may go back to might not know how. Unless the server insists.
	b := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), HardwareKey: true, TPMDevice: tpmtest.New(t).Path})
	if err := b.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.state.update(func(s *State) { s.SelfUpdate = &PendingSelfUpdate{Version: "9.9.9"} }); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckIn(ctx); !IsStatus(err, 403) {
		t.Fatalf("on trial: %v", err)
	}
	checkIn(t, b)
}

// TestHardwareKeyRequests: every kind of request the agent makes carries
// the session, one that ended is replaced on the way, and it goes nowhere
// but the server.
func TestHardwareKeyRequests(t *testing.T) {
	h := startHarness(t)
	ctx := context.Background()
	target, _ := url.Parse(h.ts.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var refused atomic.Int32 // requests answered 401
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.StatusCode == http.StatusUnauthorized {
			refused.Add(1)
		}
		return nil
	}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(api.SessionHeader) != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("credentials sent elsewhere: %v", r.Header)
		}
		io.WriteString(w, "moved")
	}))
	defer elsewhere.Close()
	var bodies []string
	var signIns atomic.Int32
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/api/v1/agent/session" {
			signIns.Add(1)
		}
		if strings.HasSuffix(r.URL.Path, "/attachment") {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, r.Header.Get(api.SessionHeader)+" "+string(b))
			r.Body = io.NopCloser(strings.NewReader(string(b)))
		}
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()
	tpm := tpmtest.New(t)
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), HardwareKey: true, TPMDevice: tpm.Path})
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	a.client.base = front.URL
	checkIn(t, a)
	p := a.client.prover
	good := p.session

	// An ended session: the request is sent again, body and all.
	p.session = "ended"
	if err := a.client.put(ctx, "/api/v1/agent/actions/x/attachment", "image/png", []byte("PIXELS")); !IsStatus(err, 404) {
		t.Fatalf("attachment for an unknown action: %v", err)
	}
	if len(bodies) != 2 || bodies[0] != "ended PIXELS" || bodies[1] != p.session+" PIXELS" || p.session == good {
		t.Fatalf("sent: %q", bodies)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond) // held open: accepted
	defer cancel()
	for name, do := range map[string]func() error{
		"push": func() error { _, err := a.client.wait(short, time.Minute); return err },
		"download": func() error {
			return a.client.downloadTo(ctx, "/api/v1/agent/releases/x/artifact", filepath.Join(t.TempDir(), "f"), 5)
		},
		"range": func() error {
			return a.client.fetchRange(ctx, "/api/v1/agent/releases/x/artifact", 0, 5, nil, io.Discard)
		},
		"tunnel": func() error { _, err := a.client.dialWS(ctx, "/api/v1/agent/tunnels/x"); return err },
	} {
		// Past authentication, these fail for want of a release or tunnel.
		// What the server answered counts, not the error's text: that can
		// have any number in it, such as the test server's port.
		refused.Store(0)
		if err := do(); err == nil || refused.Load() != 0 || strings.Contains(err.Error(), "hardware") {
			t.Errorf("%s: %v (answered 401 %d times)", name, err, refused.Load())
		}
	}
	if err := a.client.downloadTo(ctx, "/moved", filepath.Join(t.TempDir(), "f"), 5); err != nil {
		t.Errorf("a download that moved elsewhere: %v", err)
	}

	// The TPM is asked at most every signRetry while it fails.
	tpm.Break(true)
	p.session = ""
	signIns.Store(0)
	for range 3 {
		if err := a.CheckIn(ctx); !errors.As(err, new(*hardwareKeyError)) {
			t.Fatalf("with a broken TPM: %v", err)
		}
	}
	if n := signIns.Load(); n != 1 {
		t.Errorf("%d failures reported at once, want 1", n)
	}
	tpm.Break(false)
	p.failedAt = time.Now().Add(-signRetry)
	checkIn(t, a)
}
