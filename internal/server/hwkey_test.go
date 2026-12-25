package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// hwDevice is a device with a hardware key (here an ordinary one).
type hwDevice struct {
	t   *testing.T
	e   *alertEnv
	key *ecdsa.PrivateKey
	pub string
}

func newHWDevice(t *testing.T, e *alertEnv) *hwDevice {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	return &hwDevice{t, e, k, base64.StdEncoding.EncodeToString(der)}
}

func (d *hwDevice) sign(msg []byte) string {
	sum := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, d.key, sum[:])
	if err != nil {
		d.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (d *hwDevice) challenge() api.SessionChallenge {
	d.t.Helper()
	var c api.SessionChallenge
	if code := call(d.t, d.e.ts, d.e.key, "GET", "/api/v1/agent/session", nil, &c); code != 200 || c.Challenge == "" {
		d.t.Fatalf("challenge: %d %+v", code, c)
	}
	return c
}

func (d *hwDevice) bind() (int, string) {
	d.t.Helper()
	ch := d.challenge().Challenge
	var s api.SessionResponse
	code := call(d.t, d.e.ts, d.e.key, "PUT", "/api/v1/agent/hardware-key", api.HardwareKeyBind{Kind: api.HardwareKeyTPM, Detail: "IN\nTC",
		PublicKey: d.pub, Challenge: ch, Signature: d.sign(api.HardwareKeyBindInput(d.e.devID, ch, d.pub))}, &s)
	return code, s.Session
}

func (d *hwDevice) session() (int, string) {
	d.t.Helper()
	ch := d.challenge().Challenge
	var s api.SessionResponse
	code := call(d.t, d.e.ts, d.e.key, "POST", "/api/v1/agent/session", api.SessionRequest{Challenge: ch, Signature: d.sign(api.SessionInput(d.e.devID, ch))}, &s)
	return code, s.Session
}

// do sends a request with the device key and a session ("" for none).
func (d *hwDevice) do(method, path, session string, in any) (int, http.Header) {
	d.t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest(method, d.e.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+d.e.key)
	if session != "" {
		req.Header.Set(api.SessionHeader, session)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

func (d *hwDevice) beat(session string) int {
	d.t.Helper()
	code, _ := d.do("POST", "/api/v1/agent/heartbeat", session, api.HeartbeatRequest{Info: api.DeviceInfo{OS: "linux", MachineID: "m"}})
	return code
}

func (d *hwDevice) get() (out struct {
	Device   api.Device
	Identity *api.IdentityAlert
}) {
	d.t.Helper()
	if code := call(d.t, d.e.ts, admin, "GET", "/api/v1/devices/"+d.e.devID, nil, &out); code != 200 {
		d.t.Fatalf("get device: %d", code)
	}
	return out
}

func (d *hwDevice) events(typ string) (evs []api.Event) {
	d.t.Helper()
	call(d.t, d.e.ts, admin, "GET", "/api/v1/events?type="+typ, nil, &evs)
	return evs
}

func TestHardwareKey(t *testing.T) {
	e := setupAlerts(t)
	e.rule(t, api.AlertRule{Name: "Copied device", Condition: api.ConditionDeviceIdentity, NotifyResolved: true})
	d := newHWDevice(t, e)
	if code := d.beat(""); code != 200 {
		t.Fatalf("before binding: %d", code)
	}
	if code, _ := d.session(); code != 409 {
		t.Fatalf("a session for a device without a hardware key: %d", code)
	}
	code, sess := d.bind()
	if code != 200 || sess == "" {
		t.Fatalf("bind: %d", code)
	}
	if code := d.beat(sess); code != 200 {
		t.Fatalf("with the session: %d", code)
	}
	// Repeating it, as when the answer got lost.
	if code, again := d.bind(); code != 200 || d.beat(again) != 200 {
		t.Fatalf("bind again: %d", code)
	}
	k := d.get().Device.HardwareKey
	if k == nil || k.Kind != "tpm" || k.Detail != "IN TC" || k.PublicKey != d.pub || k.Attested || k.Refused != nil {
		t.Fatalf("hardware key: %+v", k)
	}
	if evs := d.events("device.hardware_key_bound"); len(evs) != 1 {
		t.Fatalf("bound events: %+v", evs)
	}

	// Requests on their way while it was being bound aren't a theft.
	if code := d.beat(""); code != 401 {
		t.Fatalf("without a session: %d", code)
	}
	if a := d.get().Identity; a != nil {
		t.Fatalf("alert during the grace period: %+v", a)
	}

	// The copied device key alone does nothing, on any route.
	e.clock = e.clock.Add(2 * time.Minute)
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`mux\.Handle\("([A-Z]+) (/api/v1/agent/[^"]+)", s\.deviceAuth\(`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 13 {
		t.Fatalf("found only %d agent routes", len(routes))
	}
	for _, r := range routes {
		path := regexp.MustCompile(`\{[a-z0-9]+\}`).ReplaceAllString(r[2], "x")
		for _, s := range []string{"", "nonsense", d.challenge().Challenge} {
			if code, h := d.do(r[1], path, s, struct{}{}); code != 401 || h.Get(api.ProofHeader) != "required" {
				t.Errorf("%s %s with session %q: %d", r[1], path, s, code)
			}
		}
	}
	if n := strings.Count(string(src), "s.deviceKeyAuth("); n != 4 {
		t.Errorf("%d uses of deviceKeyAuth: only the three session routes may do without a session", n)
	}
	a := d.get().Identity
	if a == nil || !strings.Contains(a.Reason, "without the hardware key") || !strings.Contains(a.Reason, "from 127.0.0.1") {
		t.Fatalf("identity: %+v", a)
	}
	e.tick(t)
	if r := notification(t, next(t, e.hook)); r.Status != "firing" || !strings.Contains(r.Summary, "identity in question") {
		t.Fatalf("notification: %+v", r)
	}
	if evs := d.events("device.hardware_key_refused"); len(evs) != 1 {
		t.Fatalf("one event for a run of refusals, not %d", len(evs))
	}

	// The device itself carries on, even where copies are blocked: it
	// proved who it is.
	e.s.cfg.DeviceCloneAction = CloneBlock
	if code := d.beat(sess); code != 200 {
		t.Fatalf("the real device while a copy is refused: %d", code)
	}

	// An admin clears the alert once the copy is dealt with.
	keep := false
	clear := func() int {
		return call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/identity/clear", api.IdentityClearRequest{Reason: "disk image deleted", RotateKey: &keep}, nil)
	}
	if code := clear(); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	if code := clear(); code != 409 {
		t.Fatalf("clear twice: %d", code)
	}
	e.tick(t)
	if r := notification(t, next(t, e.hook)); r.Status != "resolved" {
		t.Fatalf("after clearing: %+v", r)
	}

	// Left alone, it ends a day after the last try.
	d.beat("")
	e.clock = e.clock.Add(refusalWindow - time.Second)
	if d.get().Identity == nil {
		t.Fatal("the alert ended early")
	}
	e.clock = e.clock.Add(time.Second)
	if a := d.get().Identity; a != nil {
		t.Fatalf("a day after the last try: %+v", a)
	}
	if code, sess = d.session(); code != 200 || d.beat(sess) != 200 {
		t.Fatalf("a new session a day later: %d", code)
	}

	// Sessions end; a new one takes a new signature.
	e.clock = e.clock.Add(deviceSessionTTL)
	if code := d.beat(sess); code != 401 {
		t.Fatalf("an old session: %d", code)
	}
	if a := d.get().Identity; a != nil {
		t.Fatalf("an old session is not a copy: %+v", a)
	}
	code, sess = d.session()
	if code != 200 || d.beat(sess) != 200 {
		t.Fatalf("a new session: %d", code)
	}
	if p := d.get().Device.HardwareKey.ProvedAt; !p.Equal(e.clock) {
		t.Errorf("proved at %s, now %s", p, e.clock)
	}

	// With the device key, but another hardware key.
	thief := &hwDevice{t, e, newHWDevice(t, e).key, d.pub}
	if code, s := thief.session(); code != 401 || s != "" {
		t.Fatalf("a session signed by another key: %d", code)
	}
	if a := d.get().Identity; a == nil || !strings.Contains(a.Reason, "another hardware key") {
		t.Fatalf("identity: %+v", a)
	}
	clear()
	if code, s := newHWDevice(t, e).bind(); code != 409 || s != "" {
		t.Fatalf("binding another key: %d", code)
	}
	if k := d.get().Device.HardwareKey; k.PublicKey != d.pub || k.Refused == nil {
		t.Fatalf("after another key: %+v", k)
	}
	clear()

	// A device that can't sign says why.
	if code := call(t, e.ts, e.key, "POST", "/api/v1/agent/session", api.SessionRequest{Failure: "the TPM\nwas cleared"}, nil); code != 401 {
		t.Fatalf("a failure: %d", code)
	}
	if a := d.get().Identity; a == nil || !strings.Contains(a.Reason, "can't use the hardware key it is bound to: the TPM was cleared") {
		t.Fatalf("identity: %+v", a)
	}

	// After its board was replaced an admin unbinds it; it takes a new key.
	reset := func(reason string) int {
		return call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/hardware-key/reset", api.HardwareKeyResetRequest{Reason: reason}, nil)
	}
	if code := reset(""); code != 400 {
		t.Fatalf("reset without a reason: %d", code)
	}
	if code := reset("board replaced"); code != 200 {
		t.Fatalf("reset: %d", code)
	}
	if code := reset("board replaced"); code != 409 {
		t.Fatalf("reset twice: %d", code)
	}
	if code := d.beat(""); code != 200 {
		t.Fatalf("after the reset: %d", code)
	}
	old := sess
	d2 := newHWDevice(t, e)
	if code, sess = d2.bind(); code != 200 || d2.beat(sess) != 200 {
		t.Fatalf("bind the new board's key: %d", code)
	}
	if code := d2.beat(old); code != 401 {
		t.Fatalf("a session of the old key: %d", code)
	}
	// Rotating the device key keeps the binding.
	call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/rotate-key", nil, nil)
	var hb api.HeartbeatResponse
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/agent/heartbeat", strings.NewReader(`{"info":{"machine_id":"m"}}`))
	req.Header.Set("Authorization", "Bearer "+e.key)
	req.Header.Set(api.SessionHeader, sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&hb)
	resp.Body.Close()
	e.key = hb.NewDeviceKey
	if hb.NewDeviceKey == "" || d2.beat("") != 401 || d2.beat(sess) != 200 {
		t.Fatal("after key rotation the hardware key must still be needed, and enough")
	}
}

func TestHardwareKeyBadRequests(t *testing.T) {
	e := setupAlerts(t)
	d := newHWDevice(t, e)
	put := func(change func(*api.HardwareKeyBind)) int {
		ch := d.challenge().Challenge
		in := api.HardwareKeyBind{Kind: "tpm", PublicKey: d.pub, Challenge: ch, Signature: d.sign(api.HardwareKeyBindInput(e.devID, ch, d.pub))}
		change(&in)
		return call(t, e.ts, e.key, "PUT", "/api/v1/agent/hardware-key", in, nil)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(p384.Public())
	for name, c := range map[string]struct {
		change func(*api.HardwareKeyBind)
		code   int
	}{
		"kind":                  {func(b *api.HardwareKeyBind) { b.Kind = "software" }, 400},
		"no key":                {func(b *api.HardwareKeyBind) { b.PublicKey = "" }, 400},
		"another curve":         {func(b *api.HardwareKeyBind) { b.PublicKey = base64.StdEncoding.EncodeToString(der) }, 400},
		"challenge made up":     {func(b *api.HardwareKeyBind) { b.Challenge = strings.Repeat("A", 75) }, 400},
		"someone else's key":    {func(b *api.HardwareKeyBind) { b.PublicKey = newHWDevice(t, e).pub }, 403},
		"no signature":          {func(b *api.HardwareKeyBind) { b.Signature = "" }, 403},
		"a session's signature": {func(b *api.HardwareKeyBind) { b.Signature = d.sign(api.SessionInput(e.devID, b.Challenge)) }, 403},
		"challenge too old":     {func(*api.HardwareKeyBind) { e.clock = e.clock.Add(deviceChallengeTTL) }, 400},
		"another device's challenge": {func(b *api.HardwareKeyBind) {
			b.Challenge = e.s.deviceChallenge(&api.Device{ID: "dev_other"})
			b.Signature = d.sign(api.HardwareKeyBindInput(e.devID, b.Challenge, d.pub))
		}, 400},
	} {
		if code := put(c.change); code != c.code {
			t.Errorf("%s: %d, want %d", name, code, c.code)
		}
	}
	if k := d.get().Device.HardwareKey; k != nil {
		t.Fatalf("bound by a bad request: %+v", k)
	}
	// A device that attested a hardware key when it enrolled (Android) can
	// only be bound to that one.
	attested := newHWDevice(t, e)
	if _, err := e.s.store.DB().Exec(`UPDATE devices SET hw_key = ? WHERE id = ?`, attested.pub, e.devID); err != nil {
		t.Fatal(err)
	}
	if code, _ := d.bind(); code != 403 {
		t.Errorf("a key other than the attested one: %d", code)
	}
	if code, _ := attested.bind(); code != 200 || !d.get().Device.HardwareKey.Attested {
		t.Errorf("the attested key: %d %+v", code, d.get().Device.HardwareKey)
	}
	// Only fleet admins with access rights unbind.
	call(t, e.ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "op@vendor.com", Role: api.RoleOperator, Password: "operator-password-1"}, nil)
	var lr api.LoginResponse
	call(t, e.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "op@vendor.com", Password: "operator-password-1"}, &lr)
	if code := call(t, e.ts, lr.Token, "POST", "/api/v1/devices/"+e.devID+"/hardware-key/reset", api.HardwareKeyResetRequest{Reason: "please"}, nil); code != 403 {
		t.Errorf("an operator unbound a device: %d", code)
	}
	// Retiring it destroys the binding with the key.
	if code := call(t, e.ts, admin, "POST", "/api/v1/devices/"+e.devID+"/lifecycle", api.LifecycleRequest{State: api.LifecycleRetired}, nil); code != 200 {
		t.Fatalf("retire: %d", code)
	}
	if k := d.get().Device.HardwareKey; k != nil {
		t.Errorf("a retired device's hardware key: %+v", k)
	}
}

func TestHardwareKeysRequired(t *testing.T) {
	e := setupAlerts(t)
	e.s.cfg.DeviceHardwareKeys = api.HardwareKeysRequired
	d := newHWDevice(t, e)
	code, h := d.do("GET", "/api/v1/agent/whoami", "", nil)
	if code != 403 || h.Get(api.ProofHeader) != "bind" {
		t.Fatalf("a device without a hardware key: %d %v", code, h)
	}
	code, sess := d.bind()
	if code != 200 || d.beat(sess) != 200 || d.beat("") != 401 {
		t.Fatalf("a device with one: %d", code)
	}
	cfg := e.s.cfg
	cfg.DataDir, cfg.DeviceHardwareKeys = t.TempDir(), "sometimes"
	if _, err := New(cfg); err == nil {
		t.Fatal("a policy that doesn't exist was accepted")
	}
}
