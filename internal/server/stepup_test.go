package server

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/totp"
)

// stepUpRig is a server with a fake clock and a signed-in admin, Ana.
type stepUpRig struct {
	t     *testing.T
	s     *Server
	ts    *httptest.Server
	clock time.Time
	sess  string
}

func newStepUpRig(t *testing.T, mod func(*Config)) *stepUpRig {
	s, ts := setupWith(t, mod)
	r := &stepUpRig{t: t, s: s, ts: ts, clock: time.Now().UTC()}
	s.now = func() time.Time { return r.clock }
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "ana@vendor.com", Role: api.RoleAdmin, Password: "correct horse battery"}, nil)
	r.sess = r.login().Token
	return r
}

func (r *stepUpRig) login() api.LoginResponse {
	var lr api.LoginResponse
	call(r.t, r.ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "ana@vendor.com", Password: "correct horse battery"}, &lr)
	return lr
}

func (r *stepUpRig) do(method, path string, in, out any) int {
	r.t.Helper()
	return callAny(r.t, r.ts, r.sess, method, path, in, out)
}

func (r *stepUpRig) wait(d time.Duration) { r.clock = r.clock.Add(d) }

func (r *stepUpRig) events(typ string) []*api.Event {
	var evs []*api.Event
	call(r.t, r.ts, admin, "GET", "/api/v1/events?type="+typ, nil, &evs)
	return evs
}

func TestStepUpWithPassword(t *testing.T) {
	r := newStepUpRig(t, nil)
	// Just signed in: sensitive operations go through.
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, nil); c != 201 {
		t.Fatalf("fresh session: %d", c)
	}
	r.wait(11 * time.Minute)
	var su api.StepUpRequired
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci2"}, &su); c != 403 || !su.StepUpRequired || !su.ReauthRequired ||
		len(su.Methods) != 1 || su.Methods[0] != "password" || su.Action != "create an API token" || !strings.Contains(su.Error, "10 minutes") {
		t.Fatalf("stale session: %d %+v", c, su)
	}
	// Everyday work doesn't need it.
	if c := r.do("POST", "/api/v1/freezes", api.CreateFreezeRequest{Reason: "routine work"}, nil); c != 201 {
		t.Fatalf("ordinary operation: %d", c)
	}
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Password: "wrong"}, nil); c != 403 {
		t.Fatalf("wrong password: %d", c)
	}
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{}, nil); c != 400 {
		t.Fatalf("nothing given: %d", c)
	}
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Code: "123456"}, nil); c != 400 {
		t.Fatalf("code without an authenticator: %d", c)
	}
	var res api.StepUpResult
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Password: "correct horse battery"}, &res); c != 200 ||
		!res.VerifiedUntil.Equal(r.clock.Add(10*time.Minute)) {
		t.Fatalf("step up: %d %+v", c, res)
	}
	if evs := r.events("user.step_up"); len(evs) != 1 || !strings.Contains(evs[0].Message, "ana@vendor.com") || evs[0].Actor != "ana@vendor.com" {
		t.Fatalf("step-up events: %+v", evs)
	}
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci2"}, nil); c != 201 {
		t.Fatalf("token after step-up: %d", c)
	}
	var bo api.User
	if c := r.do("POST", "/api/v1/users", api.CreateUserRequest{Email: "bo@vendor.com", Role: api.RoleViewer, Password: "long-password-1"}, &bo); c != 201 {
		t.Fatalf("user after step-up: %d", c)
	}
	// It lasts the window, then is needed again.
	r.wait(9 * time.Minute)
	if c := r.do("PATCH", "/api/v1/users/"+bo.ID, map[string]any{"role": api.RoleSupport}, nil); c != 200 {
		t.Fatalf("within the window: %d", c)
	}
	r.wait(2 * time.Minute)
	if c := r.do("DELETE", "/api/v1/users/"+bo.ID, nil, nil); c != 403 {
		t.Fatalf("after the window: %d", c)
	}
	// Signing in again counts as confirming.
	r.sess = r.login().Token
	if c := r.do("DELETE", "/api/v1/users/"+bo.ID, nil, nil); c != 204 {
		t.Fatalf("fresh sign-in: %d", c)
	}
}

// A session thief can't guess the password through step-up: failures count
// toward the sign-in lockout.
func TestStepUpRateLimited(t *testing.T) {
	r := newStepUpRig(t, nil)
	r.wait(time.Hour)
	last := 0
	for range 12 {
		last = r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Password: "guess"}, nil)
	}
	if last != 429 {
		t.Fatalf("after many wrong passwords: %d", last)
	}
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Password: "correct horse battery"}, nil); c != 429 {
		t.Fatalf("right password while locked out: %d", c)
	}
}

func TestStepUpWithAuthenticator(t *testing.T) {
	r := newStepUpRig(t, nil)
	var setup api.TwoFactorSetup
	r.do("POST", "/api/v1/me/2fa/setup", nil, &setup)
	code, _ := totp.Code(setup.Secret, totp.Step(r.clock))
	var rc api.RecoveryCodes
	if c := r.do("POST", "/api/v1/me/2fa/enable", map[string]string{"code": code}, &rc); c != 200 {
		t.Fatalf("enable 2FA: %d", c)
	}
	r.wait(15 * time.Minute)
	var su api.StepUpRequired
	r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, &su)
	if strings.Join(su.Methods, ",") != "password,totp" {
		t.Fatalf("methods: %v", su.Methods)
	}
	// Recovery codes are for getting back in, not for this.
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Code: rc.Codes[0]}, nil); c != 400 {
		t.Fatalf("recovery code: %d", c)
	}
	code, _ = totp.Code(setup.Secret, totp.Step(r.clock))
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Code: code}, nil); c != 200 {
		t.Fatalf("authenticator code: %d", c)
	}
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, nil); c != 201 {
		t.Fatalf("after authenticator step-up: %d", c)
	}
	// A code is good once.
	r.wait(11 * time.Minute)
	stale, _ := totp.Code(setup.Secret, totp.Step(r.clock.Add(-11*time.Minute)))
	if c := r.do("POST", "/api/v1/auth/step-up", api.StepUpRequest{Code: stale}, nil); c != 403 {
		t.Fatalf("old code: %d", c)
	}
}

func TestStepUpWithPasskey(t *testing.T) {
	r := newStepUpRig(t, nil)
	origin := "http://localhost:" + r.ts.URL[strings.LastIndex(r.ts.URL, ":")+1:]
	r.s.cfg.Android.PublicURL = origin
	key := newSoftKey("localhost", origin)
	var cr ceremonyResp
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, &cr); c != 200 {
		t.Fatalf("register begin: %d", c)
	}
	if c := r.do("POST", "/api/v1/me/passkeys/register/finish", api.PasskeyFinish{Ceremony: cr.Ceremony, Name: "laptop", Credential: key.create(t, cr.Options)}, nil); c != 201 {
		t.Fatalf("register: %d", c)
	}
	r.wait(time.Hour)
	// Adding another passkey needs a step-up (a stolen session can't plant one).
	var su api.StepUpRequired
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, &su); c != 403 || !su.StepUpRequired {
		t.Fatalf("stale register: %d %+v", c, su)
	}
	if strings.Join(su.Methods, ",") != "password,passkey" {
		t.Fatalf("methods: %v", su.Methods)
	}
	// The ceremony is tied to this session: another session of the same
	// user (signed in with the passkey; a password alone now needs it as a
	// second factor) can't finish it.
	var pc ceremonyResp
	call(t, r.ts, "", "POST", "/api/v1/auth/passkey/begin", nil, &pc)
	var olr api.LoginResponse
	if c := call(t, r.ts, "", "POST", "/api/v1/auth/passkey/finish", api.PasskeyFinish{Ceremony: pc.Ceremony, Credential: key.get(t, pc.Options)}, &olr); c != 200 {
		t.Fatalf("passkey sign-in: %d", c)
	}
	other := olr.Token
	if c := r.do("POST", "/api/v1/auth/step-up/passkey/begin", nil, &cr); c != 200 {
		t.Fatalf("step-up begin: %d", c)
	}
	if c := callAny(t, r.ts, other, "POST", "/api/v1/auth/step-up/passkey/finish", api.PasskeyFinish{Ceremony: cr.Ceremony, Credential: key.get(t, cr.Options)}, nil); c != 401 {
		t.Fatalf("finished by another session: %d", c)
	}
	r.wait(11 * time.Minute) // other is stale from here on
	r.do("POST", "/api/v1/auth/step-up/passkey/begin", nil, &cr)
	wrong := newSoftKey("localhost", origin) // not registered
	if c := r.do("POST", "/api/v1/auth/step-up/passkey/finish", api.PasskeyFinish{Ceremony: cr.Ceremony, Credential: wrong.get(t, cr.Options)}, nil); c != 403 {
		t.Fatalf("unknown passkey: %d", c)
	}
	r.do("POST", "/api/v1/auth/step-up/passkey/begin", nil, &cr)
	if c := r.do("POST", "/api/v1/auth/step-up/passkey/finish", api.PasskeyFinish{Ceremony: cr.Ceremony, Credential: key.get(t, cr.Options)}, nil); c != 200 {
		t.Fatalf("passkey step-up: %d", c)
	}
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, nil); c != 200 {
		t.Fatalf("register after step-up: %d", c)
	}
	if c := callAny(t, r.ts, other, "POST", "/api/v1/me/passkeys/register/begin", nil, nil); c != 403 {
		t.Fatalf("step-up leaked to another session: %d", c)
	}
}

// Scripts' credentials (the admin token, personal API tokens) aren't asked
// to step up; dashboard sessions are, for bulk changes over the threshold,
// commands across devices, wipes and command schedules.
func TestStepUpOperations(t *testing.T) {
	r := newStepUpRig(t, func(c *Config) { c.StepUpBulkDevices = 2 })
	var pt api.APIToken
	r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, &pt)
	var tok api.EnrollmentToken
	call(t, r.ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: map[string]string{"site": "a"}}, &tok)
	var ids []string
	for range 3 {
		var er api.EnrollResponse
		call(t, r.ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Info: api.DeviceInfo{OS: "linux"}}, &er)
		ids = append(ids, er.DeviceID)
	}
	r.wait(11 * time.Minute)
	three, two := 3, 2
	labels := func(expect *int, ids []string) api.BulkRequest {
		return api.BulkRequest{Operation: "set_labels", Selector: api.Selector{DeviceIDs: ids}, Labels: map[string]string{"x": "1"}, Expect: expect}
	}
	exec := api.BulkRequest{Operation: api.ActionExec, Selector: api.Selector{DeviceIDs: ids[:1]}, Args: []string{"uptime"}, Expect: new(int)}
	*exec.Expect = 1
	cases := []struct {
		name, method, path string
		body               any
		want               int // for the stale session
	}{
		{"bulk dry run", "POST", "/api/v1/bulk", api.BulkRequest{Operation: "set_labels", Selector: api.Selector{DeviceIDs: ids}, Labels: map[string]string{"x": "1"}, DryRun: true}, 200},
		{"bulk under the threshold", "POST", "/api/v1/bulk", labels(&two, ids[:2]), 201},
		{"bulk over the threshold", "POST", "/api/v1/bulk", labels(&three, ids), 403},
		{"command on several devices", "POST", "/api/v1/bulk", exec, 403},
		{"command on one device", "POST", "/api/v1/devices/" + ids[0] + "/actions", api.CreateActionRequest{Type: api.ActionExec, Args: []string{"uptime"}}, 201},
		{"reboot", "POST", "/api/v1/devices/" + ids[0] + "/actions", api.CreateActionRequest{Type: api.ActionReboot}, 201},
		{"command schedule", "POST", "/api/v1/scheduled-actions", api.ScheduledAction{Name: "nightly", Operation: api.ActionExec, Args: []string{"uptime"}, All: true, At: "03:00", Enabled: true}, 403},
		{"reboot schedule", "POST", "/api/v1/scheduled-actions", api.ScheduledAction{Name: "reboots", Operation: api.ActionReboot, All: true, At: "03:00", Enabled: true}, 201},
		{"offboarding", "POST", "/api/v1/offboarding", map[string]any{"selector": map[string]any{"labels": map[string]string{"site": "zz"}}}, 403},
		{"site token", "POST", "/api/v1/sites/nope/token", nil, 403},
		{"SCIM token", "POST", "/api/v1/scim/tokens", map[string]string{"name": "okta"}, 403},
		{"group mapping", "POST", "/api/v1/group-mappings", map[string]any{"group": "g", "role": "viewer"}, 403},
	}
	for _, c := range cases {
		var su api.StepUpRequired
		got := r.do(c.method, c.path, c.body, &su)
		if got != c.want || (c.want == 403 && !su.StepUpRequired) {
			t.Errorf("%s: %d (want %d) %+v", c.name, got, c.want, su)
		}
		// Neither the admin token nor a personal API token is asked.
		su = api.StepUpRequired{}
		for _, tk := range []string{admin, pt.Token} {
			if got := callAny(t, r.ts, tk, c.method, c.path, c.body, &su); su.StepUpRequired {
				t.Errorf("%s with a token asked for step-up: %d", c.name, got)
			}
			su = api.StepUpRequired{}
		}
	}
}

// -step-up-window 0 turns it off.
func TestStepUpOff(t *testing.T) {
	r := newStepUpRig(t, func(c *Config) { c.StepUpWindow = 0 })
	r.wait(5 * time.Hour)
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, nil); c != 201 {
		t.Fatalf("with step-up off: %d", c)
	}
	// Adding a passkey still needs a sign-in from the last 15 minutes, so a
	// stolen session can't add a permanent way in.
	r.s.cfg.Android.PublicURL = "http://localhost:" + r.ts.URL[strings.LastIndex(r.ts.URL, ":")+1:]
	var su api.StepUpRequired
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, &su); c != 403 || !su.StepUpRequired || !strings.Contains(su.Error, "15 minutes") {
		t.Fatalf("adding a passkey on an old session with step-up off: %d %+v", c, su)
	}
	r.sess = r.login().Token
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, nil); c != 200 {
		t.Fatalf("adding a passkey right after signing in: %d", c)
	}
}

// A longer step-up window doesn't loosen the 15 minutes for adding a passkey.
func TestStepUpPasskeyFloor(t *testing.T) {
	r := newStepUpRig(t, func(c *Config) { c.StepUpWindow = time.Hour })
	r.s.cfg.Android.PublicURL = "http://localhost:" + r.ts.URL[strings.LastIndex(r.ts.URL, ":")+1:]
	r.wait(20 * time.Minute)
	if c := r.do("POST", "/api/v1/me/tokens", map[string]string{"name": "ci"}, nil); c != 201 {
		t.Fatalf("within the hour window: %d", c)
	}
	if c := r.do("POST", "/api/v1/me/passkeys/register/begin", nil, nil); c != 403 {
		t.Fatalf("adding a passkey 20 minutes after signing in: %d", c)
	}
}

// Single sign-on users confirm by signing in again; the provider is asked
// to re-authenticate, and a sign-in it didn't refresh is refused.
func TestStepUpWithSSO(t *testing.T) {
	idp := newFakeIdP(t)
	s, ts := setupWith(t, func(c *Config) {
		c.OIDC = OIDCConfig{Issuer: idp.srv.URL, ClientID: "armada-test", ClientSecret: "s", Name: "Acme SSO", AllowedDomains: []string{"vendor.com"}}
	})
	s.cfg.Android.PublicURL = ts.URL
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "dana@vendor.com", Role: api.RoleAdmin}, nil)
	var prompts []string
	idp.srv.Config.Handler = wrapAuthorize(idp.srv.Config.Handler, &prompts)
	signIn := func(reauth bool) (string, string) {
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if strings.HasPrefix(req.URL.Fragment, "/sso") {
				return http.ErrUseLastResponse
			}
			return nil
		}}
		path := "/api/v1/auth/sso/login"
		if reauth {
			path += "?reauth=1"
		}
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		q, _ := url.ParseQuery(strings.TrimPrefix(loc.Fragment, "/sso?"))
		return q.Get("ticket"), q.Get("error")
	}
	idp.as(map[string]any{"sub": "u-1", "email": "dana@vendor.com", "email_verified": true})
	ticket, msg := signIn(false)
	if ticket == "" {
		t.Fatalf("sign-in: %s", msg)
	}
	var lr api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/sso/exchange", map[string]string{"ticket": ticket}, &lr)
	clock := time.Now().Add(time.Hour)
	s.now = func() time.Time { return clock }
	var su api.StepUpRequired
	if c := callAny(t, ts, lr.Token, "POST", "/api/v1/users", api.CreateUserRequest{Email: "x@vendor.com", Role: api.RoleViewer}, &su); c != 403 ||
		strings.Join(su.Methods, ",") != "sso" {
		t.Fatalf("SSO user stale: %d %+v", c, su)
	}
	// The provider reuses an old sign-in: refused.
	idp.as(map[string]any{"sub": "u-1", "email": "dana@vendor.com", "email_verified": true, "auth_time": clock.Add(-30 * time.Minute).Unix()})
	if _, msg := signIn(true); !strings.Contains(msg, "didn't ask you to sign in again") {
		t.Fatalf("stale provider session: %q", msg)
	}
	if len(prompts) == 0 || prompts[len(prompts)-1] != "login|0" {
		t.Fatalf("re-authentication not requested: %v", prompts)
	}
	// It asks afresh: a new, fresh session.
	idp.as(map[string]any{"sub": "u-1", "email": "dana@vendor.com", "email_verified": true, "auth_time": clock.Unix()})
	ticket, msg = signIn(true)
	if ticket == "" {
		t.Fatalf("re-authentication: %s", msg)
	}
	call(t, ts, "", "POST", "/api/v1/auth/sso/exchange", map[string]string{"ticket": ticket}, &lr)
	if c := callAny(t, ts, lr.Token, "POST", "/api/v1/users", api.CreateUserRequest{Email: "x@vendor.com", Role: api.RoleViewer}, nil); c != 201 {
		t.Fatalf("after SSO re-authentication: %d", c)
	}
	// An ordinary sign-in doesn't ask the provider to re-authenticate.
	signIn(false)
	if prompts[len(prompts)-1] != "|" {
		t.Fatalf("ordinary sign-in prompted: %v", prompts)
	}
}

// wrapAuthorize records the prompt and max_age the authorize endpoint gets.
func wrapAuthorize(h http.Handler, got *[]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authorize" {
			*got = append(*got, r.URL.Query().Get("prompt")+"|"+r.URL.Query().Get("max_age"))
		}
		h.ServeHTTP(w, r)
	})
}
