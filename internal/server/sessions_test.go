package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// cookieLogin signs in the way the dashboard does.
func cookieLogin(t *testing.T, ts *httptest.Server, email, password string, hdr map[string]string) (*http.Cookie, api.LoginResponse) {
	t.Helper()
	b, _ := json.Marshal(api.LoginRequest{Email: email, Password: password})
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/auth/login", bytes.NewReader(b))
	req.Header.Set("X-Armada-Session", "cookie")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var lr api.LoginResponse
	json.NewDecoder(resp.Body).Decode(&lr)
	if resp.StatusCode != 200 {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return c, lr
		}
	}
	t.Fatal("no session cookie")
	return nil, lr
}

func cookieCall(t *testing.T, ts *httptest.Server, c *http.Cookie, csrf, method, path string, in any) (*http.Response, []byte) {
	t.Helper()
	var body bytes.Buffer
	if in != nil {
		json.NewEncoder(&body).Encode(in)
	}
	req, _ := http.NewRequest(method, ts.URL+path, &body)
	if c != nil {
		req.AddCookie(c)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(resp.Body)
	return resp, out.Bytes()
}

func TestCookieSessions(t *testing.T) {
	_, ts := setup(t)
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "op@vendor.com", Role: api.RoleAdmin, Password: "operator-password"}, nil)

	// The dashboard's sign-in: an HttpOnly, SameSite=Strict cookie, and
	// the response has a CSRF token instead of the session token.
	c, lr := cookieLogin(t, ts, "op@vendor.com", "operator-password", nil)
	if lr.Token != "" || lr.CSRFToken == "" {
		t.Fatalf("login response: token %q csrf %q", lr.Token, lr.CSRFToken)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure || !strings.HasPrefix(c.Value, "st_") {
		t.Fatalf("cookie %+v", c)
	}
	if c2, _ := cookieLogin(t, ts, "op@vendor.com", "operator-password", map[string]string{"X-Forwarded-Proto": "https"}); !c2.Secure {
		t.Fatal("cookie not Secure behind an HTTPS proxy")
	}
	// Each sign-in is a new session (a new token).
	if c3, _ := cookieLogin(t, ts, "op@vendor.com", "operator-password", nil); c3.Value == c.Value {
		t.Fatal("sign-in reused a session")
	}

	// Reading needs only the cookie; /me hands back the CSRF token (a
	// reloaded page has no other way to get it).
	resp, body := cookieCall(t, ts, c, "", "GET", "/api/v1/me", nil)
	var me api.Me
	json.Unmarshal(body, &me)
	if resp.StatusCode != 200 || me.CSRFToken != lr.CSRFToken || me.Name != "op@vendor.com" {
		t.Fatalf("me: %d %+v", resp.StatusCode, me)
	}
	// Changing something needs the CSRF token.
	group := api.DeviceGroup{Name: "kiosks", Labels: map[string]string{"role": "kiosk"}}
	if resp, _ := cookieCall(t, ts, c, "", "POST", "/api/v1/groups", group); resp.StatusCode != 403 {
		t.Fatalf("POST without CSRF token: %d", resp.StatusCode)
	}
	if resp, _ := cookieCall(t, ts, c, "wrong-token", "POST", "/api/v1/groups", group); resp.StatusCode != 403 {
		t.Fatalf("POST with a wrong CSRF token: %d", resp.StatusCode)
	}
	other, otherLR := cookieLogin(t, ts, "op@vendor.com", "operator-password", nil)
	if resp, _ := cookieCall(t, ts, c, otherLR.CSRFToken, "POST", "/api/v1/groups", group); resp.StatusCode != 403 {
		t.Fatalf("POST with another session's CSRF token: %d", resp.StatusCode)
	}
	if resp, body := cookieCall(t, ts, c, lr.CSRFToken, "POST", "/api/v1/groups", group); resp.StatusCode/100 != 2 {
		t.Fatalf("POST with the CSRF token: %d %s", resp.StatusCode, body)
	}
	// Bearer tokens (armadactl, scripts) need no CSRF token, and a sign-in
	// that doesn't ask for a cookie gets its token as before.
	var plain api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "op@vendor.com", Password: "operator-password"}, &plain)
	if !strings.HasPrefix(plain.Token, "st_") || plain.CSRFToken != "" {
		t.Fatalf("API sign-in: %+v", plain)
	}
	if code := call(t, ts, plain.Token, "POST", "/api/v1/groups", api.DeviceGroup{Name: "kiosks2", Labels: group.Labels}, nil); code/100 != 2 {
		t.Fatalf("bearer POST: %d", code)
	}
	// Only dashboard sessions are accepted in the cookie.
	var tok struct {
		Token string `json:"token"`
	}
	call(t, ts, plain.Token, "POST", "/api/v1/me/tokens", map[string]string{"name": "script"}, &tok)
	if !strings.HasPrefix(tok.Token, "ut_") {
		t.Fatalf("personal token %q", tok.Token)
	}
	if resp, _ := cookieCall(t, ts, &http.Cookie{Name: sessionCookie, Value: tok.Token}, "", "GET", "/api/v1/me", nil); resp.StatusCode != 401 {
		t.Fatalf("personal token in the cookie: %d", resp.StatusCode)
	}

	// Signing out ends the session and clears the cookie; the old cookie
	// no longer works, and the 401 clears it too.
	resp, _ = cookieCall(t, ts, c, lr.CSRFToken, "POST", "/api/v1/auth/logout", nil)
	cleared := false
	for _, ck := range resp.Cookies() {
		cleared = cleared || (ck.Name == sessionCookie && ck.MaxAge < 0)
	}
	if resp.StatusCode != 204 || !cleared {
		t.Fatalf("logout: %d, cookie cleared %v", resp.StatusCode, cleared)
	}
	resp, _ = cookieCall(t, ts, c, "", "GET", "/api/v1/me", nil)
	cleared = false
	for _, ck := range resp.Cookies() {
		cleared = cleared || (ck.Name == sessionCookie && ck.MaxAge < 0)
	}
	if resp.StatusCode != 401 || !cleared {
		t.Fatalf("after logout: %d, cookie cleared %v", resp.StatusCode, cleared)
	}
	// Logging out without the CSRF token is refused (a forged sign-out).
	if resp, _ := cookieCall(t, ts, other, "", "POST", "/api/v1/auth/logout", nil); resp.StatusCode != 403 {
		t.Fatalf("logout without CSRF token: %d", resp.StatusCode)
	}
}

func TestMySessions(t *testing.T) {
	_, ts := setup(t)
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "a@vendor.com", Role: api.RoleOperator, Password: "first-password"}, nil)
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "b@vendor.com", Role: api.RoleOperator, Password: "second-password"}, nil)
	c, lr := cookieLogin(t, ts, "a@vendor.com", "first-password", nil)
	var laptop, phone api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "a@vendor.com", Password: "first-password"}, &laptop)
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "a@vendor.com", Password: "first-password"}, &phone)
	var b api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "b@vendor.com", Password: "second-password"}, &b)

	list := func() []api.Session {
		t.Helper()
		var out []api.Session
		_, body := cookieCall(t, ts, c, "", "GET", "/api/v1/me/sessions", nil)
		json.Unmarshal(body, &out)
		return out
	}
	got := list()
	current := 0
	for _, x := range got {
		if x.Current {
			current++
		}
	}
	if len(got) != 3 || current != 1 {
		t.Fatalf("sessions %+v", got)
	}
	// Someone else's session can't be ended from here.
	var bs []api.Session
	call(t, ts, b.Token, "GET", "/api/v1/me/sessions", nil, &bs)
	if resp, _ := cookieCall(t, ts, c, lr.CSRFToken, "DELETE", "/api/v1/me/sessions/"+bs[0].ID, nil); resp.StatusCode != 404 {
		t.Fatalf("ended another user's session: %d", resp.StatusCode)
	}
	// End one: that token stops working.
	var victim string
	for _, x := range got {
		if !x.Current {
			victim = x.ID
			break
		}
	}
	if resp, _ := cookieCall(t, ts, c, lr.CSRFToken, "DELETE", "/api/v1/me/sessions/"+victim, nil); resp.StatusCode != 204 {
		t.Fatalf("end session: %d", resp.StatusCode)
	}
	if n := len(list()); n != 2 {
		t.Fatalf("%d sessions after ending one", n)
	}
	// End all the others: only this one is left, and the others' tokens fail.
	if resp, _ := cookieCall(t, ts, c, lr.CSRFToken, "DELETE", "/api/v1/me/sessions/others", nil); resp.StatusCode != 204 {
		t.Fatalf("end others: %d", resp.StatusCode)
	}
	if got := list(); len(got) != 1 || !got[0].Current {
		t.Fatalf("after ending the others: %+v", got)
	}
	if call(t, ts, laptop.Token, "GET", "/api/v1/me", nil, nil) != 401 || call(t, ts, phone.Token, "GET", "/api/v1/me", nil, nil) != 401 {
		t.Fatal("an ended session still works")
	}
	if call(t, ts, b.Token, "GET", "/api/v1/me", nil, nil) != 200 {
		t.Fatal("another user's session was ended")
	}
}
