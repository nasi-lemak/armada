package server

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"golang.org/x/crypto/bcrypt"

	"github.com/nasi-lemak/armada/internal/api"
)

// Step-up authentication: some operations need the person to have proved
// who they are recently in this session, not just to hold a session. A
// stolen session cookie or a script running in the dashboard then can't
// wipe devices, run commands across the fleet or change who has access.
//
// It applies to dashboard sessions. The server's admin token and personal
// API tokens are long-lived secrets used by scripts; they are guarded by
// being created only after a step-up (personal tokens) and by being kept
// out of the browser.

// stepUpMethods lists how a user can step up.
func (s *Server) stepUpMethods(u *api.User) []string {
	var m []string
	if !u.NoPassword && s.cfg.PasswordLogin {
		m = append(m, "password")
	}
	if u.TwoFactor {
		m = append(m, "totp")
	}
	if u.Passkeys > 0 && s.cfg.Android.PublicURL != "" {
		m = append(m, "passkey")
	}
	if s.sso != nil && u.SSO {
		m = append(m, "sso")
	}
	return m
}

// stepUpNeeded reports whether p must step up before a sensitive operation
// allowed within window of the last sign-in or confirmation.
func (s *Server) stepUpNeeded(p *principal, window time.Duration) bool {
	return p != nil && p.sessionHash != "" && window > 0 && s.now().Sub(p.verifiedAt) > window
}

// passkeyStepUpWindow guards adding a passkey even with -step-up-window 0:
// a stolen session must not be able to add a permanent way in.
const passkeyStepUpWindow = 15 * time.Minute

// requireStepUp answers 403 (step_up_required) and returns false if the
// caller must prove who they are again before doing what.
func (s *Server) requireStepUp(w http.ResponseWriter, r *http.Request, what string) bool {
	return s.requireStepUpWithin(w, r, what, s.cfg.StepUpWindow)
}

func (s *Server) requireStepUpWithin(w http.ResponseWriter, r *http.Request, what string, window time.Duration) bool {
	p := principalFrom(r.Context())
	if !s.stepUpNeeded(p, window) {
		return true
	}
	var methods []string
	if p.user != nil {
		methods = s.stepUpMethods(p.user)
	}
	writeJSON(w, http.StatusForbidden, api.StepUpRequired{
		Error:          fmt.Sprintf("confirm it's you to %s (you last signed in or confirmed more than %s ago)", what, fmtWindow(window)),
		StepUpRequired: true, ReauthRequired: true, Methods: methods, Action: what,
	})
	return false
}

func fmtWindow(d time.Duration) string {
	if d%time.Minute == 0 {
		return plural(int(d/time.Minute), "minute")
	}
	return d.String()
}

// stepUp wraps a handler that always needs a recent step-up.
func (s *Server) stepUp(what string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.requireStepUp(w, r, what) {
			h(w, r)
		}
	}
}

// sensitiveAction says whether queueing an action of this type on one
// device needs a step-up, and what to call it. (A command on one device is
// everyday troubleshooting; on many, see sensitiveBulk.)
func sensitiveAction(typ string) (string, bool) {
	if typ == api.ActionWipe {
		return "wipe a device", true
	}
	return "", false
}

// sensitiveBulk says whether a bulk operation over n devices needs a
// step-up.
func (s *Server) sensitiveBulk(op string, n int) (string, bool) {
	switch op {
	case api.ActionWipe:
		return "wipe devices", true
	case api.ActionExec:
		return "run a command on several devices", true
	}
	if s.cfg.StepUpBulkDevices > 0 && n > s.cfg.StepUpBulkDevices {
		return fmt.Sprintf("change more than %d devices at once", s.cfg.StepUpBulkDevices), true
	}
	return "", false
}

func (s *Server) stepUpDone(r *http.Request, p *principal, how string) (time.Time, error) {
	now := s.now()
	if err := s.store.MarkSessionVerified(r.Context(), p.sessionHash, now); err != nil {
		return now, err
	}
	for _, k := range loginKeys(p.user.Email, s.clientIP(r)) {
		if !strings.HasPrefix(k, "ip:") {
			s.logins.reset(k)
		}
	}
	s.logEvent(r.Context(), "user.step_up", "", "", fmt.Sprintf("%s confirmed it's them (%s)", p.user.Email, how))
	return now.Add(s.cfg.StepUpWindow), nil
}

// handleStepUp confirms who is signed in with their password or an
// authenticator code.
func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if !requireSessionUser(w, p) {
		return
	}
	var req api.StepUpRequest
	if !readJSON(w, r, &req) {
		return
	}
	now := s.now()
	keys := loginKeys(p.user.Email, s.clientIP(r))
	if s.logins.blocked(keys, now) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again in 15 minutes")
		return
	}
	how := ""
	switch {
	case req.Password != "":
		if p.user.NoPassword || !s.cfg.PasswordLogin {
			writeError(w, http.StatusBadRequest, "you don't sign in with a password here")
			return
		}
		_, hash, err := s.store.UserByEmail(ctx, p.user.Email)
		if err != nil {
			s.internalError(w, err)
			return
		}
		if hash == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
			s.logins.fail(keys, now)
			writeError(w, http.StatusForbidden, "wrong password")
			return
		}
		how = "password"
	case req.Code != "":
		if !p.user.TwoFactor {
			writeError(w, http.StatusBadRequest, "you have no authenticator app set up")
			return
		}
		if len(normalizeRecovery(req.Code)) != 6 {
			// Recovery codes are for getting back in, not for this.
			writeError(w, http.StatusBadRequest, "enter the 6-digit code from your authenticator app")
			return
		}
		ok, factor, err := s.checkSecondFactor(ctx, p.user, req.Code)
		if err != nil {
			s.internalError(w, err)
			return
		}
		if !ok {
			s.logins.fail(keys, now)
			writeError(w, http.StatusForbidden, "that code didn't work")
			return
		}
		how = factor
	default:
		writeError(w, http.StatusBadRequest, "enter your password or a code from your authenticator app")
		return
	}
	until, err := s.stepUpDone(r, p, how)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.StepUpResult{VerifiedUntil: until})
}

func (s *Server) handleStepUpPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if !requireSessionUser(w, p) {
		return
	}
	wa, origin, err := s.webauthnFor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.loadWAUser(ctx, p.user)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(user.creds) == 0 {
		writeError(w, http.StatusBadRequest, "you have no passkeys")
		return
	}
	opts, session, err := wa.BeginLogin(user)
	if err != nil {
		s.internalError(w, err)
		return
	}
	id, err := s.newCeremony(passkeyCeremony{kind: "step-up", userID: p.user.ID, challenge: p.sessionHash, origin: origin, session: *session})
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, api.PasskeyCeremony{Ceremony: id, Options: opts})
}

func (s *Server) handleStepUpPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if !requireSessionUser(w, p) {
		return
	}
	var req api.PasskeyFinish
	if !readJSON(w, r, &req) {
		return
	}
	wa, origin, err := s.webauthnFor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, ok := s.takeCeremony(req.Ceremony, "step-up", origin)
	// The ceremony belongs to this session, not just this user.
	if !ok || c.userID != p.user.ID || c.challenge != p.sessionHash {
		writeError(w, http.StatusUnauthorized, "this confirmation has expired; try again")
		return
	}
	now := s.now()
	keys := loginKeys(p.user.Email, s.clientIP(r))
	if s.logins.blocked(keys, now) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again in 15 minutes")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		writeError(w, http.StatusBadRequest, "the browser's passkey response is invalid")
		return
	}
	user, err := s.loadWAUser(ctx, p.user)
	if err != nil {
		s.internalError(w, err)
		return
	}
	cred, err := wa.ValidateLogin(user, c.session, parsed)
	if err == nil {
		err = s.recordUse(ctx, cred)
	}
	if err != nil {
		s.log.Info("passkey step-up rejected", "user", p.user.Email, "err", err)
		s.logins.fail(keys, now)
		writeError(w, http.StatusForbidden, "the passkey couldn't be verified")
		return
	}
	until, err := s.stepUpDone(r, p, "passkey")
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.StepUpResult{VerifiedUntil: until})
}
