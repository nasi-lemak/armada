package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// Dashboard sessions travel in an HttpOnly cookie, so script running in the
// page (an XSS) can't read them. The dashboard asks for this by sending
// X-Armada-Session: cookie when it signs in; the response then carries a
// CSRF token instead of the session token. Requests authenticated by the
// cookie that change anything must send the CSRF token in X-CSRF-Token.
// SameSite=Strict already keeps other sites from sending the cookie; the
// token is a second, independent check.
//
// Bearer tokens (armadactl, scripts, the admin token) are unchanged: they
// aren't sent by the browser on its own, so they need no CSRF token.

const (
	sessionCookie = "armada_session"
	csrfHeader    = "X-CSRF-Token"
	// cookieSessionHeader is how a sign-in asks for a cookie session.
	cookieSessionHeader = "X-Armada-Session"
)

// csrfFor derives a session's CSRF token from its stored hash: stable for
// the session's life (and across server restarts), different per session,
// and not computable without the session itself.
func csrfFor(sessionHash string) string {
	sum := sha256.Sum256([]byte("armada-csrf\x00" + sessionHash))
	return hex.EncodeToString(sum[:16])
}

func validCSRF(got, sessionHash string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(csrfFor(sessionHash))) == 1
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// secureRequest reports whether the browser reached us over HTTPS
// (directly or through a TLS-terminating proxy).
func secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// deliverSession hands a new dashboard session to the browser as a cookie
// when the sign-in asked for one, replacing the token in the response with
// the session's CSRF token.
func deliverSession(w http.ResponseWriter, r *http.Request, lr *api.LoginResponse) {
	if r.Header.Get(cookieSessionHeader) != "cookie" || !strings.HasPrefix(lr.Token, "st_") {
		return
	}
	// A session cookie (no expiry): the server ends the session after
	// SessionTTL without activity, and closing the browser drops it.
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: lr.Token, Path: "/",
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
	lr.CSRFToken = csrfFor(hashSecret(lr.Token))
	lr.Token = ""
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
}

// ---- your sessions ----

func (s *Server) handleListMySessions(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p.user == nil {
		writeError(w, http.StatusBadRequest, "the admin token has no sessions")
		return
	}
	list, err := s.store.ListUserSessions(r.Context(), p.user.ID, s.now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]api.Session, 0, len(list))
	for _, x := range list {
		out = append(out, api.Session{ID: x.ID, Method: x.Method, CreatedAt: x.CreatedAt, ExpiresAt: x.ExpiresAt,
			Current: p.sessionHash != "" && x.TokenHash == p.sessionHash})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleEndMySession signs one of your sessions out ({id}), or every one
// but the current ({id} = "others").
func (s *Server) handleEndMySession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	if p.user == nil {
		writeError(w, http.StatusBadRequest, "the admin token has no sessions")
		return
	}
	id := r.PathValue("id")
	if id == "others" {
		if err := s.store.DeleteUserSessionsExcept(ctx, p.user.ID, p.sessionHash); err != nil {
			s.internalError(w, err)
			return
		}
		s.logEvent(ctx, "user.sessions_ended", "", "", p.user.Email+" signed out their other sessions")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	err := s.store.DeleteUserSession(ctx, p.user.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such session")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "user.sessions_ended", "", "", fmt.Sprintf("%s signed out session %s", p.user.Email, id))
	w.WriteHeader(http.StatusNoContent)
}
