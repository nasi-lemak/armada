package server

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

var channelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.store.ListTokens(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if ts == nil {
		ts = []*api.EnrollmentToken{}
	}
	writeJSON(w, http.StatusOK, ts)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req api.CreateTokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	if req.Channel == "" {
		req.Channel = "stable"
	}
	if !channelRe.MatchString(req.Channel) {
		writeError(w, http.StatusBadRequest, "invalid channel")
		return
	}
	if req.Labels == nil {
		req.Labels = map[string]string{}
	}
	switch req.Lifecycle {
	case "", api.LifecycleActive:
		req.Lifecycle = api.LifecycleActive
	case api.LifecycleSpare:
		// Spares are the vendor's stock: only fleet-wide operators can put
		// them into service, so only they enroll them.
		if api.RoleRank(principalFrom(r.Context()).fleetRole()) < api.RoleRank(api.RoleOperator) {
			writeError(w, http.StatusForbidden, "spare tokens need the operator role on the whole fleet")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "lifecycle must be active or spare")
		return
	}
	// Without a fleet-wide operator grant, people can only enroll devices
	// where they are operators. With several such grants (e.g. two
	// customers), the labels must pick one.
	var clientScope api.Selector // set when a client account makes the token
	if p := principalFrom(r.Context()); api.RoleRank(p.fleetRole()) < api.RoleRank(api.RoleOperator) {
		var cands []api.Selector
		for _, g := range p.grants {
			if !scopeEmpty(g.Scope) && api.RoleRank(g.Role) >= api.RoleRank(api.RoleOperator) {
				cands = append(cands, g.Scope)
			}
		}
		if len(cands) == 0 {
			writeError(w, http.StatusForbidden, "enrolling devices needs the operator role on some devices")
			return
		}
		sc := cands[0]
		if len(cands) > 1 {
			found := false
			for _, cand := range cands {
				ok := true
				for k, v := range cand.Labels {
					ok = ok && req.Labels[k] == v
				}
				if ok && len(cand.Labels) > 0 {
					sc, found = cand, true
					break
				}
			}
			if !found {
				var opts []string
				for _, cand := range cands {
					opts = append(opts, selText(cand))
				}
				writeError(w, http.StatusBadRequest, "say which devices this token is for: add the labels of one of "+strings.Join(opts, "; "))
				return
			}
		}
		for k, v := range sc.Labels {
			if v != "*" {
				req.Labels[k] = v
			}
		}
		if sc.Channel != "" {
			req.Channel = sc.Channel
		}
		clientScope = sc
	}
	if err := validLabels(req.Labels); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MaxUses < 0 || req.TTLSeconds < 0 {
		writeError(w, http.StatusBadRequest, "max_uses and ttl_seconds must not be negative")
		return
	}
	now := s.now()
	t := &api.EnrollmentToken{
		ID:          newID("tok"),
		Description: truncate(req.Description, 256),
		Channel:     req.Channel,
		Labels:      req.Labels,
		MaxUses:     req.MaxUses,
		CreatedAt:   now,
		Lifecycle:   req.Lifecycle,
		Token:       newSecret("et"),
		ClientScope: clientScope,
	}
	if req.TTLSeconds > 0 {
		exp := now.Add(time.Duration(req.TTLSeconds) * time.Second)
		t.ExpiresAt = &exp
	}
	if err := s.store.CreateToken(r.Context(), t, hashSecret(t.Token)); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.store.RevokeToken(r.Context(), r.PathValue("id")); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
