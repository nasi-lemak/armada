package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/store"
)

// An edit replaces the whole object. With the header Armada-Updated-At, set
// to the updated_at of the object it is based on, it is refused if someone
// else has saved the object since, instead of undoing their change.

const updatedAtHeader = "Armada-Updated-At"

// editable loads what guardEdit needs of an object: when it was last saved,
// and which client it belongs to.
type editable func(ctx context.Context, st *store.Store, id string) (updated time.Time, client api.Selector, err error)

var editables = map[string]editable{
	"alert-rules/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetAlertRule(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	"channels/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetChannel(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	"cert-policies/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetCertPolicy(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	"event-hooks/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetEventHook(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	"scheduled-actions/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetScheduledAction(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	"service-plans/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetServicePlan(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, o.ClientScope, nil
	},
	// The rest is for fleet-wide accounts only.
	"config-profiles/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetConfigProfile(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, api.Selector{}, nil
	},
	"groups/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetDeviceGroup(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, api.Selector{}, nil
	},
	"monitors/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetMonitor(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, api.Selector{}, nil
	},
	"self-healing/{id}": func(ctx context.Context, st *store.Store, id string) (time.Time, api.Selector, error) {
		o, err := st.GetSelfHealingRule(ctx, id)
		if err != nil {
			return time.Time{}, api.Selector{}, err
		}
		return o.UpdatedAt, api.Selector{}, nil
	},
}

// guardEdit runs edits one at a time, and refuses one based on an older
// state of the object than the server's. maxBody is the handler's own limit.
func (s *Server) guardEdit(load editable, maxBody int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The whole request first, so a slow sender holds up nobody.
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		if err != nil {
			writeError(w, http.StatusBadRequest, "the request broke off")
			return
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
		s.editMu.Lock()
		defer s.editMu.Unlock()
		v := r.Header.Get(updatedAtHeader)
		if v == "" {
			next(w, r)
			return
		}
		based, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, updatedAtHeader+" must be the object's updated_at")
			return
		}
		is, client, err := load(r.Context(), s.store, r.PathValue("id"))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, err)
			return
		}
		// Not found, or not theirs to know of: the handler says so.
		if p := principalFrom(r.Context()); err == nil && p.scoped() {
			if see, _ := clientObjectAccess(p, client); !see {
				next(w, r)
				return
			}
		}
		// Milliseconds: what the database keeps of some of them.
		if err == nil && is.UnixMilli() != based.UnixMilli() {
			writeError(w, http.StatusConflict, "someone else changed this after you opened it. Nothing was saved: reload the page to see their version, then make your change again")
			return
		}
		next(w, r)
	}
}
