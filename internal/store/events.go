package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// AddEvent appends to the activity log.
func (s *Store) AddEvent(ctx context.Context, e api.Event) error {
	return s.RecordEvent(ctx, &e)
}

// PutSite creates or replaces a site (another server reporting here).
func (s *Store) PutSite(ctx context.Context, site *api.Site) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sites (id, spec, created_at, token_hash) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET spec=excluded.spec, token_hash=excluded.token_hash`,
		site.ID, mustJSON(site), ts(site.CreatedAt), site.TokenHash)
	return err
}

// SiteIDByTokenHash finds which site a token belongs to, without loading
// any site's snapshot.
func (s *Store) SiteIDByTokenHash(ctx context.Context, tokenHash string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM sites WHERE token_hash = ? AND token_hash <> ''`, tokenHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// UpdateSite changes a site in one transaction: fn sees its current state
// (so a slow report can't undo a token rotation or bring back a deleted
// site). With tokenHash set, the site must still have that token.
func (s *Store) UpdateSite(ctx context.Context, id, tokenHash string, fn func(*api.Site) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var spec, cur string
	err = tx.QueryRowContext(ctx, `SELECT spec, token_hash FROM sites WHERE id = ?`, id).Scan(&spec, &cur)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && tokenHash != "" && cur != tokenHash) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var site api.Site
	if err := json.Unmarshal([]byte(spec), &site); err != nil {
		return err
	}
	if err := fn(&site); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sites SET spec = ?, token_hash = ? WHERE id = ?`, mustJSON(&site), site.TokenHash, id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetSite loads a site.
func (s *Store) GetSite(ctx context.Context, id string) (*api.Site, error) {
	var site api.Site
	if err := s.getDoc(ctx, "sites", id, &site); err != nil {
		return nil, err
	}
	return &site, nil
}

// ListSites returns every site, oldest first.
func (s *Store) ListSites(ctx context.Context) ([]*api.Site, error) {
	return listDocs[api.Site](ctx, s, "sites")
}

// DeleteSite removes a site.
func (s *Store) DeleteSite(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "sites", id)
}

// PutEventHook creates or replaces an event webhook.
func (s *Store) PutEventHook(ctx context.Context, h *api.EventHook) error {
	return s.putDoc(ctx, "event_hooks", h.ID, h.CreatedAt, h)
}

// GetEventHook loads an event webhook.
func (s *Store) GetEventHook(ctx context.Context, id string) (*api.EventHook, error) {
	var h api.EventHook
	if err := s.getDoc(ctx, "event_hooks", id, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// ListEventHooks returns every event webhook, oldest first.
func (s *Store) ListEventHooks(ctx context.Context) ([]*api.EventHook, error) {
	return listDocs[api.EventHook](ctx, s, "event_hooks")
}

// DeleteEventHook removes an event webhook.
func (s *Store) DeleteEventHook(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "event_hooks", id)
}

// EventFilter narrows an activity-log query. Empty fields don't filter.
type EventFilter struct {
	DeviceID     string
	DeploymentID string
	// DeviceIDs, when non-nil, limits results to events about these devices
	// (a client account's view). An empty non-nil slice matches nothing.
	DeviceIDs []string
	// Types are exact event types, or prefixes ending in "*" ("alert.*").
	// ExcludeTypes, in the same form, drops events.
	Types, ExcludeTypes []string
	// Actor is a user's email or token name; "system" matches events with no actor.
	Actor string
	// Text matches anywhere in the message (case-insensitive for ASCII).
	Text         string
	Since, Until time.Time // [Since, Until)
	BeforeID     int64     // paging: only events older than this ID
	ByTime       bool      // order by time, then ID (default: ID), newest first
}

// likeEscape escapes LIKE wildcards; use with ESCAPE '\'.
func likeEscape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
}

// ListEvents returns recent events, optionally filtered by device or rollout.
func (s *Store) ListEvents(ctx context.Context, deviceID, deploymentID string, limit int) ([]*api.Event, error) {
	return s.QueryEvents(ctx, EventFilter{DeviceID: deviceID, DeploymentID: deploymentID}, limit)
}

// QueryEvents returns events matching f, newest first.
func (s *Store) QueryEvents(ctx context.Context, f EventFilter, limit int) ([]*api.Event, error) {
	if f.DeviceIDs != nil && len(f.DeviceIDs) == 0 {
		return nil, nil
	}
	q := `SELECT id, time, type, device_id, deployment_id, message, actor, hash FROM events WHERE 1=1`
	var args []any
	if f.DeviceID != "" {
		q += ` AND device_id=?`
		args = append(args, f.DeviceID)
	}
	if f.DeploymentID != "" {
		q += ` AND deployment_id=?`
		args = append(args, f.DeploymentID)
	}
	if f.DeviceIDs != nil {
		q += ` AND device_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(f.DeviceIDs)), ",") + `)`
		for _, id := range f.DeviceIDs {
			args = append(args, id)
		}
	}
	if len(f.Types) > 0 {
		var ors []string
		for _, t := range f.Types {
			if p, ok := strings.CutSuffix(t, "*"); ok {
				ors = append(ors, `type LIKE ? ESCAPE '\'`)
				args = append(args, likeEscape(p)+"%")
			} else {
				ors = append(ors, `type=?`)
				args = append(args, t)
			}
		}
		q += ` AND (` + strings.Join(ors, " OR ") + `)`
	}
	for _, t := range f.ExcludeTypes {
		if p, ok := strings.CutSuffix(t, "*"); ok {
			q += ` AND type NOT LIKE ? ESCAPE '\'`
			args = append(args, likeEscape(p)+"%")
		} else {
			q += ` AND type<>?`
			args = append(args, t)
		}
	}
	switch {
	case f.Actor == "system":
		q += ` AND actor=''`
	case f.Actor != "":
		q += ` AND actor=?`
		args = append(args, f.Actor)
	}
	if f.Text != "" {
		q += ` AND message LIKE ? ESCAPE '\'`
		args = append(args, "%"+likeEscape(f.Text)+"%")
	}
	if !f.Since.IsZero() {
		q += ` AND time>=?`
		args = append(args, ts(f.Since))
	}
	if !f.Until.IsZero() {
		q += ` AND time<?`
		args = append(args, ts(f.Until))
	}
	if f.BeforeID > 0 {
		q += ` AND id<?`
		args = append(args, f.BeforeID)
	}
	args = append(args, limit)
	order := ` ORDER BY id DESC LIMIT ?`
	if f.ByTime {
		order = ` ORDER BY time DESC, id DESC LIMIT ?`
	}
	rows, err := s.db.QueryContext(ctx, q+order, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Event
	for rows.Next() {
		var e api.Event
		var t int64
		if err := rows.Scan(&e.ID, &t, &e.Type, &e.DeviceID, &e.DeploymentID, &e.Message, &e.Actor, &e.Hash); err != nil {
			return nil, err
		}
		e.Time = fromTS(t)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// EventTypes lists the event types recorded, for filter menus.
func (s *Store) EventTypes(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT type FROM events ORDER BY type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
