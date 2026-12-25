package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

const usersSchema = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash TEXT NOT NULL,
	spec TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_tokens (
	id TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_used_at INTEGER NOT NULL DEFAULT 0
);
`

func scanUser(sc scanner) (*api.User, string, error) {
	var spec, hash string
	if err := sc.Scan(&spec, &hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	var u api.User
	if err := json.Unmarshal([]byte(spec), &u); err != nil {
		return nil, "", err
	}
	return &u, hash, nil
}

// CreateUser stores a new user with a password hash.
func (s *Store) CreateUser(ctx context.Context, u *api.User, passwordHash string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO users (id, email, password_hash, spec) VALUES (?,?,?,?)`,
		u.ID, strings.ToLower(u.Email), passwordHash, mustJSON(u))
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// UpdateUser saves a user's profile (not the password).
func (s *Store) UpdateUser(ctx context.Context, u *api.User) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET spec=? WHERE id=?`, mustJSON(u), u.ID)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// UpdateUserEmail changes a user's sign-in email (and saves their profile).
func (s *Store) UpdateUserEmail(ctx context.Context, u *api.User) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET email=?, spec=? WHERE id=?`, strings.ToLower(u.Email), mustJSON(u), u.ID)
	if isUnique(err) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	return expectOne(res)
}

// SetPassword replaces a user's password hash and ends their sessions.
func (s *Store) SetPassword(ctx context.Context, id, hash string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash=? WHERE id=?`, hash, id)
	if err != nil {
		return err
	}
	if err := expectOne(res); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, id)
	return err
}

// GetUser loads a user by ID.
func (s *Store) GetUser(ctx context.Context, id string) (*api.User, error) {
	u, _, err := scanUser(s.db.QueryRowContext(ctx, `SELECT spec, password_hash FROM users WHERE id=?`, id))
	return u, err
}

// UserByEmail loads a user and their password hash.
func (s *Store) UserByEmail(ctx context.Context, email string) (*api.User, string, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT spec, password_hash FROM users WHERE email=?`, strings.ToLower(email)))
}

// ListUsers returns all users by email.
func (s *Store) ListUsers(ctx context.Context) ([]*api.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT spec, password_hash FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.User
	for rows.Next() {
		u, _, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUser removes a user, their sessions and tokens.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// CreateSession stores a session token hash. method records how the user
// signed in ("password" or "sso").
func (s *Store) CreateSession(ctx context.Context, id, tokenHash, userID, method string, created, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id, token_hash, user_id, method, expires_at, created_at) VALUES (?,?,?,?,?,?)`,
		id, tokenHash, userID, method, ts(expires), ts(created))
	return err
}

// SessionInfo describes how and when a session was signed in.
type SessionInfo struct {
	Method    string
	CreatedAt time.Time
	// VerifiedAt is when the user last proved who they are in this
	// session: signing in, or a step-up since.
	VerifiedAt time.Time
}

// SessionUser resolves a session token hash to its user, extending the
// session (sliding expiry) when more than half of its lifetime has passed.
func (s *Store) SessionUser(ctx context.Context, tokenHash string, now time.Time, ttl time.Duration) (*api.User, SessionInfo, error) {
	var userID string
	var info SessionInfo
	var exp, created, verified int64
	err := s.db.QueryRowContext(ctx, `SELECT user_id, method, expires_at, created_at, verified_at FROM sessions WHERE token_hash=?`, tokenHash).Scan(&userID, &info.Method, &exp, &created, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, info, ErrNotFound
	} else if err != nil {
		return nil, info, err
	}
	info.CreatedAt, info.VerifiedAt = fromTS(created), fromTS(max(created, verified))
	if now.After(fromTS(exp)) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, tokenHash)
		return nil, info, ErrNotFound
	}
	if fromTS(exp).Sub(now) < ttl/2 {
		_, _ = s.db.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE token_hash=?`, ts(now.Add(ttl)), tokenHash)
	}
	u, err := s.GetUser(ctx, userID)
	return u, info, err
}

// DeleteUserSessionsExcept signs a user out of every session but one
// (identified by its token hash).
func (s *Store) DeleteUserSessionsExcept(ctx context.Context, userID, keepHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, userID, keepHash)
	return err
}

// DeleteUserSessions signs a user out everywhere.
func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// UserSession is one of a user's dashboard sessions.
type UserSession struct {
	ID        string
	TokenHash string
	Method    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// ListUserSessions returns a user's unexpired sessions, newest first.
func (s *Store) ListUserSessions(ctx context.Context, userID string, now time.Time) ([]UserSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, token_hash, method, created_at, expires_at FROM sessions
		WHERE user_id=? AND expires_at >= ? ORDER BY created_at DESC, id`, userID, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSession
	for rows.Next() {
		var u UserSession
		var c, e int64
		if err := rows.Scan(&u.ID, &u.TokenHash, &u.Method, &c, &e); err != nil {
			return nil, err
		}
		u.CreatedAt, u.ExpiresAt = fromTS(c), fromTS(e)
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUserSession ends one of a user's sessions by its ID.
func (s *Store) DeleteUserSession(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id=?`, userID, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

// PruneSessions deletes expired sessions.
func (s *Store) PruneSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, ts(now))
	return err
}

// CreateUserToken stores a personal API token hash.
func (s *Store) CreateUserToken(ctx context.Context, userID string, t *api.APIToken, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_tokens (id, token_hash, user_id, name, created_at) VALUES (?,?,?,?,?)`,
		t.ID, tokenHash, userID, t.Name, ts(t.CreatedAt))
	return err
}

// TokenUser resolves a personal API token hash to its user and records its use.
func (s *Store) TokenUser(ctx context.Context, tokenHash string, now time.Time) (*api.User, error) {
	var userID string
	var last int64
	err := s.db.QueryRowContext(ctx, `SELECT user_id, last_used_at FROM user_tokens WHERE token_hash=?`, tokenHash).Scan(&userID, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	if now.Sub(fromTS(last)) > time.Minute {
		_, _ = s.db.ExecContext(ctx, `UPDATE user_tokens SET last_used_at=? WHERE token_hash=?`, ts(now), tokenHash)
	}
	return s.GetUser(ctx, userID)
}

// ListUserTokens lists a user's personal API tokens.
func (s *Store) ListUserTokens(ctx context.Context, userID string) ([]*api.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at, last_used_at FROM user_tokens WHERE user_id=? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*api.APIToken{}
	for rows.Next() {
		var t api.APIToken
		var created, last int64
		if err := rows.Scan(&t.ID, &t.Name, &created, &last); err != nil {
			return nil, err
		}
		t.CreatedAt = fromTS(created)
		if last > 0 {
			l := fromTS(last)
			t.LastUsedAt = &l
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// DeleteUserToken revokes one of a user's tokens.
func (s *Store) DeleteUserToken(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM user_tokens WHERE id=? AND user_id=?`, id, userID)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// MarkSessionVerified records a step-up: the user proved who they are again
// in this session at at.
func (s *Store) MarkSessionVerified(ctx context.Context, tokenHash string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET verified_at=? WHERE token_hash=?`, ts(at), tokenHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
