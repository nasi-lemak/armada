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

const tokenCols = `id, description, channel, labels, max_uses, uses, expires_at, revoked, created_at, lifecycle, client_scope`

func scanToken(sc scanner) (*api.EnrollmentToken, error) {
	var t api.EnrollmentToken
	var labels string
	var expires sql.NullInt64
	var revoked int
	var created int64
	var clientScope string
	if err := sc.Scan(&t.ID, &t.Description, &t.Channel, &labels, &t.MaxUses, &t.Uses, &expires, &revoked, &created, &t.Lifecycle, &clientScope); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(labels), &t.Labels)
	if clientScope != "" {
		_ = json.Unmarshal([]byte(clientScope), &t.ClientScope)
	}
	if expires.Valid {
		e := fromTS(expires.Int64)
		t.ExpiresAt = &e
	}
	t.Revoked = revoked != 0
	t.CreatedAt = fromTS(created)
	return &t, nil
}

// CreateToken stores an enrollment token (hashed).
func (s *Store) CreateToken(ctx context.Context, t *api.EnrollmentToken, tokenHash string) error {
	var expires any
	if t.ExpiresAt != nil {
		expires = ts(*t.ExpiresAt)
	}
	if t.Lifecycle == "" {
		t.Lifecycle = api.LifecycleActive
	}
	clientScope := ""
	if t.ClientScope.Channel != "" || len(t.ClientScope.Labels) > 0 {
		clientScope = mustJSON(t.ClientScope)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO enrollment_tokens (`+tokenCols+`, token_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.Description, t.Channel, mustJSON(t.Labels), t.MaxUses, t.Uses, expires, boolInt(t.Revoked), ts(t.CreatedAt), t.Lifecycle, clientScope, tokenHash)
	return err
}

// ListTokens returns all enrollment tokens.
func (s *Store) ListTokens(ctx context.Context) ([]*api.EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.EnrollmentToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken disables an enrollment token.
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE enrollment_tokens SET revoked=1 WHERE id=?`, id)
	if err != nil {
		return err
	}
	return expectOne(res)
}

// ErrTokenInvalid is returned when an enrollment token cannot be used.
var ErrTokenInvalid = errors.New("enrollment token is invalid, expired, revoked or used up")

// Enroll atomically consumes an enrollment token and creates the device.
// The device's channel and labels default to the token's.
// hwKey is the base64 PKIX public key of an attested hardware key, or "".
// PutScheduledAction creates or replaces a scheduled action.
func (s *Store) PutScheduledAction(ctx context.Context, a *api.ScheduledAction) error {
	return s.putDoc(ctx, "scheduled_actions", a.ID, a.CreatedAt, a)
}

// GetScheduledAction loads a scheduled action.
func (s *Store) GetScheduledAction(ctx context.Context, id string) (*api.ScheduledAction, error) {
	var a api.ScheduledAction
	if err := s.getDoc(ctx, "scheduled_actions", id, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// UpdateScheduledAction changes a scheduled action in one transaction, from
// its current state: a run that took a while doesn't undo an edit, pause
// or deletion made meanwhile. ErrNotFound if it's gone.
func (s *Store) UpdateScheduledAction(ctx context.Context, id string, fn func(*api.ScheduledAction)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var spec string
	err = tx.QueryRowContext(ctx, `SELECT spec FROM scheduled_actions WHERE id = ?`, id).Scan(&spec)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var a api.ScheduledAction
	if err := json.Unmarshal([]byte(spec), &a); err != nil {
		return err
	}
	fn(&a)
	if _, err := tx.ExecContext(ctx, `UPDATE scheduled_actions SET spec = ? WHERE id = ?`, mustJSON(&a), id); err != nil {
		return err
	}
	return tx.Commit()
}

// PutSelfHealingRule creates or replaces a self-healing rule.
func (s *Store) PutSelfHealingRule(ctx context.Context, r *api.SelfHealingRule) error {
	return s.putDoc(ctx, "self_healing", r.ID, r.CreatedAt, r)
}

// GetSelfHealingRule loads a self-healing rule.
func (s *Store) GetSelfHealingRule(ctx context.Context, id string) (*api.SelfHealingRule, error) {
	var r api.SelfHealingRule
	if err := s.getDoc(ctx, "self_healing", id, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListSelfHealingRules returns every self-healing rule, oldest first.
func (s *Store) ListSelfHealingRules(ctx context.Context) ([]*api.SelfHealingRule, error) {
	return listDocs[api.SelfHealingRule](ctx, s, "self_healing")
}

// DeleteSelfHealingRule removes a self-healing rule.
func (s *Store) DeleteSelfHealingRule(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "self_healing", id)
}

// ListScheduledActions returns every scheduled action, oldest first.
func (s *Store) ListScheduledActions(ctx context.Context) ([]*api.ScheduledAction, error) {
	return listDocs[api.ScheduledAction](ctx, s, "scheduled_actions")
}

// DeleteScheduledAction removes a scheduled action.
func (s *Store) DeleteScheduledAction(ctx context.Context, id string) error {
	return s.deleteDoc(ctx, "scheduled_actions", id)
}

// RegistrationID is how a serial number is stored and looked up.
func RegistrationID(serial string) string { return strings.ToUpper(strings.TrimSpace(serial)) }

// PutRegistration creates or replaces a pre-registration.
func (s *Store) PutRegistration(ctx context.Context, r *api.Registration) error {
	return s.putDoc(ctx, "registrations", RegistrationID(r.Serial), r.CreatedAt, r)
}

// GetRegistration returns the pre-registration for a serial number.
func (s *Store) GetRegistration(ctx context.Context, serial string) (*api.Registration, error) {
	var r api.Registration
	if err := s.getDoc(ctx, "registrations", RegistrationID(serial), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListRegistrations returns every pre-registration, oldest first.
func (s *Store) ListRegistrations(ctx context.Context) ([]*api.Registration, error) {
	return listDocs[api.Registration](ctx, s, "registrations")
}

// DeleteRegistration removes a pre-registration.
func (s *Store) DeleteRegistration(ctx context.Context, serial string) error {
	return s.deleteDoc(ctx, "registrations", RegistrationID(serial))
}

// EnrollOptions adjusts an enrollment.
type EnrollOptions struct {
	// ApplyRegistration, if set, is offered the unclaimed pre-registration
	// matching the device's serial (after the token's channel and labels
	// are applied). If it returns true the registration is claimed, in the
	// same transaction, so each is used once.
	ApplyRegistration func(*api.Registration, *api.Device, *api.EnrollmentToken) bool
	// Attempt, if set, names this enrollment (a hash of the device's secret
	// for it and the token). If it was made before, the device it made is
	// kept: d.ID becomes that device's, and nothing else changes. KeyHash
	// is the hash of the key a device with that ID got; a device whose key
	// has changed since can't be enrolled this way again.
	Attempt string
	KeyHash func(deviceID string) string
}

// enrolledBefore looks for the device an earlier try at the same
// enrollment made, and reports whether there is one.
func enrolledBefore(ctx context.Context, tx *sql.Tx, d *api.Device, hwKey string, o EnrollOptions) (bool, error) {
	var id, keyHash, oldHW string
	var enrolled, seen int64
	err := tx.QueryRowContext(ctx, `SELECT id, key_hash, hw_key, enrolled_at, last_seen_at FROM devices WHERE enroll_attempt=?`, o.Attempt).
		Scan(&id, &keyHash, &oldHW, &enrolled, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if keyHash != o.KeyHash(id) {
		return false, ErrTokenInvalid
	}
	if hwKey != oldHW {
		// Android makes a new hardware key for each try. It replaces the
		// earlier one only while no device has used that.
		if hwKey == "" || seen != enrolled {
			return false, ErrTokenInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET hw_key=?, attestation=? WHERE id=?`, hwKey, mustJSON(d.Attestation), id); err != nil {
			return false, err
		}
	}
	d.ID = id
	return true, nil
}

func (s *Store) Enroll(ctx context.Context, tokenHash string, d *api.Device, keyHash, hwKey string, now time.Time, opts ...EnrollOptions) error {
	defer s.devs.invalidate()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	attempt := ""
	for _, o := range opts {
		if o.Attempt == "" {
			continue
		}
		if again, err := enrolledBefore(ctx, tx, d, hwKey, o); err != nil {
			return err
		} else if again {
			return tx.Commit()
		}
		attempt, keyHash = o.Attempt, o.KeyHash(d.ID)
	}
	t, err := scanToken(tx.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens WHERE token_hash=?`, tokenHash))
	if errors.Is(err, ErrNotFound) {
		return ErrTokenInvalid
	} else if err != nil {
		return err
	}
	if t.Revoked || (t.MaxUses > 0 && t.Uses >= t.MaxUses) || (t.ExpiresAt != nil && now.After(*t.ExpiresAt)) {
		return ErrTokenInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses = uses + 1 WHERE id=?`, t.ID); err != nil {
		return err
	}
	d.Channel = t.Channel
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	for k, v := range t.Labels {
		d.Labels[k] = v
	}
	attestation := ""
	if d.Attestation != nil {
		attestation = mustJSON(d.Attestation)
	}
	// The token decides whether the device goes into service or into stock.
	d.Lifecycle, d.LifecycleInfo = api.LifecycleActive, nil
	lifeInfo := ""
	if t.Lifecycle == api.LifecycleSpare {
		by := "enrollment token " + t.ID
		if t.Description != "" {
			by += " (" + t.Description + ")"
		}
		d.Lifecycle = api.LifecycleSpare
		d.LifecycleInfo = &api.LifecycleInfo{Note: "enrolled as a spare", ChangedAt: now, ChangedBy: by}
		lifeInfo = mustJSON(d.LifecycleInfo)
	}
	for _, o := range opts {
		if o.ApplyRegistration == nil || RegistrationID(d.Info.Serial) == "" {
			continue
		}
		var spec string
		err := tx.QueryRowContext(ctx, `SELECT spec FROM registrations WHERE id=?`, RegistrationID(d.Info.Serial)).Scan(&spec)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		var reg api.Registration
		if err := json.Unmarshal([]byte(spec), &reg); err != nil {
			return err
		}
		if reg.ClaimedBy != "" || !o.ApplyRegistration(&reg, d, t) {
			continue
		}
		reg.ClaimedBy, reg.ClaimedAt = d.ID, &now
		if _, err := tx.ExecContext(ctx, `UPDATE registrations SET spec=? WHERE id=?`, mustJSON(&reg), RegistrationID(reg.Serial)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO devices (`+deviceCols+`, key_hash, hw_key, enroll_attempt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Name, d.Channel, mustJSON(d.Labels), mustJSON(d.Info), mustJSON(d.Metrics), mustJSON(d.Packages),
		d.AgentStatus, ts(d.EnrolledAt), ts(d.LastSeenAt), attestation, boolInt(d.LicenseRevoked), "[]", d.ParentID, d.Lifecycle, lifeInfo, inventoryJSON(d.Inventory), tsOrZero(d.CustomerSince), "", keyHash, hwKey, attempt); err != nil {
		return err
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
