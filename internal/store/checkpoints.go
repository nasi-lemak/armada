package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
)

// CheckpointEventType is the event recorded for each checkpoint. Events of
// this type alone don't call for another checkpoint.
const CheckpointEventType = "activity_log.checkpoint"

const checkpointCols = `seq, at, head_id, head_hash, starts_after_id, start_hash, events, prev, hash, key_id, signature`

func scanCheckpoint(sc interface{ Scan(...any) error }) (*eventchain.Checkpoint, error) {
	var c eventchain.Checkpoint
	var at int64
	if err := sc.Scan(&c.Seq, &at, &c.HeadID, &c.HeadHash, &c.StartsAfterID, &c.StartHash, &c.Events, &c.Prev, &c.Hash, &c.KeyID, &c.Signature); err != nil {
		return nil, err
	}
	c.Time = fromTS(at).UTC()
	return &c, nil
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func lastCheckpoint(ctx context.Context, q queryer) (*eventchain.Checkpoint, error) {
	c, err := scanCheckpoint(q.QueryRowContext(ctx, `SELECT `+checkpointCols+` FROM event_checkpoints ORDER BY seq DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// LastCheckpoint returns the newest checkpoint, or nil.
func (s *Store) LastCheckpoint(ctx context.Context) (*eventchain.Checkpoint, error) {
	return lastCheckpoint(ctx, s.db)
}

// Checkpoints returns up to limit checkpoints after seq afterSeq, oldest
// first (limit <= 0: all).
func (s *Store) Checkpoints(ctx context.Context, afterSeq int64, limit int) ([]eventchain.Checkpoint, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+checkpointCols+` FROM event_checkpoints WHERE seq > ? ORDER BY seq LIMIT ?`, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []eventchain.Checkpoint{}
	for rows.Next() {
		c, err := scanCheckpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ChainStart returns where the activity log's hash chain starts: after
// event afterID, whose hash was hash.
func (s *Store) ChainStart(ctx context.Context) (afterID int64, hash string, err error) {
	a, err := readAnchor(ctx, s.db)
	return a.afterID, a.hash, err
}

// ChainEvents returns up to limit chained events after afterID, oldest
// first, as the chain hashes them.
func (s *Store) ChainEvents(ctx context.Context, afterID int64, limit int) ([]eventchain.Event, error) {
	a, err := readAnchor(ctx, s.db)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, time, type, device_id, deployment_id, message, actor, hash FROM events WHERE id > ? ORDER BY id LIMIT ?`,
		max(afterID, a.afterID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []eventchain.Event{}
	for rows.Next() {
		e, err := scanChainEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func scanChainEvent(rows *sql.Rows) (*eventchain.Event, error) {
	var e eventchain.Event
	var at int64
	if err := rows.Scan(&e.ID, &at, &e.Type, &e.DeviceID, &e.DeploymentID, &e.Message, &e.Actor, &e.Hash); err != nil {
		return nil, err
	}
	e.Time = fromTS(at).UTC()
	return &e, nil
}

// MakeCheckpoint signs a checkpoint of the chain as it is now, after
// checking the events since the last checkpoint. It returns nil, nil if
// nothing but checkpoint events happened since, or a status saying where
// the chain is broken (and makes no checkpoint) if it is.
func (s *Store) MakeCheckpoint(ctx context.Context, key ed25519.PrivateKey, now time.Time) (*eventchain.Checkpoint, *api.EventChainStatus, error) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	anchor, err := readAnchor(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	last, err := lastCheckpoint(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	broken := func(id int64, f string, a ...any) (*eventchain.Checkpoint, *api.EventChainStatus, error) {
		msg := fmt.Sprintf(f, a...)
		return nil, &api.EventChainStatus{CheckedAt: now.UTC(), StartsAfterID: anchor.afterID, BrokenAtID: id, Problem: msg, Problems: []string{msg}}, nil
	}
	from, prev := anchor.afterID, anchor.hash
	if last != nil {
		if anchor.afterID < last.StartsAfterID {
			return broken(0, "the log starts after event %d, earlier than checkpoint %d attested (after event %d): its history was replaced", anchor.afterID, last.Seq, last.StartsAfterID)
		}
		if last.HeadID > anchor.afterID {
			var hash string
			err := tx.QueryRowContext(ctx, `SELECT hash FROM events WHERE id = ?`, last.HeadID).Scan(&hash)
			if errors.Is(err, sql.ErrNoRows) {
				return broken(last.HeadID, "event %d, the newest when checkpoint %d was signed, is missing: events were removed", last.HeadID, last.Seq)
			} else if err != nil {
				return nil, nil, err
			}
			if hash != last.HeadHash {
				return broken(last.HeadID, "event %d isn't the one checkpoint %d attested: the log was rewritten", last.HeadID, last.Seq)
			}
			from, prev = last.HeadID, last.HeadHash
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, time, type, device_id, deployment_id, message, actor, hash FROM events WHERE id > ? ORDER BY id`, from)
	if err != nil {
		return nil, nil, err
	}
	head, headHash, fresh := from, prev, 0
	for rows.Next() {
		e, err := scanChainEvent(rows)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		if e.Hash != e.ComputeHash(headHash) {
			rows.Close()
			return broken(e.ID, "event %d doesn't match the chain: it, or an event just before it, was changed, removed or added outside Armada", e.ID)
		}
		head, headHash = e.ID, e.Hash
		if e.Type != CheckpointEventType {
			fresh++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	switch {
	case last == nil && head == 0:
		return nil, nil, nil // an empty log
	case last != nil && fresh == 0 && anchor.afterID == last.StartsAfterID && anchor.hash == last.StartHash:
		return nil, nil, nil // nothing new
	}
	c := &eventchain.Checkpoint{Seq: 1, Time: now.UTC(), HeadID: head, HeadHash: headHash, StartsAfterID: anchor.afterID, StartHash: anchor.hash}
	if last != nil {
		c.Seq, c.Prev = last.Seq+1, last.Hash
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE id > ?`, anchor.afterID).Scan(&c.Events); err != nil {
		return nil, nil, err
	}
	c.Sign(key)
	if _, err := tx.ExecContext(ctx, `INSERT INTO event_checkpoints (`+checkpointCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		c.Seq, ts(c.Time), c.HeadID, c.HeadHash, c.StartsAfterID, c.StartHash, c.Events, c.Prev, c.Hash, c.KeyID, c.Signature); err != nil {
		return nil, nil, err
	}
	return c, nil, tx.Commit()
}

// ForwarderPosition returns the last event a forwarder sent.
func (s *Store) ForwarderPosition(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT last_id FROM event_forwarders WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// SetForwarderPosition records the last event a forwarder sent.
func (s *Store) SetForwarderPosition(ctx context.Context, name string, lastID int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO event_forwarders (name, last_id, updated_at) VALUES (?,?,?)
		ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id, updated_at = excluded.updated_at`, name, lastID, ts(time.Now()))
	return err
}
