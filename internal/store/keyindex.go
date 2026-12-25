package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"

	"github.com/nasi-lemak/armada/internal/api"
)

// keyIndex maps device key hashes to device IDs, so a check-in is
// authenticated without a query. The database stays the authority: a hash
// the index doesn't have is looked up there.
//
// What must never happen is a key that was removed (the device retired or
// deleted, or its key rotated) being accepted from the index. Every change
// that removes a key runs through changeKeys, which holds the index's write
// lock across the database write and then updates the index for that
// device (or drops the index if the write failed). gen counts changes: a
// load or an addition read from the database before a change finished is
// discarded rather than installed, as it may hold the removed key.
//
// New keys (enrollment) need nothing: they are not in the index until a
// lookup finds them in the database.
type keyIndex struct {
	mu     sync.RWMutex
	byHash map[string]string // nil: not loaded
	byID   map[string]string // device ID → its key hash
	gen    uint64
}

// changeKeys runs write, which changes device keys, and keeps the index in
// step: write returns the devices whose keys it removed, and newHash if it
// gave the one device a new key. ErrNotFound from write means it changed
// nothing; any other error, that what changed is unknown, so the index is
// dropped.
func (s *Store) changeKeys(write func() (ids []string, newHash string, err error)) error {
	k := &s.keys
	k.mu.Lock()
	defer k.mu.Unlock()
	ids, newHash, err := write()
	if errors.Is(err, ErrNotFound) {
		return err // nothing changed (also an unknown key: no reload for those)
	}
	k.gen++
	if err != nil || (newHash != "" && len(ids) != 1) {
		k.byHash, k.byID = nil, nil // unknown what changed: load again
		return err
	}
	if k.byHash != nil {
		for _, id := range ids {
			if h, ok := k.byID[id]; ok {
				delete(k.byHash, h)
				delete(k.byID, id)
			}
		}
		if newHash != "" {
			k.byHash[newHash], k.byID[ids[0]] = ids[0], newHash
		}
	}
	return nil
}

// deviceIDForKey finds the device a key hash belongs to.
func (s *Store) deviceIDForKey(ctx context.Context, keyHash string) (string, error) {
	k := &s.keys
	k.mu.RLock()
	loaded, gen := k.byHash != nil, k.gen
	id, found := k.byHash[keyHash]
	k.mu.RUnlock()
	if found {
		return id, nil
	}
	if !loaded {
		if err := s.loadKeyIndex(ctx, gen); err != nil {
			return "", err
		}
		k.mu.RLock()
		id, found = k.byHash[keyHash]
		loaded, gen = k.byHash != nil, k.gen
		k.mu.RUnlock()
		if found {
			return id, nil
		}
	}
	// Not in the index: a device enrolled since it was loaded, or no
	// device at all. The database decides.
	err := s.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE key_hash = ? AND lifecycle <> ?`, keyHash, api.LifecycleRetired).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	} else if err != nil {
		return "", err
	}
	if testKeyRead != nil {
		testKeyRead()
	}
	if loaded {
		k.mu.Lock()
		if k.gen == gen && k.byHash != nil { // no key changed meanwhile
			if old, ok := k.byID[id]; ok {
				delete(k.byHash, old)
			}
			k.byHash[keyHash], k.byID[id] = id, keyHash
		}
		k.mu.Unlock()
	}
	return id, nil
}

// loadKeyIndex reads every device key, and keeps what it read if no key
// changed since gen.
func (s *Store) loadKeyIndex(ctx context.Context, gen uint64) error {
	rows, err := s.db.QueryContext(ctx, `SELECT key_hash, id FROM devices WHERE lifecycle <> ?`, api.LifecycleRetired)
	if err != nil {
		return err
	}
	defer rows.Close()
	byHash, byID := map[string]string{}, map[string]string{}
	for rows.Next() {
		var h, id string
		if err := rows.Scan(&h, &id); err != nil {
			return err
		}
		byHash[h], byID[id] = id, h
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Give the connection back before taking the lock: a key change holds
	// the lock while it waits for the connection.
	if err := rows.Close(); err != nil {
		return err
	}
	if testKeyRead != nil {
		testKeyRead()
	}
	k := &s.keys
	k.mu.Lock()
	if k.gen == gen && k.byHash == nil {
		k.byHash, k.byID = byHash, byID
	}
	k.mu.Unlock()
	return nil
}

// testKeyRead, set by tests, runs after keys were read from the database
// and before the index takes the lock to keep them: where a key change
// can come in between.
var testKeyRead func()
