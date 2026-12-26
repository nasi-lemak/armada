// Package store persists fleet state in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique constraint would be violated.
var ErrConflict = errors.New("already exists")

// Store wraps the SQLite database.
type Store struct {
	flush     flusher
	db        *sqlDB
	migration MigrationInfo
	devs      deviceCache
	keys      keyIndex
	groups    groupCache
	service   serviceCache
	eventMu   sync.Mutex // appends to the activity log's hash chain one at a time
}

const schema = `
CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	key_hash TEXT NOT NULL,
	channel TEXT NOT NULL DEFAULT 'stable',
	labels TEXT NOT NULL DEFAULT '{}',
	info TEXT NOT NULL DEFAULT '{}',
	metrics TEXT NOT NULL DEFAULT '{}',
	packages TEXT NOT NULL DEFAULT '{}',
	agent_status TEXT NOT NULL DEFAULT '',
	enrolled_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS devices_key_hash ON devices(key_hash);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
	id TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	channel TEXT NOT NULL DEFAULT 'stable',
	labels TEXT NOT NULL DEFAULT '{}',
	max_uses INTEGER NOT NULL DEFAULT 0,
	uses INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER,
	revoked INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS releases (
	id TEXT PRIMARY KEY,
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	channel TEXT NOT NULL DEFAULT 'stable',
	os TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL,
	size INTEGER NOT NULL,
	signature TEXT NOT NULL,
	notes TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	UNIQUE(package, version, os, arch)
);

CREATE TABLE IF NOT EXISTS deployments (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	release_id TEXT NOT NULL REFERENCES releases(id),
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	selector TEXT NOT NULL,
	strategy TEXT NOT NULL,
	status TEXT NOT NULL,
	status_reason TEXT NOT NULL DEFAULT '',
	stage_index INTEGER NOT NULL DEFAULT 0,
	stage_started_at INTEGER NOT NULL,
	acknowledged_failures INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deployments_status ON deployments(status);

CREATE TABLE IF NOT EXISTS device_updates (
	deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	release_id TEXT NOT NULL,
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	from_version TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (deployment_id, device_id)
);
CREATE INDEX IF NOT EXISTS device_updates_device ON device_updates(device_id);

CREATE TABLE IF NOT EXISTS actions (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	type TEXT NOT NULL,
	args TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL,
	exit_code INTEGER NOT NULL DEFAULT 0,
	output TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS actions_device_status ON actions(device_id, status);

CREATE TABLE IF NOT EXISTS apps (
	package TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	signers TEXT NOT NULL DEFAULT '[]',
	licensing INTEGER NOT NULL DEFAULT 0,
	license_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS monitors (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	selector TEXT NOT NULL DEFAULT '{}',
	spec TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channels (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
	id TEXT PRIMARY KEY,
	rule_id TEXT NOT NULL,
	key TEXT NOT NULL,
	status TEXT NOT NULL,
	spec TEXT NOT NULL,
	started_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, key);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	time INTEGER NOT NULL,
	type TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT '',
	deployment_id TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_device ON events(device_id, id);
CREATE INDEX IF NOT EXISTS events_deployment ON events(deployment_id, id);
`

// Open opens (and migrates) the database at path. Use ":memory:" for tests.
func Open(path string) (*Store, error) {
	// The WAL grows while reads keep a checkpoint from finishing (a bulk
	// enrollment, a long dashboard read); journal_size_limit shrinks the
	// file back once it is reused.
	// A transaction takes the write lock as it starts (_txlock), waiting for
	// another program that has it. Taken only at its first write, after a
	// read, SQLite would refuse it at once if someone wrote in between.
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=journal_size_limit(16777216)&_txlock=immediate"
	if path == ":memory:" {
		dsn = "file::memory:?_pragma=foreign_keys(1)"
	}
	registerCachedDriver()
	db, err := sql.Open(cachedDriverName, dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer at a time; a single connection avoids SQLITE_BUSY
	// churn and keeps :memory: databases shared.
	db.SetMaxOpenConns(1)
	st := &Store{db: &sqlDB{DB: db}}
	if path != ":memory:" {
		st.flush.path = path + "-wal"
	}
	migPath := path
	if path == ":memory:" {
		migPath = ""
	}
	if st.migration, err = migrate(context.Background(), db, migPath); err != nil {
		db.Close()
		return nil, err
	}
	if path != ":memory:" {
		// Reads go to their own connections, which WAL lets run alongside
		// the writer (an in-memory database has only the one).
		read, err := sql.Open(cachedDriverName, "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
		if err != nil {
			db.Close()
			return nil, err
		}
		read.SetMaxOpenConns(readConns)
		read.SetMaxIdleConns(readConns)
		st.db.read = read
	}
	return st, nil
}

// readConns is the number of read-only connections. Reads are short; a few
// let the dashboard's long ones run without holding up check-ins.
const readConns = 4

// sqlDB is the database's one writing connection, with statements that
// only read (a SELECT outside a transaction) sent to a pool of read-only
// connections instead.
//
// With SQLite's WAL, a read sees everything committed before it started,
// so a read that follows a write sees it, as on one connection. What
// changes is that a read no longer waits for writes, nor writes for reads,
// so a read can start before a write commits and finish after it: caches
// filled from reads (devices, groups, device keys) already discard what
// they read when a change landed meanwhile.
type sqlDB struct {
	*sql.DB         // the writer
	read    *sql.DB // nil: everything on the writer
}

func (d *sqlDB) forQuery(query string) *sql.DB {
	if d.read != nil && isRead(query) {
		return d.read
	}
	return d.DB
}

// isRead reports whether query is a SELECT. Anything else (PRAGMA,
// WITH, ...) stays on the writer.
func isRead(query string) bool {
	q := strings.TrimLeft(query, " \t\r\n")
	return len(q) > 6 && strings.EqualFold(q[:6], "SELECT") && strings.ContainsAny(q[6:7], " \t\r\n")
}

func (d *sqlDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return d.forQuery(query).QueryContext(ctx, query, args...)
}

func (d *sqlDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return d.forQuery(query).QueryRowContext(ctx, query, args...)
}

// Migration reports what Open did to the database schema.
func (s *Store) Migration() MigrationInfo { return s.migration }

// addColumns upgrades databases created by earlier versions in place.

// Close closes the database.
//
// database/sql closes a connection that is in use, or still being opened
// (its opener replaces a connection a cancelled query left unusable while
// another query waits), only when it comes back, after db.Close has
// returned. Close waits for that, so nothing touches the database files
// once it returns: a restore, or a test, may remove them next.
func (s *Store) Close() error {
	dbs := []*sql.DB{s.db.DB}
	if s.db.read != nil {
		dbs = append(dbs, s.db.read)
	}
	var errs []error
	for _, db := range dbs {
		errs = append(errs, db.Close())
	}
	deadline := time.Now().Add(closeWait)
	for _, db := range dbs {
		for db.Stats().OpenConnections > 0 && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
	}
	return errors.Join(errs...)
}

// closeWait bounds how long Close waits for connections still in use.
const closeWait = 10 * time.Second

// ---- helpers ----

func ts(t time.Time) int64 { return t.UnixMilli() }

func fromTS(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

type scanner interface{ Scan(dest ...any) error }
