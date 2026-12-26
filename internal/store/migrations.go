package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"
)

// Database schema changes are numbered migrations, applied in order, each in
// its own transaction, and recorded in schema_migrations.
//
// Rules for changing the schema:
//   - Add a new migration at the end of the list with the next version.
//   - Never edit, renumber or remove a migration that has been released:
//     databases in the field have already run it. TestMigrationsAreFrozen
//     fails if one changes.
//   - Write each migration for SQLite and keep it to plain DDL/DML. SQLite
//     runs DDL inside transactions, so a failed migration leaves nothing
//     behind.
//
// Version 1 is the baseline: the schema as it was before versioning. It is
// written to be idempotent (CREATE ... IF NOT EXISTS, columns added only if
// missing), so databases created by earlier builds, which have no
// schema_migrations table, are brought up to the same state as new ones.

type migration struct {
	Version int
	Name    string
	// SQL runs as one script. Use Apply instead for logic SQL can't express.
	SQL   string
	Apply func(ctx context.Context, tx *sql.Tx) error
}

var migrations = []migration{
	{Version: 1, Name: "baseline", Apply: applyBaseline},
	{Version: 2, Name: "index events by time and sessions by expiry", SQL: `
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires_at);
`},
	{Version: 3, Name: "maintenance windows", SQL: `
CREATE TABLE IF NOT EXISTS maintenance (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 4, Name: "device lifecycle", SQL: `
ALTER TABLE devices ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'active';
ALTER TABLE devices ADD COLUMN lifecycle_info TEXT NOT NULL DEFAULT '';
`},
	{Version: 5, Name: "bulk operations", SQL: `
CREATE TABLE IF NOT EXISTS bulk_operations (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
ALTER TABLE actions ADD COLUMN batch_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS actions_batch ON actions(batch_id) WHERE batch_id <> '';
`},
	{Version: 6, Name: "report schedules", SQL: `
CREATE TABLE IF NOT EXISTS report_schedules (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_started ON alerts(started_at);
CREATE INDEX IF NOT EXISTS device_updates_updated ON device_updates(updated_at);
`},
	{Version: 7, Name: "enrollment tokens choose lifecycle", SQL: `
ALTER TABLE enrollment_tokens ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'active';
`},
	{Version: 8, Name: "device certificates", SQL: `
CREATE TABLE IF NOT EXISTS device_certs (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	spec TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS device_certs_device ON device_certs(device_id);
`},
	{Version: 9, Name: "certificate renewal policies", SQL: `
CREATE TABLE IF NOT EXISTS cert_policies (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 10, Name: "device inventory", SQL: `
ALTER TABLE devices ADD COLUMN inventory TEXT NOT NULL DEFAULT '';
`},
	{Version: 11, Name: "device pre-registrations", SQL: `
CREATE TABLE IF NOT EXISTS registrations (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 12, Name: "scheduled actions", SQL: `
CREATE TABLE IF NOT EXISTS scheduled_actions (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 13, Name: "event webhooks", SQL: `
CREATE TABLE IF NOT EXISTS event_hooks (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 14, Name: "device outages", SQL: `
CREATE TABLE IF NOT EXISTS outages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id TEXT NOT NULL,
	started_at INTEGER NOT NULL,
	ended_at INTEGER NOT NULL,
	cause TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outages_device ON outages(device_id, started_at);
CREATE INDEX IF NOT EXISTS outages_time ON outages(ended_at);
`},
	{Version: 15, Name: "sites", SQL: `
CREATE TABLE IF NOT EXISTS sites (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 16, Name: "index devices by gateway", SQL: `
CREATE INDEX IF NOT EXISTS devices_parent ON devices(parent_id);
`},
	{Version: 17, Name: "token client scope and site token lookup", SQL: `
ALTER TABLE enrollment_tokens ADD COLUMN client_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN token_hash TEXT NOT NULL DEFAULT '';
UPDATE sites SET token_hash = COALESCE(json_extract(spec, '$.token_hash'), '');
CREATE INDEX IF NOT EXISTS sites_token ON sites(token_hash);
`},
	{Version: 18, Name: "activity log hash chain", SQL: `
ALTER TABLE events ADD COLUMN hash TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS event_chain (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	after_id INTEGER NOT NULL,
	hash TEXT NOT NULL,
	reason TEXT NOT NULL,
	at INTEGER NOT NULL
);
INSERT OR IGNORE INTO event_chain (id, after_id, hash, reason, at)
	SELECT 1, COALESCE(MAX(id), 0), '', 'started', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM events;
`},
	{Version: 19, Name: "self-healing rules", SQL: `
CREATE TABLE IF NOT EXISTS self_healing (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 20, Name: "device key rotation", SQL: `
CREATE TABLE IF NOT EXISTS key_rotations (
	device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
	requested_at INTEGER NOT NULL,
	requested_by TEXT NOT NULL DEFAULT '',
	new_key_hash TEXT NOT NULL DEFAULT '',
	issued_at INTEGER NOT NULL DEFAULT 0,
	completed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS key_rotations_new_key ON key_rotations(new_key_hash) WHERE new_key_hash <> '';
`},
	{Version: 21, Name: "held notifications", SQL: `
CREATE TABLE IF NOT EXISTS held_notifications (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	channel_id TEXT NOT NULL,
	spec TEXT NOT NULL,
	held_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS held_notifications_channel ON held_notifications(channel_id, id);
`},
	{Version: 22, Name: "device groups", SQL: `
CREATE TABLE IF NOT EXISTS device_groups (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 23, Name: "config profile history", SQL: `
CREATE TABLE IF NOT EXISTS config_profile_versions (
	profile_id TEXT NOT NULL,
	version INTEGER NOT NULL,
	spec TEXT NOT NULL,
	saved_by TEXT NOT NULL DEFAULT '',
	saved_at INTEGER NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (profile_id, version)
);
`},
	{Version: 24, Name: "durable action delivery", SQL: `
ALTER TABLE actions ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN dispatched_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN acked_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN acks INTEGER NOT NULL DEFAULT 0;
UPDATE actions SET dispatched_at = updated_at, attempts = 1 WHERE status = 'sent';
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
`},
	{Version: 25, Name: "notification outbox", SQL: `
CREATE TABLE IF NOT EXISTS notification_outbox (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	channel_id TEXT NOT NULL,
	dedupe_key TEXT NOT NULL,
	spec TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	next_attempt_at INTEGER NOT NULL DEFAULT 0,
	give_up_at INTEGER NOT NULL DEFAULT 0,
	delivered_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	history TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX IF NOT EXISTS notification_outbox_dedupe ON notification_outbox(dedupe_key) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS notification_outbox_channel ON notification_outbox(channel_id, status, id);
CREATE INDEX IF NOT EXISTS notification_outbox_status ON notification_outbox(status, updated_at);
`},
	{Version: 26, Name: "deployment revision", SQL: `
ALTER TABLE deployments ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
`},
	{Version: 27, Name: "rollout freezes", SQL: `
CREATE TABLE IF NOT EXISTS rollout_freezes (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
`},
	{Version: 28, Name: "event webhook outbox", SQL: `
CREATE TABLE IF NOT EXISTS hook_outbox (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	hook_id TEXT NOT NULL,
	event_id INTEGER NOT NULL,
	event_type TEXT NOT NULL,
	body TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	next_attempt_at INTEGER NOT NULL DEFAULT 0,
	give_up_at INTEGER NOT NULL DEFAULT 0,
	delivered_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	history TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX IF NOT EXISTS hook_outbox_event ON hook_outbox(hook_id, event_id);
CREATE INDEX IF NOT EXISTS hook_outbox_hook ON hook_outbox(hook_id, status, id);
CREATE INDEX IF NOT EXISTS hook_outbox_status ON hook_outbox(status, updated_at);
`},
	{Version: 29, Name: "session step-up", SQL: `
ALTER TABLE sessions ADD COLUMN verified_at INTEGER NOT NULL DEFAULT 0;
`},
	{Version: 30, Name: "device customer transfer", SQL: `
ALTER TABLE devices ADD COLUMN customer_since INTEGER NOT NULL DEFAULT 0;
`},
	{Version: 31, Name: "release manifests", SQL: `
ALTER TABLE releases ADD COLUMN manifest TEXT NOT NULL DEFAULT '';
ALTER TABLE releases ADD COLUMN security_version INTEGER NOT NULL DEFAULT 0;
`},
	{Version: 32, Name: "device identity", SQL: `
CREATE TABLE IF NOT EXISTS device_identity (
	device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
	epoch INTEGER NOT NULL DEFAULT 0,
	seq INTEGER NOT NULL DEFAULT 0,
	regressions INTEGER NOT NULL DEFAULT 0,
	regressed_at INTEGER NOT NULL DEFAULT 0,
	alert TEXT NOT NULL DEFAULT '',
	alert_at INTEGER NOT NULL DEFAULT 0
);
`},
	{Version: 33, Name: "activity log checkpoints", SQL: `
CREATE TABLE IF NOT EXISTS event_checkpoints (
	seq INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	head_id INTEGER NOT NULL,
	head_hash TEXT NOT NULL,
	starts_after_id INTEGER NOT NULL,
	start_hash TEXT NOT NULL,
	events INTEGER NOT NULL,
	prev TEXT NOT NULL,
	hash TEXT NOT NULL,
	key_id TEXT NOT NULL,
	signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_forwarders (
	name TEXT PRIMARY KEY,
	last_id INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);
`},
	{Version: 34, Name: "software inventory and vulnerabilities", SQL: `
CREATE TABLE IF NOT EXISTS software_sets (
	hash TEXT PRIMARY KEY,
	ecosystem TEXT NOT NULL,
	format TEXT NOT NULL,
	os TEXT NOT NULL DEFAULT '',
	package_count INTEGER NOT NULL,
	packages BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_software (
	device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
	hash TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS device_software_hash ON device_software(hash);
CREATE TABLE IF NOT EXISTS vulns (
	id TEXT PRIMARY KEY,
	modified INTEGER NOT NULL,
	data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS vuln_imports (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at INTEGER NOT NULL,
	actor TEXT NOT NULL,
	file TEXT NOT NULL,
	records INTEGER NOT NULL,
	added INTEGER NOT NULL,
	updated INTEGER NOT NULL,
	skipped INTEGER NOT NULL,
	withdrawn INTEGER NOT NULL
);
`},
	{Version: 35, Name: "device snapshots", SQL: `
CREATE TABLE IF NOT EXISTS device_snapshots (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	taken_at INTEGER NOT NULL,
	summary TEXT NOT NULL,
	data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS device_snapshots_device ON device_snapshots(device_id, taken_at);
`},
	{Version: 36, Name: "vulnerability records by package", Apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS vuln_targets (
	ecosystem TEXT NOT NULL,
	package TEXT NOT NULL,
	vuln_id TEXT NOT NULL REFERENCES vulns(id) ON DELETE CASCADE,
	data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS vuln_targets_package ON vuln_targets(ecosystem, package);
CREATE INDEX IF NOT EXISTS vuln_targets_vuln ON vuln_targets(vuln_id);
`); err != nil {
			return err
		}
		return splitVulnRecords(ctx, tx)
	}},
	// Append new migrations here.
	{Version: 37, Name: "advisory ratings from titles", Apply: rateVulnsBySummary},
	{Version: 38, Name: "site artifact caches", SQL: `
CREATE TABLE IF NOT EXISTS artifact_caches (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
	url TEXT NOT NULL,
	serves TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	report TEXT NOT NULL DEFAULT '',
	report_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS device_updates_release ON device_updates(release_id);
`},
	{Version: 39, Name: "hardware-bound device keys", SQL: `
ALTER TABLE devices ADD COLUMN bound_key TEXT NOT NULL DEFAULT '';
`},
	{Version: 40, Name: "planned servicing", SQL: `
CREATE TABLE IF NOT EXISTS service_plans (
	id TEXT PRIMARY KEY,
	spec TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_records (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	plan_id TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL,
	date TEXT NOT NULL,
	until TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	spec TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS service_records_device ON service_records(device_id, created_at);
CREATE INDEX IF NOT EXISTS service_records_date ON service_records(date);
CREATE INDEX IF NOT EXISTS service_records_due ON service_records(kind, plan_id, device_id, date, until);
`},
	{Version: 41, Name: "when serious vulnerabilities were first found", SQL: `
CREATE TABLE IF NOT EXISTS vuln_seen (
	vuln_id TEXT NOT NULL,
	level TEXT NOT NULL,
	seen_at INTEGER NOT NULL,
	PRIMARY KEY (vuln_id, level)
) WITHOUT ROWID;
`},
	{Version: 42, Name: "enrollments that can be repeated", SQL: `
ALTER TABLE devices ADD COLUMN enroll_attempt TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS devices_enroll_attempt ON devices(enroll_attempt) WHERE enroll_attempt <> '';
`},
	{Version: 43, Name: "updates a rollout ended before", SQL: `
UPDATE device_updates SET status='cancelled', message='the rollout ended before the device started installing it'
	WHERE status='pending' AND deployment_id IN (SELECT id FROM deployments WHERE status IN ('aborted','completed'));
`},
	{Version: 44, Name: "investigation notes on alerts", SQL: `
CREATE TABLE IF NOT EXISTS alert_notes (
	id TEXT NOT NULL,
	alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
	at INTEGER NOT NULL,
	author TEXT NOT NULL,
	text TEXT NOT NULL,
	shared INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (alert_id, id)
) WITHOUT ROWID;
`},
}

// LatestSchemaVersion is the schema version this build expects.
func LatestSchemaVersion() int { return migrations[len(migrations)-1].Version }

// ErrNewerSchema means the database was migrated by a newer build.
var ErrNewerSchema = errors.New("database schema is newer than this build")

// baselineSchemas are the table definitions of version 1, in order.
var baselineSchemas = []string{schema, usersSchema, historySchema, scimSchema, passkeySchema, mfaSchema, configSchema}

// baselineColumns were added to tables over time before versioning; version
// 1 adds whichever a database is missing.
var baselineColumns = []struct{ Table, Name, Def string }{
	{"devices", "hw_key", "TEXT NOT NULL DEFAULT ''"},
	{"devices", "attestation", "TEXT NOT NULL DEFAULT ''"},
	{"devices", "license_revoked", "INTEGER NOT NULL DEFAULT 0"},
	{"devices", "health", "TEXT NOT NULL DEFAULT '[]'"},
	{"devices", "parent_id", "TEXT NOT NULL DEFAULT ''"},
	{"events", "actor", "TEXT NOT NULL DEFAULT ''"},
	{"releases", "version_code", "INTEGER NOT NULL DEFAULT 0"},
	{"sessions", "method", "TEXT NOT NULL DEFAULT 'password'"},
	{"deployments", "created_by", "TEXT NOT NULL DEFAULT ''"},
	{"deployments", "approved_by", "TEXT NOT NULL DEFAULT ''"},
	{"deployments", "approved_at", "INTEGER NOT NULL DEFAULT 0"},
	{"sessions", "created_at", "INTEGER NOT NULL DEFAULT 0"},
}

func applyBaseline(ctx context.Context, tx *sql.Tx) error {
	for _, s := range baselineSchemas {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	for _, c := range baselineColumns {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, c.Table, c.Name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+c.Table+` ADD COLUMN `+c.Name+` `+c.Def); err != nil {
				return err
			}
		}
	}
	return nil
}

// MigrationInfo describes what Open did to the schema.
type MigrationInfo struct {
	From, To int
	Applied  []string // "2: index events by time…"
	Backup   string   // copy taken before migrating, if any
}

const migrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at INTEGER NOT NULL
)`

func schemaVersion(ctx context.Context, db *sql.DB) (int, error) {
	if _, err := db.ExecContext(ctx, migrationsTable); err != nil {
		return 0, err
	}
	var v sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	return int(v.Int64), nil
}

// hasData reports whether a database has tables besides schema_migrations
// (an existing install, versioned or not).
func hasData(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT IN ('schema_migrations') AND name NOT LIKE 'sqlite_%'`).Scan(&n)
	return n > 0, err
}

// migrate brings a database to the latest version. Before changing an
// existing database it copies it next to itself (path is "" for in-memory
// databases, which get no copy).
func migrate(ctx context.Context, db *sql.DB, path string) (MigrationInfo, error) {
	info := MigrationInfo{To: LatestSchemaVersion()}
	cur, err := schemaVersion(ctx, db)
	if err != nil {
		return info, err
	}
	info.From = cur
	if cur > info.To {
		return info, fmt.Errorf("%w: the database is at version %d, this build knows up to %d; run a newer armada-server (or restore a backup taken before the upgrade)", ErrNewerSchema, cur, info.To)
	}
	if cur == info.To {
		return info, nil
	}
	if existing, err := hasData(ctx, db); err != nil {
		return info, err
	} else if existing && path != "" {
		info.Backup = fmt.Sprintf("%s.before-v%d-%s", path, info.To, time.Now().UTC().Format("20060102T150405Z"))
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, info.Backup); err != nil {
			return info, fmt.Errorf("backing up the database before migrating: %w", err)
		}
		_ = os.Chmod(info.Backup, 0o600)
	}
	for _, m := range migrations {
		if m.Version <= cur {
			continue
		}
		if err := runMigration(ctx, db, m); err != nil {
			msg := fmt.Sprintf("migration %d (%s) failed; the database is unchanged at version %d", m.Version, m.Name, cur)
			if info.Backup != "" {
				msg += "; a copy from before the upgrade is at " + info.Backup
			}
			return info, fmt.Errorf("%s: %w", msg, err)
		}
		cur = m.Version
		info.Applied = append(info.Applied, fmt.Sprintf("%d: %s", m.Version, m.Name))
	}
	return info, nil
}

func runMigration(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if m.Apply != nil {
		err = m.Apply(ctx, tx)
	} else {
		_, err = tx.ExecContext(ctx, m.SQL)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?,?,?)`, m.Version, m.Name, ts(time.Now())); err != nil {
		return err
	}
	return tx.Commit()
}

// SchemaStatus reports a database file's schema version and the migrations
// this build would apply, without changing anything.
func SchemaStatus(path string) (current int, pending []string, err error) {
	if _, err := os.Stat(path); err != nil {
		return 0, nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return 0, nil, err
	}
	defer db.Close()
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists); err != nil {
		return 0, nil, err
	}
	if exists > 0 {
		var v sql.NullInt64
		if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
			return 0, nil, err
		}
		current = int(v.Int64)
	}
	for _, m := range migrations {
		if m.Version > current {
			pending = append(pending, fmt.Sprintf("%d: %s", m.Version, m.Name))
		}
	}
	return current, pending, nil
}
