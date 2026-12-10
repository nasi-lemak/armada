# Implementation progress

Running log of the hardening programme in [improvement-backlog.md](improvement-backlog.md). Newest
entries first. Another session should be able to resume from here without repeating the audit.

## Current focus

P0-4 notification outbox, then P0-5 agent supervisor.

## Log

### 2026-12-10 — P0-3 durable remote actions (done)

- **Server:** migration 24 adds `attempts`, `dispatched_at`, `acked_at`, `expires_at`, `acks` to
  `actions`. `store.ClaimActions` (lease-based redelivery only for agents announcing
  `action-ack`), `AckActions`, `SweepActions` (expired / unknown, run every engine tick, logs
  `action.expired` / `action.unknown`, fails a waiting certificate renewal), `CompleteAction`
  (duplicate results are no-ops; late results replace `unknown`). New flags `-action-ttl`,
  `-action-result-timeout`; request field `expires_in_seconds`; agents may report `unknown`.
- **Agent:** `internal/agent/actions.go` journal; capability announced in every check-in; ack
  endpoint 404 from older servers is ignored.
- **Surfaces:** dashboard and CLI treat `running` as pending; `expired`/`unknown` shown as
  outcomes. Docs: [api.md#action-delivery](api.md#action-delivery), server flags, agent state.
- **Compatibility:** older Go agents and the current Android agent send no capability and keep
  once-only delivery; their unanswered actions become `unknown` instead of staying `sent` forever.
- **Tests:** `internal/store/actions_test.go`, `internal/agent/actions_test.go` (a fault-injecting
  proxy in front of a real server: dropped heartbeat response, blocked ack, blocked/dropped result,
  restart mid-action, legacy agent), `internal/server/actions_delivery_test.go`.
- **Not done here:** the Android agent's journal (backlog P3, Android parity).

### 2026-12-10 — P0-2 transactional agent state (done)

- **State store** (`internal/agent/state.go`): `update` mutates a deep copy and publishes it only
  after `writeFileDurable` (tmp + fsync + rename + directory fsync; Windows skips the directory
  sync, filesystems that can't sync a directory are tolerated). `state.json.bak` refreshed after
  each commit. Corrupt primary → backup → fresh state with salvaged identity; damaged files kept.
  Unreadable (I/O, permission) is still a hard error. `schema` field; unknown top-level fields kept.
- **Install path:** success recorded before it is reported (retried; failure reported honestly);
  stale artifact removed after the commit; rollback in `installPackage` and after a reboot update
  use `context.WithoutCancel` + their own timeout. Reboot-update completion is one commit
  (installed record + clear pending + outbox), retried at the next start if it fails.
- **Found on the way:** `flushOutbox` replaced the outbox with the undelivered snapshot, dropping
  any report queued while it was sending; it now removes only what was delivered.
- **Decision:** a missing `state.json` is not restored from the backup — deleting it is the
  documented way to re-enroll a device.
- **Tests:** `internal/agent/state_test.go` (write failure leaves memory and disk unchanged,
  corrupt variants, both-corrupt salvage, unreadable is an error, unknown fields kept, outbox
  removal, install success needs a durable record, rollback under a cancelled context — verified
  to fail on the old code), doctor test for damaged state.

### 2026-12-10 — P0-1 evidence-based rollout progression (done)

- **Engine:** `rollout.Evaluate(d, elapsed, cohort)` replaces the time-only check. New
  `internal/rollout/progression.go`: `Tally` (per-device buckets), `StageCutoff` (small-fleet
  widening), `Gates` (soak, cohort, successes, completion, unresolved), rollback/offline pauses.
  The server builds the cohort per tick (`internal/server/progression.go`); a held stage reads
  `blocked: <gate>: <detail>` and logs `deployment.blocked` once.
- **Manual advance:** 409 with the unmet gates; admin override with a reason, logged as
  `deployment.override`; approval still required.
- **Surfaces:** `progression` in `GET /api/v1/deployments/{id}`; gates and breakdown on the
  deployment page; `armadactl deployments get` prints them; `advance --override --reason`; new
  `create` flags. Docs: [server.md#rollout-progression](server.md#rollout-progression).
- **Behaviour change:** existing tests that advanced an empty canary on time alone
  (`TestStagedRolloutAcrossFleet`, `TestRolloutNeedsSecondPerson`) now assert the stage is held
  and advance only after canary devices report the new version. No assertion was weakened.
- **Found on the way:** the customer-picker bar's muted text was 4.39:1 on its tinted background
  (WCAG AA needs 4.5); fixed. Caught by the a11y check on the newly-tested deployment page.
- **Tests:** `go vet ./...`, `go test ./...` pass; `scripts/ci.sh dashboard` passes (smoke test
  now checks the gates on a deployment page).
- **Limits:** the widened cutoff is kept in memory; after a restart it is recomputed (devices
  already offered the update stay in the cohort via their progress record). Query cost per heartbeat
  is unchanged except one cohort computation per deployment stage (backlog P4 item on heartbeat
  query amplification still applies).

### 2026-12-10 — Phase 0: baseline and audit

- **Baseline:** `make ci` on `bfcd906` — all six jobs pass (Go 1.26.0 go.mod, Go 1.27.5 stable,
  govulncheck, upgrade from older releases, dashboard smoke + a11y, Android assemble/test/lint).
  GitHub CI green on the same jobs; Platforms workflow green on Ubuntu/macOS/Windows (`1f84391`).
- **Inventory:** ~200 API routes (`internal/server/server.go`), 23 frozen migrations
  (`internal/store/migrations.go`), one engine ticker (`Server.Run`) plus the notification worker
  (`notifyLoop`), ~35 `armadactl` command groups, dashboard pages in `web/static/js/*.js`.
- **Verified P0 findings:** listed with code locations in the backlog's "Verified findings" table.
  All nine reproduce in the current code.
- **Docs created:** architecture.md, threat-model.md, improvement-backlog.md,
  production-readiness.md, compatibility-matrix.md, this file.
- **Housekeeping:** untracked build outputs `armada-agent` and `armadactl` at the repository root
  are now ignored (they were never committed).

## Known limitations carried forward

- No physical hardware available in this environment: platform validation stops at hosted VMs.
- No LICENSE file: owner decision.
