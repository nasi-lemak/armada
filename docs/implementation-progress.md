# Implementation progress

Running log of the hardening programme in [improvement-backlog.md](improvement-backlog.md). Newest
entries first. Another session should be able to resume from here without repeating the audit.

## Current focus

P0-1 evidence-based rollout progression, then P0-2 transactional agent state, P0-3 durable
actions, P0-4 notification outbox, P0-5 agent supervisor.

## Log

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
