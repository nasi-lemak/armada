# Improvement backlog

Prioritised work to make Armada trustworthy under real-world failure. Each item has acceptance
criteria; an item is **done** only when they are met by code and tests, not by documentation.
Progress and test results are logged in [implementation-progress.md](implementation-progress.md).

Status: `todo` · `in progress` · `done` · `blocked (reason)`.

Baseline (2026-12-10, `main` @ `bfcd906`): `make ci` passes all six jobs locally (Go 1.26 and
1.27, govulncheck, upgrade from older releases, browser smoke + a11y, Android build/test/lint), and
the same jobs pass on GitHub. The Platforms workflow installs, enrolls, restarts and self-updates a
real agent on GitHub-hosted Ubuntu, macOS and Windows VMs (passed on `1f84391`).

## Verified findings that drive P0

| Finding | Where | Verified |
|---|---|---|
| A stage advances on soak time alone; an empty or all-offline canary promotes the release | `rollout.Evaluate` | Yes: `Advance` depends only on `AutoAdvance` and elapsed time. |
| Manual "advance" ignores cohort evidence | `deploymentOp` `advance` | Yes. |
| Agent state is mutated in memory before persistence; failed writes leave memory ≠ disk | `stateFile.update` | Yes. |
| Install success is reported even if recording it failed; old rollback artifact deleted inside the mutation, before the write | `installPackage` (`_ = a.state.update`) | Yes. |
| Rollback reuses the install context, which may be cancelled | `installPackage.fail` | Yes. |
| Corrupt `state.json` stops the agent from starting; no known-good copy; no directory fsync | `loadState`, `saveLocked` | Yes. |
| Self-update recovery runs inside the candidate binary; a candidate that crashes early is never rolled back; the binary is swapped before the pending record is written | `selfUpdate`, `checkSelfUpdateOnStart` | Yes. |
| An action marked "sent" whose heartbeat response is lost is never redelivered; no ack, lease or expiry | `ClaimQueuedActions` | Yes. |
| Notifications: in-memory channel (1000), dropped when full, lost on restart, single worker with in-line sleeps (head-of-line blocking) | `notifyLoop`, `enqueueNotification` | Yes. Fixed by P0-4. |

## P0 — Deployment safety and recovery

| ID | Item | Acceptance criteria | Status |
|---|---|---|---|
| P0-1 | Evidence-based rollout progression | `Evaluate` never advances without: soak time elapsed **and** `min_successes` verified successes (reported the version and stayed in touch for `observe_seconds`) in the current cohort (default 1) **and** completion ≥ `min_completion_percent` of installable devices **and** unresolved ≤ `max_unresolved_percent` of offered devices (default 0) **and** failure, rollback (`max_rollback_rate`) and offline-after-update (`max_offline_rate`) rates within limits. Empty cohort → `blocked: cohort: …`, never advance; `deployment.blocked` logged once. Manual advance enforces the same gates (not soak) unless an admin sends `override=true` with a reason ≥ 10 chars; audited as `deployment.override`; never bypasses second-person approval. Small fleets: each non-final stage widened to exactly `min_stage_devices` online installable devices (no more), monotonic within a stage. Per-device outcome breakdown on the API (`progression`), dashboard and CLI. Unit tests for every gate; server tests for engine, manual advance, override, small-fleet canary. | done |
| P0-2 | Transactional agent state | Copy-on-write commit: mutation applied to a copy, written durably (file fsync, rename, directory fsync), only then published in memory. Failed write leaves memory unchanged and returns the error. `state.json.bak` known-good copy; corrupt primary falls back to it (damaged file kept as `state.json.corrupt-*`); if both are bad the agent starts fresh keeping both files and salvaging the device identity, re-enrolling only if none is recoverable. A *missing* primary is a deliberate re-enroll and does not use the backup. Schema version field; fields from a newer agent preserved across a rollback. Install success reported only after the success record is durable (3 attempts, else reported failed with the reason); old artifact deleted only after the commit. Rollback uses an independent bounded context. Outbox flush no longer drops reports queued during the flush. Tests inject write failures and corruption. | done |
| P0-3 | Durable remote actions | Claimed actions get a lease (`dispatched_at`, `attempts`, migration 24); agents announcing `action-ack` acknowledge receipt (`POST /agent/actions/ack`, sent → `running`); unacknowledged actions are handed out again after `ActionLease` (2 min); actions expire (`expires_at`, `-action-ttl` 7d or `expires_in_seconds`) to `expired` if never handed out, `unknown` if handed out but never confirmed; acknowledged/legacy-sent actions without a result become `unknown` after `-action-result-timeout`; late results replace `unknown`; duplicate results change nothing. Agent journal (`state_dir/actions/<id>.json`, durable writes) recorded before ack, start recorded before running, result before sending; same ID never runs twice; interrupted `exec`/`reboot`/`restart-agent`/cert actions reported `unknown`, `logs`/`netcheck`/`screenshot` re-run. Older agents (no capability) keep the once-only behaviour. Cert renewals fail visibly when their action expires. Tests: lost response, lost ack (duplicate delivery), lost result, restart mid-action, expiry via engine, legacy agents, store-level lease/sweep/duplicates. | done |
| P0-4 | Durable notification outbox | `notifications` table written in the same place alerts are raised; per-channel worker pool so one slow channel cannot delay another; exponential backoff with jitter; attempts history; dead-letter after max age/attempts; manual retry API/CLI/dashboard; dedupe key; metrics for depth and oldest age; survives restart. Tests: restart redelivery, blocked email doesn't delay webhook, dead-lettering, retry. **Done as:** `notification_outbox` table (migration 25) written by `deliver` (after quiet-hours holds and rotation resolution) instead of the in-memory channel; per-channel FIFO with one send in flight per channel and up to `-notify-workers` (8) channels at once; backoff 10s doubling to 30 min, ±20% jitter; history of the last 20 attempts; dead-letter after `-notify-max-attempts` (20) or `-notify-max-age` (24h), logged `alert.delivery_failed`; deleted channel dead-letters at once; `GET /api/v1/notifications`, `GET …/{id}`, `POST …/{id}/retry` (channel scope enforced), `armadactl notifications list/show/retry`, Monitoring → Notification delivery with Retry; dedupe of identical waiting notifications (partial unique index); metrics queue length, oldest pending age, dead letters, attempts by result; setup check warns on a 15-min backlog; at-least-once with `X-Armada-Delivery` id on webhooks; interrupted sends aren't counted and are retried after restart. Retention: delivered 7d, dead 30d. Event webhooks (`hooks.go`) still use their own in-memory queue: see P2-11. | done |
| P0-5 | Crash-safe agent self-update | Supervisor (launcher) that is not replaced by ordinary self-update starts the active slot; pending activation record written durably **before** activation; boot-attempt counter and health deadline enforced by the supervisor; rollback to known-good slot after N failed starts or missing confirmation; works when the candidate crashes immediately. Migration from existing single-binary installs without re-enrollment. Linux/macOS/Windows. Tests with deliberately broken candidate binaries. **Done as:** `internal/agent/supervisor.go`; `armada-agent` runs as the supervisor by default (`-no-supervisor` to opt out); slots `state_dir/agent/slots/{a,b}`; `slots.json` written only by the supervisor; agent writes `activate.json` (after the pending record in `state.json`) and `confirm.json` (boot ID, after first heartbeat, before reporting success); boots counted before start; rollback after 3 exits or `self_update_health_timeout` (10m); stop by closing stdin (works on Windows); changed launcher hash wins; damaged record quarantined; doctor check. Tests: fake agents from the test binary (crash, hang, ignore stop, healthy), boots across supervisor restarts, bad activations, reinstall, damaged record; platform test (real binaries) adds a crashing 1.0.2 release and `ARMADA_PLATFORM_LEGACY_REF` migration from a pre-supervisor agent. Verified with real binaries on Linux, macOS and Windows hosted VMs (Platforms runs 48632075220 and, with the legacy agent, 48632080920); not on physical hardware. | done |
| P0-6 | Deployment state machine | Explicit transition table enforced server-side for all ops and engine moves; stale/late reports can't overwrite terminal device states; idempotent ops. | done |
| P0-7 | Fleet-wide and scoped deployment freeze; concurrency limits | Emergency pause of all rollouts; per-customer/site freeze; global/per-customer/per-site max concurrently-updating devices enforced in `decideUpdate`. **Done as:** `rollout_freezes` (migration 27), fleet-wide or by selector, optional end, reason required, events; fleet-wide also holds stage advances (engine and manual) and scheduled starts. Limits: `-max-concurrent-updates`, `-max-concurrent-updates-per label=N`, strategy `max_concurrent`, checked with the offer under one lock. Dashboard, CLI, metrics, smoke test. | done |

## P1 — Verification of P0 (fault injection)

| ID | Item | Acceptance criteria | Status |
|---|---|---|---|
| P1-1 | Agent failpoints | Deterministic injection points around download, verify, stage, activate, persist, restart, rollback; tests assert recovery invariants. **Done as:** `internal/agent/failpoint.go` (one atomic hook, nil in production) at stage, install, installed, record, reboot, reboot-finish, rollback, selfupdate-staged, selfupdate-pending; `failpoint_test.go` injects an error and a simulated crash at each, restarts the agent on the same state directory and checks invariants (state loads; recorded version is installed; rollback artifact kept; no success without a record; a re-offered update installs; reboot updates settle on the next start with one report; no supervisor activation before the pending record). Download/verify failures were already covered (checksum mismatch, resume, signature tests). Found and fixed: after a crash between install and record, the retry treated the half-installed version as "previous". | done |
| P1-2 | Server restart during deployment | Test that a restart mid-stage neither advances nor loses progress. **Done as:** `internal/server/restart_test.go` (file-backed server closed and reopened mid-canary: same stage and soak start, same device progress, same canary devices, in-progress offer kept, advances on the new server once the evidence is in; race ×10). | done |

## P2 — Security hardening

| ID | Item | Acceptance criteria | Status |
|---|---|---|---|
| P2-1 | Release trust (TUF-inspired roles) | Offline root key signs delegations to an online release key with expiry; signed manifest binds package, version, digest, size, os, arch, schema, role, security version; agents enforce anti-rollback by security version; key rotation without re-enrolling devices; compatibility with existing signatures. | todo |
| P2-2 | Installer trust | Installers verify a signature with an independently distributed key, enforce HTTPS outside dev mode, package-based install docs. | todo |
| P2-3 | Cookie sessions + CSRF | HttpOnly/Secure/SameSite cookies for the dashboard, CSRF tokens, rotation on login, idle timeout, session list/revoke; bearer tokens kept for CLI/API. **Done as:** `internal/server/sessions.go`; sign-ins with `X-Armada-Session: cookie` get an `HttpOnly`, `SameSite=Strict` (and `Secure` over HTTPS) session cookie and a CSRF token (derived from the session hash, so it survives restarts) instead of the token; cookie-authenticated unsafe requests need `X-CSRF-Token`; `/me` returns the token; logout and 401s clear the cookie; every sign-in is a new session; idle timeout already existed; `/api/v1/me/sessions` list + sign out one/others, account page card. Tests: server (cookie flags, CSRF missing/wrong/other session's, bearer unaffected, personal token refused in cookie, logout, forged logout refused, session list/revoke across users) and browser smoke (no token in storage, cookie HttpOnly/Strict and invisible to script, forged POST 403, reload keeps the session, sessions card). | done |
| P2-4 | Step-up authentication | Fresh auth (passkey/TOTP/password) within N minutes for wipe, fleet-wide exec, large bulk ops, offboarding, security settings. **Done as:** `sessions.verified_at` (migration 29), set on sign-in and on confirmation; `internal/server/stepup.go`; `-step-up-window` (10m, 0 = off) and `-step-up-bulk-devices` (25); `403 {step_up_required, reauth_required, methods, action}` for Android wipe, `exec` (instant, bulk, scheduled create/update/run), bulk operations above the threshold, personal/SCIM token creation, passkey add (15-min floor even when off)/remove, users, group mappings, sites, offboarding; confirm by password, 6-digit authenticator code (not recovery codes), passkey (ceremony bound to the session) or SSO with `prompt=login&max_age=0` and an `auth_time` check; attempts share the sign-in throttle; `user.step_up` events; dashboard **Confirm it's you** dialog retries the request once. Session principals only: personal API tokens and the admin token are exempt (scripts; tokens are created after a step-up). Tests: `stepup_test.go` (password, throttling, authenticator, passkey incl. ceremony bound to the session, each guarded operation, off, passkey floor, SSO re-auth and stale `auth_time`), browser smoke (dialog appears on a stale session, passes a11y, retries the request). Mutations (unbinding the passkey ceremony, not counting failures, dropping the passkey floor) caught. | done |
| P2-5 | Granular capabilities | Capabilities (logs, screenshots, exec, reboot, release publish/approve, deploy create/approve, certs, security admin, audit) assignable per scope; least privilege defaults; changes audited. | todo |
| P2-6 | Customer isolation | Immutable customer id on devices; authorised, audited transfer; authorization matrix test over every route. | todo |
| P2-7 | Device identity | mTLS option with per-device certificates; TPM/Keychain/CNG-backed keys where available; clone detection. | todo |
| P2-8 | Audit integrity | Signed periodic checkpoints exported to an external store; truncation detection with anchors; SIEM forwarding. | todo |
| P2-9 | Input/resource audit | Body/response limits, archive extraction, symlinks, redirects across all endpoints with tests. | todo |
| P2-10 | Agent privilege separation | systemd hardening profile and documented compatibility profiles; privileged helper design. | todo |
| P2-11 | Durable event webhooks | Event webhooks (`hooks.go`) still use an in-memory queue: move them onto the P0-4 outbox pattern (database queue, per-hook ordering, backoff, dead letters, retry). **Done as:** `hook_outbox` table (migration 28); a fan-out reads the activity log after a cursor (`meta.hook_fanout_through`, starting at the newest event on upgrade) and queues one delivery per event per matching enabled webhook, moving the cursor in the same transaction, so an event committed just before a crash is still queued, and once; client scope evaluated at fan-out; per-webhook FIFO with one send in flight, shared runner with the notification outbox (`outboxState.start/launch`), `-notify-*` limits and backoff; dead letters logged `hook.delivery_failed`, kept 30 days (delivered 3); webhook turned off after 20 dead letters in a row; while off nothing new is queued and waiting ones are held, and turning it back on dead-letters those past their deadline (`hook.deliveries_expired`); `X-Armada-Delivery` constant across attempts; API `GET …/event-hooks/{id}/deliveries[/{delivery}]`, `POST …/deliveries[/{delivery}]/retry`; `armadactl webhooks deliveries/retry`; dashboard Deliveries panel; metrics (queue, oldest, dead letters, attempts); setup check "Event webhooks". Tests: restart with failing receiver plus an event written while the server was down (delivered in order, once, same delivery ID), ordering and isolation (stuck/failing webhook vs healthy one), dead letters and retry (one/all/delivered 409/other webhook's path 404/viewer), turned-off webhook, upgrade doesn't replay history; mutation (removing the per-webhook head selection) caught. | done |

## P3 — Production verification

Upgrade tests (exists), backup restore rehearsal (exists for folder backups), MinIO-backed S3 test,
performance benchmarks at 100…50,000 simulated devices with documented hardware, setup-check
production profile. Status: todo.

## P4 — Operational experience

Dashboard information architecture, deployment progress breakdown (depends on P0-1 outcome data),
device detail consolidation, incident grouping, remote support (SSH/RDP over authorised tunnels),
Windows first-class features (MSI/EXE installers, Event Log, BitLocker/Defender status, cert store),
macOS/Linux/Android improvements (Android agent: action acknowledgements + journal, matching the Go
agent's P0-3 behaviour), splitting large files by domain. Status: todo.

## P5 — Advanced operations

Structured deployment workflows over hooks, device config snapshots and replacement restore,
site-local artifact cache, vulnerability inventory (OSV, offline import), predictive maintenance
trends, declarative configuration (plan/apply). Status: todo.

## P6 — Scale and enterprise

Optional PostgreSQL backend, leader election and multi-replica operation (see `docs/scaling.md`),
external KMS, Terraform/OpenTofu provider. Status: todo.

## P7 — Release preparation

Pinned CI actions by commit SHA, SBOM, signed release artifacts with provenance, SECURITY.md,
CONTRIBUTING.md, CHANGELOG.md, versioning and deprecation policy. Licensing needs the owner's
decision (blocked: owner decision). Status: todo.

## Needs the owner

- Licence choice for the repository (no LICENSE file today).
- Physical hardware for validation (Android devices, Raspberry Pi, Windows/macOS machines, BLE
  peripherals). Without it, platform validation stops at "VM tested" (GitHub runners) or
  "emulator/unit tested".
- Production signing keys and an offline root key ceremony for P2-1.
