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
| P2-1 | Release trust (TUF-inspired roles) | Offline root key signs delegations to an online release key with expiry; signed manifest binds package, version, digest, size, os, arch, schema, role, security version; agents enforce anti-rollback by security version; key rotation without re-enrolling devices; compatibility with existing signatures. **Done as:** `internal/trust`: root (keys, threshold, version; each new version signed by the old and new threshold), delegations (root-signed, versioned, expiring, keys optionally per package; older versions refused as replays), release manifest (package, version, sha256, size, os, arch, security version, version code) signed by a delegated key; signatures over `armada-trust-v1`, the type and canonical JSON, so they can't cross types and survive reformatting; strict decoding (unknown fields, trailing data, key IDs must match keys). Server: meta keys for the root chain and delegations, `GET /api/v1/trust`, `PUT …/trust/root` and `…/delegations` (permission `releases`, step-up, events), `GET /api/v1/agent/trust`; migration 31 adds `releases.manifest` and `security_version`; uploads accept a manifest (checked against the file) or are signed by the server's key when the root delegates it (also lazily for older releases when offered); releases show `signed_by`; setup check "Release signing". Agent: `trust.json` apart from `state.json` (fails closed when damaged), trust on first use or `release_root` pin, follows root rotations, refuses releases without a valid manifest once it has a root, checks every manifest field against the instruction and the download, per-package security floor raised durably before install; old signature check kept when no root exists; doctor check. CLI `armadactl trust status/keygen/init/delegate/rotate-root/sign`, `releases upload --security-version --signing-key/--manifest`. Dashboard: Release signing card and manifest/security version in the releases list. Tests: trust unit tests, agent end-to-end (legacy, TOFU, delegation, rollback, undelegated and mismatched manifests, rotation, losing `state.json`, pin, damaged file), server setup/permissions/replay/expiry warnings, CLI workflow against a real server, browser smoke with Node-signed documents. Mutations caught: domain separation, root chaining (library and server), delegation replay (library and server), expiry, package coverage, unknown fields, key ID check, rollback floor, no signature check, non-canonical signing, trailing data, agent always-legacy, no floor, no manifest match, no trust refresh, ignoring damage, server signing without delegation, unchecked uploaded manifest, first root version, expiry warning, trust cache never cleared. Not done: Android agent (server signature only), owner key ceremony (runbook in operations.md). **Android (2026-12-22):** the same checks in Kotlin (`ReleaseTrust.kt`, `ReleaseGate.kt`), held to the Go code by shared test vectors (`trust_vectors.json`); two copies of the trust on disk; the setup QR code pins the current root. | done |
| P2-2 | Installer trust | Installers verify a signature with an independently distributed key, enforce HTTPS outside dev mode, package-based install docs. **Done as:** the key is the P2-1 release root, pinned by its hash. `armadactl installer --release-root sha256:… [--windows]` fetches the agent builds of one version, verifies each signed manifest against the pinned root (chain, delegations, signature, package/version/digest/size, os/arch), and writes an install script from its own embedded copy (`web/installer`, not the server's) with the version, the signed digests and the root pinned; `--trust-server` only for setups without a root (labelled unverified). The scripts: `ARMADA_AGENT_VERSION` (download asks for that version; new `version` parameter on `/api/v1/agent/download`), `ARMADA_AGENT_SHA256[_os_arch]` checked instead of the server's header, `ARMADA_RELEASE_ROOT` written to `agent.json` (and by the `.deb` postinst), a pinned script refuses platforms it has no digest for, `ARMADA_DOWNLOAD_ONLY` verifies without installing; HTTPS required except localhost or `ARMADA_ALLOW_HTTP=1`, no redirects off HTTPS; inputs validated (version characters, root format, quotes). Docs: installing devices, runbook step, README. Tests: armadactl against a real server and a compromised one (swapped agent with matching header: the stock script takes it, the pinned script and the stock script with a pin refuse it and save nothing; lying digest, lying manifest, relabelled builds and missing manifests refused; wrong root pin; newer release doesn't break a pinned installer; HTTP and look-alike hosts refused); the config block of install.sh and the `.deb` postinst run for real (found that `${root:+…"…"}` inside a heredoc drops the quotes and writes broken JSON; fixed); pin values that could break out of the script refused; the Platforms workflow installs with a pinned version and checksum on Windows, macOS and Linux. Mutations caught: script ignores the pin, allows HTTP, ignores the version, no per-platform refusal, version character check, root length check; server ignores the version; CLI without signature check, without digest match, without os/arch check, without delegations check; generator without the pinned marker. Equivalent survivor: pinning the server's digest instead of the manifest's (identical once they must match). Not done: signing the GitHub release itself. | done |
| P2-3 | Cookie sessions + CSRF | HttpOnly/Secure/SameSite cookies for the dashboard, CSRF tokens, rotation on login, idle timeout, session list/revoke; bearer tokens kept for CLI/API. **Done as:** `internal/server/sessions.go`; sign-ins with `X-Armada-Session: cookie` get an `HttpOnly`, `SameSite=Strict` (and `Secure` over HTTPS) session cookie and a CSRF token (derived from the session hash, so it survives restarts) instead of the token; cookie-authenticated unsafe requests need `X-CSRF-Token`; `/me` returns the token; logout and 401s clear the cookie; every sign-in is a new session; idle timeout already existed; `/api/v1/me/sessions` list + sign out one/others, account page card. Tests: server (cookie flags, CSRF missing/wrong/other session's, bearer unaffected, personal token refused in cookie, logout, forged logout refused, session list/revoke across users) and browser smoke (no token in storage, cookie HttpOnly/Strict and invisible to script, forged POST 403, reload keeps the session, sessions card). | done |
| P2-4 | Step-up authentication | Fresh auth (passkey/TOTP/password) within N minutes for wipe, fleet-wide exec, large bulk ops, offboarding, security settings. **Done as:** `sessions.verified_at` (migration 29), set on sign-in and on confirmation; `internal/server/stepup.go`; `-step-up-window` (10m, 0 = off) and `-step-up-bulk-devices` (25); `403 {step_up_required, reauth_required, methods, action}` for Android wipe, `exec` (instant, bulk, scheduled create/update/run), bulk operations above the threshold, personal/SCIM token creation, passkey add (15-min floor even when off)/remove, users, group mappings, sites, offboarding; confirm by password, 6-digit authenticator code (not recovery codes), passkey (ceremony bound to the session) or SSO with `prompt=login&max_age=0` and an `auth_time` check; attempts share the sign-in throttle; `user.step_up` events; dashboard **Confirm it's you** dialog retries the request once. Session principals only: personal API tokens and the admin token are exempt (scripts; tokens are created after a step-up). Tests: `stepup_test.go` (password, throttling, authenticator, passkey incl. ceremony bound to the session, each guarded operation, off, passkey floor, SSO re-auth and stale `auth_time`), browser smoke (dialog appears on a stale session, passes a11y, retries the request). Mutations (unbinding the passkey ceremony, not counting failures, dropping the passkey floor) caught. | done |
| P2-5 | Granular capabilities | Capabilities (logs, screenshots, exec, reboot, release publish/approve, deploy create/approve, certs, security admin, audit) assignable per scope; least privilege defaults; changes audited. **Done as:** permissions on grants and group mappings (`internal/server/permissions.go`): `actions, logs, screenshots, exec, wipe, releases, deploy, approve, certs, config, audit, access`, each with a least role; an allow-list per grant (empty = everything the role allows); checked on top of the role by one route table (`routePermissions`, shown as `x-armada-permission` in OpenAPI) and in handlers where it depends on the request (action type in instant/bulk/scheduled actions, approve vs other deployment operations, command fixes and checks, attachments by type, support bundles); a permission counts only on the grant giving the needed role (grants don't add up); `GET /me` lists the user's permissions; validated (unknown, above the role) and stored in catalog order; changes in `user.updated`/`group.mapping` events; CLI `--grant ROLE/PERM+PERM`, `groups map --only`, `whoami`; dashboard Permissions box in Access and group mappings, Approve disabled without `approve`. Command self-healing fixes and command checks now also need a step-up. **Default kept as the role's full set** (not least privilege) so existing users keep their access; least privilege is opt-in per grant. Tests: `permissions_test.go` (validation and normalisation, an operator limited to actions+logs across every route and road to commands, deploy vs approve split, per-customer grants incl. grants not adding up, admin without access, group mappings, OpenAPI and route table consistency), browser smoke (Access editor saves permissions). Mutations (route check, per-device and fleet action checks, role on the granting grant, approve split, attachments, command fixes, normalisation) caught. | done |
| P2-6 | Customer isolation | Immutable customer id on devices; authorised, audited transfer; authorization matrix test over every route. **Done as:** the device label named by `-customer-label` (default `customer`) is the customer id; label edits (PATCH, bulk, import) that change or remove it answer `409`, a first customer needs a fleet-wide operator; `POST /api/v1/devices/{id}/transfer` (admin, `access` permission, step-up, reason 3–500 chars) changes it in one transaction with `devices.customer_since` (migration 30) and expires actions not yet handed to the device, logged as `device.transferred`; any customer change (transfer, first customer, RMA swap) restarts the history client accounts see: actions, attachments, events, alerts, timeline, outages, history charts and support-bundle contents before `customer_since` are hidden from scoped principals; RMA refuses a replacement owned by another customer; CLI `devices transfer`, dashboard **Move to another customer…**. `authz_matrix_test.go` walks every API route: unauthenticated 401, each fleet role below the route's 403, client accounts on fleet-only routes 403, another customer's IDs (device, action, channel, alert rule, maintenance, schedule, event hook, report schedule, certificate policy, bulk operation) in every path slot never succeed, list responses never contain them, and their state is unchanged. Tests: `customers_test.go` (label protected everywhere, feature off, transfer rules, cancellation, history hiding across endpoints including a real attachment, RMA and first assignment), CLI test, browser smoke (transfer from the device page; the client sees the device but not its earlier activity). Mutations (scope check, role gate, fleet-only gate, each history filter, transfer and first-customer rules, cancellation, RMA guard, `customer_since` writes) caught. Not done: aggregates (customer reports, fleet charts) don't split a device's numbers at a transfer; labels other than the customer label used as client scopes remain editable by fleet operators. | done |
| P2-7 | Device identity | mTLS option with per-device certificates; TPM/Keychain/CNG-backed keys where available; clone detection. **Done as (clone detection):** the agent numbers heartbeats (an epoch raised and saved durably before the first check-in of each run, plus a counter; `CheckInNumber` on the heartbeat); `device_identity` table (migration 32) keeps the highest number seen and counts check-ins numbered below it within 24 h; two such check-ins, or a changed machine ID or serial, put the device's identity in question: `device.identity_suspect` event (once), `device_identity` alert condition (not held by maintenance), banner on the device page; `-device-clone-action block` refuses every copy on every device endpoint until an admin clears it (`POST …/identity/clear`, admin, `access`, step-up, reason; resets the numbering; key rotation by default so only one copy keeps working); `armadactl devices clear-identity`; runbook. Found on the way: the agent's state file treated any empty `omitempty` field it didn't list as one written by a newer agent and kept the old value, so the saved epoch was lost; known fields are now read from the struct tags. Tests: server (isolated out-of-order check-in tolerated, window reset, cross-epoch and same-epoch copies, alert fire/resolve, event once, reason kept, block on heartbeat and other endpoints, clear validation and 409, numbering reset after clear, hardware change, key rotation on clear); end to end with two real agents sharing a copied state directory (restart isn't a copy, both refused, after clearing the copy that takes the new key works and the other gets 401); browser smoke (banner, clear form, event). Mutations caught: threshold 1, no window reset, no machine-ID check, no block in device auth, no block at detection, clear keeps numbering, counter ignored within an epoch, epoch not saved, no rotation by default, no alert candidate, event on every check-in. See P2-7b for hardware-bound keys. | done |
| P2-7b | Hardware-bound device keys | A copied device key must be useless elsewhere. **Done (Linux, Windows, Android):** a device binds to a P-256 key in its TPM 2.0 (`hardware_key`, opt-in) or Android Keystore (automatic); every request then needs an hour-long session given for a signature by that key ([ADR-8](architecture.md)). Chosen over mTLS, which needs TLS to end at the server and proves nothing more once the key is in hardware. Refused copies raise the `device_identity` alert without blocking the device; admin reset; `-device-hardware-keys required`; doctor, dashboard, `armadactl`, installers, `.deb`. Tests: `internal/server/hwkey_test.go`, `internal/agent/hwkey_e2e_test.go`, the split and platform tests, `DeviceSessionTest.kt`, swtpm in CI, 21 mutations caught. **Open:** a physical TPM and phone; any TPM on Windows; macOS (needs a signed app with an entitlement); TPM attestation | done, hardware validation open |
| P2-8 | Audit integrity | Signed periodic checkpoints exported to an external store; truncation detection with anchors; SIEM forwarding. **Done:** package `internal/eventchain` (event hash, checkpoints, verifier shared by server and CLI); hourly checkpoints (`-audit-checkpoint-every`) and one right after retention, each the chain's head, start and size, chained to the previous checkpoint and signed with an audit key derived from the signing key (migration 33), never signed over a broken chain (incremental check from the last checkpoint); each recorded as an `activity_log.checkpoint` event; `-audit-checkpoint-dir` appends them to `armada-checkpoints.jsonl` and refuses to continue a file from another history (after a restore); the server's own integrity check now includes its checkpoints (truncation on the server is caught); `GET/POST /api/v1/events/checkpoints`, `GET /api/v1/events/chain`; `armadactl audit key\|checkpoint\|checkpoints --save\|verify` (saving checks signatures and continuity, verifying recomputes the chain off the server); syslog forwarding (`-audit-syslog`, RFC 5424 over TLS or TCP, octet counting, event JSON with hash, durable position, liveness check before each batch, backoff); setup check `audit-copy`, metrics, dashboard tamper line shows the last checkpoint and warnings. Tests: verifier unit tests (edits, truncation past a checkpoint, rewrite with recomputed hashes, deleted head, forged/damaged/wrong-key/forked/backwards checkpoints, gaps, retention attested at the start or a head, retention after the newest checkpoint, chain start moved back); server (checkpoint, nothing new, event, export, integrity with checkpoints, pruning then attestation, truncation found and no checkpoint signed over it, permissions, export fork refused and recovery, setup check states, syslog over TLS with a CA file: header fields, severity, chain in the copy, collector dropping the connection, resume after restart without repeats, failing TLS keeps the position, bad configs); CLI end to end against a real server (save, up to date, export copy identical, verify text and JSON, bad/other key; the strongest attacker rewriting the log and re-signing checkpoints with the server's own key passes the server's checks but not `audit verify` against the saved copy, and `--save` refuses; checkpoint not following or signed by another key refused; truncation with checkpoints rolled back); browser smoke. Mutations caught: head hash not compared, truncation not reported, previous link unchecked, signature unchecked, chain start moved back allowed, missing head not noticed, event count unsigned, checkpoint every time, checkpoint events counted as new, last head not rechecked, export appends to a forked file, save ignores a differing or unlinked or wrongly signed checkpoint, no liveness check, forwarding position not saved. **Limits:** only tamper-evident with a copy elsewhere; events after the newest copied checkpoint aren't attested; TCP syslog can lose messages written just before a connection broke; the prune-then-checkpoint path in the engine loop is exercised by the server test through the same calls, not through a timed engine run. | done |
| P2-9 | Input/resource audit | Body/response limits, archive extraction, symlinks, redirects across all endpoints with tests. **Done:** a test reads `server.go` and sends every write route (80+) an endless JSON body, an endless multipart body and a 512 MB gzip bomb, counting what the server reads (at most its limit, never a 5xx, under 5 s); every route with an ID gets `nonexistent`, a large number and `-1`, at the top level and inside a real parent (event hooks, config profile versions): no 5xx. **Found and fixed:** a non-numeric notification or webhook-delivery ID gave 500; the agent decoded API answers and wrote downloads without a limit (now 32 MB and the declared size, also when resuming); the agent, `armadactl`, the server's outbound clients (webhooks, alert channels, sites, revocation list) and the S3 backup client followed redirects from HTTPS to plain HTTP, and the agent's API client to other servers; the revocation list was read without limit (and through the default client); the agent followed symbolic links when writing managed config and certificate files and when backing them up, so a user able to write an application's config folder could get root to overwrite any file. Agent file writes now go through `os.Root` with an exclusive random temp file, mode and owner set on the open file, then rename; reads refuse links and non-regular files and cap at 16 MB. Restore extraction reviewed: already regular files with whitelisted names only. Tests: `TestRequestBodiesAreBounded`, `TestUnknownIDsAreNotServerErrors`, `TestOutboundRedirectsKeepTLS`, `TestServerResponsesAreBounded` (agent), `TestWriteFileSafe`, `TestConfigSyncRefusesPlantedLink` (end to end with a real server), `TestManagedFileModeAndSize`, `TestNoRedirectOffTLS` (CLI and S3), `TestRevocationListIsBounded`. Mutations caught: write through the path, no regular-file check, no chmod, no read cap, response unbounded, too-large message, download limit ignoring the resumed part, download overflow accepted, redirect loop, off-TLS redirect in agent/server/CLI/S3, cross-server API redirect, revocation unbounded, ID parse error as 500 (outbox and webhook). Equivalent mutant noted: dropping `O_EXCL` survives because the temp name is 64 random bits. **Behaviour change:** a certificate path that is a symlink is refused rather than followed. | done |
| P2-10 | Agent privilege separation | systemd hardening profile and documented compatibility profiles; privileged helper design. **Done:** `deploy/armada-agent-hardened.conf` drop-in (`ProtectSystem=strict` with the state directory writable, `NoNewPrivileges`, private `/tmp`, read-only homes, kernel/clock/hostname protection, namespaces/realtime/SUID restricted, `MemoryDenyWriteExecute`, native system calls in `@system-service`, address families, reduced capability set); `systemd-analyze security` 9.4 → 3.1; `install.sh` `ARMADA_AGENT_PROFILE=hardened` (installing with `full` removes it); in the `.deb` as a doc file; compatibility table per feature in agent.md; `armada-agent doctor` reads the service's sandbox (`systemctl show`) and fails with the `ReadWritePaths` line for state, `managed_config` and `managed_certs` folders it blocks, warns about `sudo` under `NoNewPrivileges` and screenshots under `PrivateTmp`; a write refused as read-only says so. ADR-7 designs the unprivileged agent + root helper split and why it isn't built yet. Tests: install.sh's drop-in equals the deploy file, `systemd-analyze verify` clean and exposure ≤ 3.5 (CI), sandbox path rules (strict/full/yes, `ReadWritePaths` with `-` prefixes, `PrivateTmp`, `ProtectHome`), doctor checks, read-only hint; Platforms workflow job "hardened profile": install, enroll, restart, self-update and rollback of a crashing release under the sandbox, then inside the agent's mount namespace the state directory is writable and `/usr/local/bin`, `/etc`, `/root` aren't, `NoNewPrivs` is set and doctor reports the sandbox. **Limits:** the full profile remains the default; hooks and `exec` share the agent's sandbox; no profile on macOS/Windows. | done |
| P2-10b | Unprivileged agent with a root helper | Typed, config-checked requests to a root helper (ADR-7). **Done (Linux, opt-in `run_as`):** the supervisor is the helper and starts the agent as its own user over a socket pair. It verifies its own copy of each release and trusts no file the agent can write; existing devices move over and back without enrolling again; `ARMADA_AGENT_USER` in `install.sh` and the `.deb`; doctor check; works with the hardened profile. Tests: `internal/agent/split_linux_test.go` (real binary, real user, and a hostile agent), run as root in CI; Platforms on real systemd, with and without the sandbox (run 51674133006). **Open:** macOS and Windows. | done (Linux) |
| P2-11 | Durable event webhooks | Event webhooks (`hooks.go`) still use an in-memory queue: move them onto the P0-4 outbox pattern (database queue, per-hook ordering, backoff, dead letters, retry). **Done as:** `hook_outbox` table (migration 28); a fan-out reads the activity log after a cursor (`meta.hook_fanout_through`, starting at the newest event on upgrade) and queues one delivery per event per matching enabled webhook, moving the cursor in the same transaction, so an event committed just before a crash is still queued, and once; client scope evaluated at fan-out; per-webhook FIFO with one send in flight, shared runner with the notification outbox (`outboxState.start/launch`), `-notify-*` limits and backoff; dead letters logged `hook.delivery_failed`, kept 30 days (delivered 3); webhook turned off after 20 dead letters in a row; while off nothing new is queued and waiting ones are held, and turning it back on dead-letters those past their deadline (`hook.deliveries_expired`); `X-Armada-Delivery` constant across attempts; API `GET …/event-hooks/{id}/deliveries[/{delivery}]`, `POST …/deliveries[/{delivery}]/retry`; `armadactl webhooks deliveries/retry`; dashboard Deliveries panel; metrics (queue, oldest, dead letters, attempts); setup check "Event webhooks". Tests: restart with failing receiver plus an event written while the server was down (delivered in order, once, same delivery ID), ordering and isolation (stuck/failing webhook vs healthy one), dead letters and retry (one/all/delivered 409/other webhook's path 404/viewer), turned-off webhook, upgrade doesn't replay history; mutation (removing the per-webhook head selection) caught. | done |

## P3 — Production verification

Upgrade tests (exists), backup restore rehearsal (exists for folder backups), MinIO-backed S3 test,
performance benchmarks at 100…50,000 simulated devices with documented hardware, setup-check
production profile.

Status: done, except as noted.
- Done:
  - upgrade tests and the backup restore rehearsal (existing, in CI);
  - the backup S3 client against a real S3 gateway (VersityGW) in CI;
  - `-profile production` (refuses unsafe settings, stricter setup check);
  - encrypted, step-up-protected backup downloads;
  - `tools/loadtest`, which drives a real server, plus the loopback-only `-debug-listen` profiler.
- Measured at 1,000, 5,000, 8,000, 10,000 and 25,000 devices, on documented hardware, in
  operations.md#capacity.
- Fixed from the profiles:
  - push holds in lockstep (jitter);
  - the device cache lock held across database writes;
  - SQL re-parsed on every query (statement cache).
  - Check-in p99 at 8,000 devices went from 551 ms to 14 ms.
- Not done:
  - 50,000 devices: 25,000 already saturates one SQLite connection on this hardware. The next
    steps are in scaling.md.
  - a load generator on a separate machine (the numbers are pessimistic);
  - physical hardware.

## P4 — Operational experience

Dashboard information architecture, deployment progress breakdown (depends on P0-1 outcome data),
device detail consolidation, incident grouping, remote support (SSH/RDP over authorised tunnels),
Windows first-class features (MSI/EXE installers, Event Log, BitLocker/Defender status, cert store),
macOS/Linux/Android improvements (Android agent: action acknowledgements + journal, matching the Go
agent's P0-3 behaviour), splitting large files by domain.

- P4-1 done: "what needs attention", one prioritised list with next steps and affected customers.
  It is on the overview, at `GET /api/v1/attention` and in `armadactl attention` (non-zero exit
  for scripts). It is scoped: client accounts see only their own devices and no fleet-wide items.
  Tested in the server tests and the browser smoke test.
- P4-2 done: a rollout's failures grouped by reason (normalised messages) with versions, platforms
  and customers per group. It is on the deployment page, in the API and in the CLI, and the
  device table has a status filter and a row cap for large rollouts.
- P4-3 done: the Android agent journals, acknowledges and runs remote actions once, like the Go
  agent (P0-3). It announces `action-ack`, records each action before acknowledging it, its start
  before running it and its result before sending it. It re-sends undelivered results, reports
  actions interrupted by a restart as `unknown` (re-running only the network check) and
  recognises repeats for a day. `ActionJournalTest` (JVM) covers repeats, unrecordable actions,
  restarts, interruption and pruning. Not run on a physical device.
- P4-4 done: incidents. A `device_offline` alert explained by a firing `site_outage` is grouped
  under it and not notified on its own (only when the site rule reaches the same client's same
  channels, escalation included); it pages if the site recovers without it. Firing alerts are
  grouped into incidents (site outage + devices; one rule, same normalised reason, started within
  30 minutes) on the Monitoring page, `GET /api/v1/incidents` and `armadactl incidents`, with
  bulk acknowledgement (`POST /api/v1/alerts/ack`, checked per alert). An alert never notified no
  longer sends "resolved". `TestIncidentGroupsSiteOutage` (real rules, webhooks and ticks),
  `TestSiteOutageCovers`, `TestIncidentClustering`, the CLI test and the browser smoke test (the
  card rendered from a stubbed list; Acknowledge all against the real server).
- Splitting large files: `internal/api/types.go` (2,970 lines) split by its existing sections into
  one file per domain, moved verbatim (checked line for line; build, vet and tests unchanged).
  The rest go with functional work in their areas.
- Device detail consolidation done: the device page opens with "needs attention" for that device
  (alerts and acknowledgement, health, offline duration, the latest failed update per package,
  config failed/drifted, certificates, waiting actions, maintenance, lifecycle, key rotation), most
  urgent first, each with a next step; `attention` in `GET /api/v1/devices/{id}`. Shares the
  overview's renderer. `TestDeviceAttention` (through the API: alert, ack, offline, maintenance,
  spare), `TestDeviceAttentionItems`, browser smoke test on the seeded device.
- P4-5 done: Windows features. Installers as packages (`"installer": "msi"|"exe"`, exit codes
  3010/1641 as installed-needs-restart, msiexec failures explained, `success_exit_codes` /
  `restart_exit_codes`). Health checks for BitLocker per fixed drive, Microsoft Defender, the
  System event log (disk/file system errors, unexpected shutdowns, bug checks, WHEA hardware
  errors) and certificates in `LocalMachine\My`, from one PowerShell 5.1 probe. Unit tests on
  recorded probe output; on the Windows Server 2025 hosted VM the probe runs live
  (`TestWindowsChecksLive`), a real exe installer returns 3010 (`TestExeInstallerLive`), and the
  installed service (LocalSystem) reports every check (`TestPlatform`). The VM exposed three bugs
  the unit tests couldn't (no `Cert:` drive under `-NoProfile`, a false disk alarm from `volmgr`,
  BitLocker type `Data`), all fixed. Not run on physical Windows hardware, a domain-joined
  machine or Windows 10/11 desktop editions. Also: a hung health check no longer holds back the
  rest (reported unknown after 2 minutes).
- P4-6 done: remote support tunnels. Opt-in twice (server `-tunnels`, device `tunnel_targets`),
  fleet operators with the `tunnels` permission, step-up for sessions, connect only with the
  opener's API token; TCP over WebSockets (a small RFC 6455 implementation in `internal/ws`, no
  new dependency), everything outbound from the device. Limits: 1 h default / 8 h max, 15 min
  idle, 2 per device, 200 total, 16 connections. Activity log: requested (reason), opened, closed
  (why, duration, connections, bytes). `armadactl tunnel` serves it on a local port; the device
  page lists tunnels with Close. Tests: `internal/ws` (echo over plain and TLS+HTTP/2-enabled
  servers, fragments, limits), `TestTunnelAccess` / `TestTunnelLimitsAndTimeouts` (roles,
  permission, customers, cookie refusal, wrong device key, timeouts), `TestTunnelEndToEnd` and
  `TestTunnelRefusedByDevice` (real agent and TCP service), `TestTunnelCommand` (armadactl against
  a real server and agent: 3 concurrent 200 KB echoes, Ctrl-C, closed on the server), browser
  smoke test (card and Close). Not yet: tunnels survive a server restart (they don't, by design:
  in memory), UDP, a browser-based terminal.
- File splits done: `internal/store/store.go` (2,078 lines) into devices, tokens, releases,
  deployments, actions, events, apps and alerts; `internal/server/admin_handlers.go` (1,665) into
  devices, actions, tokens, releases and deployments; `cmd/armadactl/main.go` (2,453) into one
  file per command group. Moved by a tool that copies whole declarations; checked that the
  moved lines match the originals exactly (1,870 + 1,569 + 2,361 lines); build, vet, tests
  unchanged.

Status: done (P4-1 … P4-6, splits). Not validated on physical hardware.

## P5 — Advanced operations

Structured deployment workflows over hooks, device config snapshots and replacement restore,
site-local artifact cache, vulnerability inventory (OSV, offline import), predictive maintenance
trends, declarative configuration (plan/apply), signed offline bundles for air-gapped sites.
Status: done (P5-1 … P5-10).

- **P5-1 Vulnerability inventory: done.** See [vulnerabilities.md](vulnerabilities.md).
  - The agent reads dpkg, apk or rpm and sends a hash each check-in; it sends the list only when
    the server's copy differs. It stops sending if the server is older or refuses the list as
    too large.
  - The server stores one copy per distinct list.
  - OSV import is offline: a zip, a JSON array or one record. Newer records win, withdrawn ones
    are removed, and other ecosystems are skipped. Admin with step-up; recorded in the activity
    log.
  - Matching uses dpkg, rpm and apk version rules (`internal/vuln`) on source packages, with
    severity from CVSS v3 or the distribution's rating.
  - Fleet and per-device views, scoped to the customer: API, `armadactl vulns`, a dashboard page
    and a device card. The setup check warns when no data is imported or it is stale.
  - Run weekly against the complete osv.dev exports for AlmaLinux, Alpine, Debian, Rocky Linux
    and Ubuntu (171,673 records) and nine real container images (Vulnerability data workflow).
    The first run showed the in-memory index needed 4.2 GB, so records are now stored per package
    and looked up per report: the server holds about 2 MB for them, and matching takes 6–44 ms per
    device.
  - Not covered: application dependencies, container images, and whether the running kernel or
    processes match what is installed.
- **P5-2 Device snapshots and replacement restore: done.** See
  [lifecycle.md](lifecycle.md#snapshots-and-restoring-onto-a-replacement).
  - A snapshot records exact package versions, managed certificates (public data only), location
    and contact, configuration state and OS packages. Replacing a device takes one automatically;
    operators can take more. Each device keeps 20.
  - A restore shows a plan first. It then installs exact versions through a one-device deployment
    that completes itself, renews certificates with the same subject and names, and copies the
    location and contact when the device has none. Configuration follows labels and is only
    compared; OS packages are only compared.
  - Guards: fleet-wide operator, deploy and certificate permissions per part, the same customer,
    not retired, release fit for the platform, no downgrade unless asked, no second install or
    renewal while one is under way.
  - Tested through the API (`TestSnapshotReplaceAndRestore`), with a real server and two real
    agents through the CLI (`TestReplaceAndRestore`: the spare installs the old version and makes
    a CSR for the old names, the signed certificate is installed), and in the dashboard smoke test.

- **P5-3 Site artifact cache: done.** See [artifact-caches.md](artifact-caches.md).
  - Any Linux, macOS or Windows agent can run one (`artifact_cache`); an admin registers it with
    the labels it serves. Update instructions list the device's caches.
  - The cache fetches each file from the server once, however many devices ask, and tells them
    its progress (`503` with `Retry-After`); it removes least recently used files above its size.
  - Devices send the cache no credentials, check size, SHA-256 and signature, try up to three
    caches, give up on one after two minutes without progress, and fall back to the server.
  - Guards: the server gives a cache only files offered to devices it serves; a cache can't serve
    another customer's devices, the cache device itself or anything once it is retired.
  - Tested in `TestArtifactCaches` (API and authorisation), the agent's site cache tests (one
    fetch for five devices, refusal, eviction, stall, and end to end with real agents: from the
    cache, fallback when it is down, a cache sending the wrong file), `TestCachesCommand` (CLI,
    real server and agents) and the dashboard smoke test. Five mutations were all caught.

- **P5-4 Predictive maintenance trends: done.** See [health.md](health.md#trends).
  - Forecasts of disk full, out of memory, storage worn out and too hot, from the hourly history
    summaries (`internal/trend`): Theil–Sen slope, a noise test (the rise must exceed three robust
    standard deviations), a restart after a cleanup or restart, a horizon and a critical window per
    kind.
  - On the overview and device page, in What needs attention, as the `forecast` alert condition
    (also for client rules), in `armadactl forecasts` and the API, scoped like everything else.
  - The fleet list is worked out at most every 30 minutes, one series at a time.
  - Tested: `internal/trend` (steady, noisy, spikes, cycles, resets, staircase wear, 2,160 points),
    `TestForecastsFromHistory` and `TestForecastLeakAndWear` (ten and forty days of real check-ins
    through the history roll-up, alert firing and resolving, attention, client scoping), and
    `TestForecastsCommand`. Of 7 mutations, 6 were caught. Reading the bucket's highest memory use
    instead of its lowest available survives: the test's noise is too small to tell them apart.
  - Not validated against devices that really failed: the thresholds are the agent's own and the
    fit is conservative, but how early real failures show is unmeasured.

- **P5-5 Declarative configuration: done.** See [declarative.md](declarative.md).
  - `armadactl plan`, `apply` and `export` over a JSON file (no new dependency): ten sections from
    device groups to site caches, matched by name, references by name, `${VAR}` for secrets.
  - Plan compares only the fields the file gives, so server defaults and fields set elsewhere
    don't show as differences and are kept on update; fields that can't change in place make a
    replace; `--prune` deletes within the sections the file has; `--detailed-exitcode` exits 2.
  - Apply goes through the normal API (same permissions, validation and activity log), in
    reference order, and says how far it got when a change is refused. It is not a transaction
    and takes no lock.
  - Secrets can't be read back, so they never count as differences; an exported `********` keeps
    the current secret and is refused for a new object.
  - Tested in `TestDeclarativeConfig` against a real server: create, clean second plan, a
    server-defaulted field, a field set through the API kept through an update, export round
    trip, prune limits, refused files, a missing and an ambiguous reference, a redacted secret on
    a new object, server validation, a site cache replaced. Ten mutations were all caught
    (exact-match compare, no secret masking, update sending only the file, references not
    resolved, prune ignored, prune outside the file's sections, created IDs not recorded, redacted
    secret allowed on create, ambiguous names ignored, replace done as an update).
  - Not covered: users, access grants, tokens, releases, deployments, freezes and maintenance
    windows (access and one-off operations). No Terraform provider (P6).

- **P5-6 Structured deployment workflows: done.** See [agent.md](agent.md#structured-deployments-no-scripts).
  - A package's `deploy` block replaces install, health and rollback scripts: unpack into
    `releases/VERSION` (via a temporary folder), switch the `current` link atomically, restart
    (systemd, launchd or `restart_command`), built-in health checks (service active, HTTP 2xx
    without redirects, TCP), switch back and restart on failure, keep N releases.
  - Reports name the step that failed; an unpack failure changes nothing and says what still
    runs. The device's version is what `current` points at.
  - Unpacking through `os.Root` plus explicit checks: no `..` or absolute entries, links only to
    relative places inside, only files/folders/links, size and entry limits, modes kept.
  - Doctor: restart command present, `current` a link, the folder writable (also in the
    hardened sandbox).
  - Tested: unpack of tar.gz, zip and single files; seven kinds of unsafe archive refused with
    nothing left behind; configuration checks and the shipped example; end to end with a real
    server and agent (good release, failing health switched back, unsafe archive changes
    nothing, cleanup keeps the current and previous release, a manual switch is reported). 14
    mutations were all caught (two only after adding a umask-sensitive mode and a manual
    switch to the test).
  - Not done: Windows (no atomic directory link switch), a real systemd service in the
    Platforms workflow (the tests use `restart_command`).
- **P5-7 Signed offline bundles for air-gapped sites: done.** See
  [sites.md](sites.md#releases-for-air-gapped-sites).
  - `armadactl bundle export|verify|import`: a tar file with an index (release trust: every root
    version and the delegations; per release its fields and signed manifest) and the files named
    by SHA-256.
  - Checked against the root the importer already trusts or pins, never the bundle's own: the
    root chain, delegations, each manifest's signature and that it matches the release (package,
    version, size, SHA-256, OS, architecture, security and version code), each file's size and
    checksum. Unknown fields, unexpected or duplicate entries, links and missing files refuse the
    whole bundle before anything changes.
  - Import brings newer roots and delegations in first (a rotation reaches the site), uploads
    each release with its manifest so the server checks it again, skips releases already there
    with the same file and reports, without replacing, those with a different one.
  - Tested between two real servers through the CLI (`TestOfflineBundle`: export refusals,
    verify, import with and without a pin, same fields and manifests on both sides, re-import,
    root rotation followed, wrong pin, an old bundle after rotation, a clashing release, a site
    with its own root) and 20 kinds of tampering (`TestOfflineBundleTampering`,
    `TestBundleIndexChecksumIsAChecksum`); 19 mutations of the checks were all caught (five only
    after adding cases).
  - Not done: running it across a real disconnected network; vulnerability data still goes over
    by its own offline import.

- **P5-8 Planned servicing: done.** See [servicing.md](servicing.md).
  - Service plans (which devices, every so many days, weeks, months or years, a checklist,
    instructions, a first due date, days ahead to remind), records of planned and other work, and
    postponements with a reason. Migration 40. Due dates are worked out from the records, never
    stored, so a deleted or late record can't leave a wrong date behind.
  - Surfaces: Servicing page, a card and history on the device page, both "needs attention" lists,
    the timeline, the `service_due` alert condition with a runbook, customer reports, offboarding,
    support bundles, `armadactl service …`, `service_plans` in configuration files, and purchase
    and warranty dates in the inventory and the CSV import.
  - Access: a client's plan covers only that client's devices; recording needs the support role on
    each device; only whoever manages a plan can postpone under it; a client can't delete the
    vendor's records; after a transfer the earlier records are hidden from the new customer.
  - Tested: `servicing_test.go` in `internal/server`, `internal/store` and `cmd/armadactl`, the
    authorization matrix, the declarative round trip and the browser smoke test (with
    accessibility checks). 20 mutations of the rules are caught, two of them only after adding
    cases (a role on one customer used on another's device; a vendor alert visible to a client).
    At 25,000 devices with three plans and 75,000 records the list answers in 145 ms.
  - Not done: photos on a record, spare-part stock, assigning a visit to a technician, a calendar
    feed.

- **P5-9 Automatic vulnerability updates and alerts: done.** See
  [vulnerabilities.md](vulnerabilities.md#automatic-updates).
  - Off by default (`-vuln-updates`). The server downloads osv.dev's complete export for each
    distribution its devices run, then daily only the records on its list of changes. State is kept
    per distribution; failures are retried hourly, shown in the setup check, on the Vulnerabilities
    page and by `armadactl vulns status`. `armadactl vulns update` checks at once.
  - The `vulnerability` alert condition: critical (or high too) with a fix published, one alert for
    what was found at the same time, for vendor and client rules, with a runbook. Migration 41
    keeps when each was first found.
  - Armada's own code is scanned weekly for known vulnerabilities (`vulncheck.yml`), as well as on every change.
  - Tested: `vulnfeed_test.go` (a stand-in for osv.dev), `vulnalerts_test.go`, the CLI, the browser
    smoke test, 35 mutations, and in the Vulnerability data workflow an update from the real osv.dev.
    The first version took 89 ms per distinct package list, 37 minutes for 25,000; it now looks each
    package version up once and takes 19 s.
  - Not done: Windows, macOS and Android; application dependencies; resuming an interrupted
    export. Installing the updates came with P5-10.

- **P5-10 Installing security updates: done.** See
  [vulnerabilities.md](vulnerabilities.md#installing-the-fixes).
  - The `os-update` action has a Linux device's own package manager (apt, apk, dnf) update the installed
    packages that have a known vulnerability with a published fix. Off by default on each device
    (`allow_os_updates`). One device, in bulk or scheduled; by severity or package; dashboard, API, CLI.
  - The server resolves the packages per device; the agent takes names only, updates only what is
    installed, removes nothing, and reports what changed. With `run_as` the supervisor does it after
    checking its own config. `armada-agent doctor` checks that it can work.
  - Tested: `osupdate_test.go` in `internal/agent` and `internal/server`, the split-agent refusals, the
    CLI, the browser smoke test, and `scripts/osupdate-live.sh` in the Vulnerability data workflow:
    real agents, server, OSV data and repositories in older Debian, Ubuntu, Alpine, AlmaLinux and
    Rocky Linux images.
  - Not done: a staged rollout with health gates for OS updates (use labels or groups and bulk
    operations); undoing one; Windows and macOS updates; a freeze doesn't stop one already queued.

## P6 — Scale and enterprise

Optional PostgreSQL backend, leader election and multi-replica operation (see `docs/scaling.md`),
external KMS, Terraform/OpenTofu provider. First, within one server (measured as the limit at
25,000 devices): one transaction per check-in, a read-only connection pool, and in-memory device
authentication.

Status: in progress.
- Done (within one server): device keys checked in memory, kept in step with rotation,
  retirement and deletion (`internal/store/keyindex.go`); reads on 4 read-only connections; a
  check-in's device row and health in one write, the check-in count in one statement, action
  claims only when something waits; a rollout stage that has just started sized once instead of
  by every check-in arriving meanwhile (the cause of multi-second stalls at 25,000 devices).
  Measured before and after in `docs/operations.md#capacity`: check-in p99 at 25,000 devices from
  655–2,615 ms to 21–626 ms.
- Remaining: batching check-in writes across devices if one server must go further; then the
  multi-replica work (PostgreSQL, leader election, external KMS) and the Terraform provider.

## P7 — Release preparation

Pinned CI actions by commit SHA, SBOM, signed release artifacts with provenance, SECURITY.md,
CONTRIBUTING.md, CHANGELOG.md, versioning and deprecation policy. Licensing needs the owner's
decision (blocked: owner decision).

Status: partly done.
- Done:
  - every workflow pins its actions to a commit;
  - each release has an SPDX 2.3 SBOM built from the binaries' build info (`tools/release/sbom.go`,
    tested);
  - SLSA build provenance attestations (Sigstore keyless) for every release file and the Docker
    image, with how to verify in `docs/security.md`;
  - SECURITY.md, CONTRIBUTING.md and CHANGELOG.md.
- Release rehearsal: running the Release workflow by hand checks, builds every release file and both
  image architectures without attesting, publishing or pushing anything. First run 48829436539
  passed, with the attest, login, publish and push steps skipped and no release created.
- Not verified: the attestation and publish steps run only on a version tag, and none has been
  pushed.
- Licence: AGPL 3.0, with Apache 2.0 for `pkg/license`, `android/client` and `examples`, which others
  build into their own software. Releases, packages and the image carry it with the libraries' licences.
- Blocked on the owner: the versioning/deprecation policy (a proposal is in CHANGELOG.md).
- Regression pass and final audit: done ([final-audit.md](final-audit.md)).

## M — Maturity before hardware

A second programme (2026-12-26): everything that can be proven without physical hardware.

| ID | Item | Status |
|---|---|---|
| M0-1 | Bad networks, crashes and power cuts: enrolment, reports, downloads, self-update, server commits, keys, restore | done |
| M0-2 | Full and read-only disks, damaged files, wrong clocks, expired credentials and certificates, reconnection storms, partial and conflicting operations. See [reliability.md](reliability.md) | done |
| M1-1 | Operator experience, audited in a running dashboard with a realistic fleet: overview, devices, one device, monitoring, rollouts, forms | done |
| M1-2 | The rest of the audit: tablet, large text, dark mode, Back, customer account, sign-in and error states | in progress (left: sign-in and error states, forms without Edit) |
| M2 | Incident management and troubleshooting: incident page with shared traits, earlier changes and notes; updating/restarting shown; fleet-wide silence; secrets removed from support bundles. Tests: `incident_test.go`, `scrub_test.go`, `TestDeviceBusy`, the smoke test's incident part | done |
| M3-1 | Deployment safety: review before start, checks, `expect`, choosing devices by name, going back to the earlier version. Tests: `TestPreviewChecks`, smoke test | done |
| M3-2 | Deployment safety: configuration changes reviewed before saving, a broken template no longer removes files, scheduled actions show their devices. Tests: `TestConfigPreview`, smoke test | done |
| M3-3 | Try a configuration change on a few devices first; stop when they fail or go silent. Tests: `TestConfigTrial`, `TestConfigTrialOfNewProfile`, smoke test | done |

## Needs the owner

- Versioning and deprecation policy (a promise to users): a proposal is at the top of
  `CHANGELOG.md`.
- Physical hardware for validation (Android devices, Raspberry Pi, Windows/macOS machines, BLE
  peripherals). Without it, platform validation stops at "VM tested" (GitHub runners) or
  "emulator/unit tested".
- Production signing keys and an offline root key ceremony for P2-1.
