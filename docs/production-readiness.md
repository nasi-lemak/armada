# Production readiness

An honest verdict per area, updated as backlog items land. "Pilot-ready" means usable on a small
supervised fleet with the stated precautions; "production-ready" means safe to rely on for a large
unattended fleet. Last updated 2026-12-22.

## Verdicts

| Area | Verdict | Why / precautions |
|---|---|---|
| Server, Linux, SQLite, single host | **Pilot-ready** | Well tested; backups and restore tested. Run nightly encrypted backups off-host, `-disable-admin-token`, second-person approval. |
| Agent, Linux amd64 | **Pilot-ready** | VM-validated install/update. Self-updates run under a supervisor (P0-5) that rolls back a release that crashes, hangs or can't reach the server; verified with real binaries, including a deliberately crashing release and migration from a pre-supervisor agent. Still roll agent releases out through a canary stage. |
| Agent, macOS / Windows | **Pilot-ready (VM only)** | Validated on hosted VMs, not physical machines. The supervisor (P0-5) rolled back a deliberately crashing release and took over from a pre-supervisor agent on the hosted macOS and Windows VMs; not yet on physical machines. The whole Go suite passes natively on both (Platforms runs 48842152245 and 48847163530). |
| Agent, Linux ARM (Raspberry Pi, gateways) | **Pilot-ready (VM only) on arm64; experimental on armv7** | arm64: install, self-update, supervisor rollback and every Go test passed on GitHub's arm64 runner (Platforms run 48842152245). armv7 (32-bit Pi) only compiles. Neither has run on a board. |
| Android agent | **Experimental** | Unit tests, and a full run on emulators with Android 10 to 16 (enroll, install, refuse, self-update, restart while locked). No physical device; hardware attestation and licenses not run end to end. |
| BLE peripherals | **Experimental** | No physical peripheral validation. |
| Staged rollouts | **Pilot-ready** | Stages advance only on evidence (P0-1): verified successes, nothing unresolved, failure/rollback/offline limits. Set `observe_seconds` (e.g. 600) so a success must survive a while. Explicit state machine with revision checks, so concurrent operators and the engine can't undo each other (P0-6). Fleet-wide and scoped freezes (emergency stop) and concurrency limits (fleet, per label value such as site or customer, per rollout) (P0-7). |
| Remote actions | **Pilot-ready** | Leases, acknowledgements, expiry and an agent journal (P0-3): a lost response is redelivered and runs once; outcomes that can't be known are reported `unknown`. The Android agent does the same since P4-3 (journal in its protected storage, unit-tested on the JVM; not yet on a physical device). |
| Alert delivery | **Pilot-ready** | Durable outbox (P0-4): survives restarts, per-channel ordering without head-of-line blocking across channels, backoff, dead letters with manual retry, metrics and a setup-check warning. At least once: receivers should drop repeats by `X-Armada-Delivery`. Event webhooks use the same design (P2-11). Still keep a second path (Prometheus on `/metrics`) for paging about the server itself. |
| Dashboard sign-in | **Pilot-ready** | HttpOnly cookie sessions with CSRF (P2-3); sensitive operations need a confirmation from the last 10 minutes (P2-4). Use passkeys, an authenticator or SSO with MFA for admins. |
| Multi-customer isolation | **Pilot-ready** | Enforced server-side per request and tested route by route (authorization matrix, P2-6); the customer label changes only by an admin's audited transfer. Scope client accounts by the customer label (`-customer-label`) rather than other labels. Not yet externally penetration-tested. |
| Release signing | **Pilot-ready** | Offline root keys, delegated release keys, signed manifests and anti-rollback (P2-1), tested end to end with real agents. Needs an owner key ceremony ([runbook](operations.md#release-signing-keys)); until then, or with the server's key delegated, protect the server host like a signing system. The Android agent checks the same (unit-tested against the Go code, not run on a device). |
| Audit trail | **Pilot-ready** | Hash-chained log with hourly signed checkpoints (P2-8); copies off the server via a checkpoint folder, `armadactl audit checkpoints --save`, syslog/SIEM forwarding or event webhooks; `armadactl audit verify` checks the log away from the server. Only tamper-evident if a copy is kept where the server's administrators can't change it. |
| Device identity | **Pilot-ready** | Copied agent state is detected from heartbeat numbering and hardware changes (P2-7), alert by default, block with `-device-clone-action block`. With `hardware_key` (TPM 2.0 on Linux and Windows, opt-in) and on Android (always), a copied key is useless (P2-7b). Tested with software TPMs on Linux and with emulators, not on a physical TPM or phone, nor with any TPM on Windows; macOS keys are still a file. |
| Input handling | **Pilot-ready** | Every write route bounded and tested with endless and gzip-bomb bodies; unknown IDs never 5xx; no HTTP client in the project follows a redirect off TLS; the root agent refuses links where it writes managed files (P2-9). Rate limits apply to sign-in only. |
| Agent sandbox (Linux) | **Pilot-ready (opt-in)** | Hardened systemd profile (P2-10) tested on a hosted VM with install, self-update and rollback; suits devices whose hooks don't use a package manager. Default stays unrestricted root. |
| Agent that isn't root (Linux) | **Pilot-ready (opt-in)** | `run_as` (P2-10b): the agent is an ordinary user and its supervisor checks and does the root jobs. Tested on a hosted VM, alone and with the sandbox, and against a hostile agent. Not tried on physical devices, with peripherals, or by an outside reviewer; pin `release_root`. |
| Capacity (one server) | **Pilot-ready to 10,000 devices** | Measured with `tools/loadtest` on 4 vCPU/16 GB with push: 99% of check-ins within 15 ms at 8,000–10,000 devices, 0 errors ([numbers](operations.md#capacity)). 25,000 devices run with 99% of check-ins within 21–626 ms over three runs after P6 (1% waited up to 2.6 s before). Raise the open-file limit above the fleet size (the unit and compose file set 65,536). Measured with the load generator on the same machine; not yet on separate machines or on your hardware. |
| PostgreSQL / HA | **Not available** | Backlog P6. |
| Air-gapped | **Pilot-ready** | Signed offline bundles carry releases and release trust; checked against the root the site trusts before anything is imported ([sites.md](sites.md#releases-for-air-gapped-sites)). Site status comes back as snapshot files. Not yet run on a real disconnected network. |

## Production deployment checklist (today)

1. HTTPS with `-public-url`; `-trusted-proxies` behind a proxy.
2. Admin users with passkeys/TOTP/SSO, then `-disable-admin-token`.
3. `-rollout-approval second-person` (default).
4. Automatic backups to a second location with an age recipient; rehearse a restore
   (`docs/operations.md`).
5. Scrape `/metrics`; alert on engine tick failures, notification backlog (`armada_notification_oldest_pending_seconds`), dead letters and backup age.
6. Agents: `allow_exec` only where needed; keep `allow_logs` defaults; per-device maintenance
   windows.
7. Run the **Setup check** page (`#/setup`) or `armadactl doctor` and clear every failure.
8. Start with `-profile production`. The server then refuses to start if items 1, 3 or 4 come undone, or
   if activity log checkpoints are off, and the setup check turns their warnings into failures
   ([security](security.md)).
