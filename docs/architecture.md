# Architecture

This describes Armada as it is built today, the decisions behind it, and the alternatives that
were considered and rejected. Status of individual improvements is tracked in
[improvement-backlog.md](improvement-backlog.md) and [implementation-progress.md](implementation-progress.md).

## Components

| Component | Code | Runs on | Notes |
|---|---|---|---|
| Control plane (`armada-server`) | `cmd/armada-server`, `internal/server`, `internal/store` | One Linux/macOS/Windows host or container | One Go binary. Embedded dashboard (`web/`), REST API (~200 routes), rollout engine, alerting, reports, backups, Prometheus metrics. |
| Storage | `internal/store` | Same host | Pure-Go SQLite (`modernc.org/sqlite`), WAL mode, **one connection** (serialised writes). Versioned, frozen migrations with golden fingerprints (`migrations.go`, `migrations_test.go`). Artifacts and chunk indexes are files in the data directory. |
| Desktop/embedded agent (`armada-agent`) | `cmd/armada-agent`, `internal/agent` | Linux (amd64/arm64/armv7/386), macOS, Windows, FreeBSD | Heartbeats, long-poll push, package updates through operator-defined install/health/rollback hooks, self-update, health checks, config profiles, certificates, logs, screenshots, BLE peripherals (Linux/BlueZ). |
| Android agent | `android/agent`, `android/client` | Android 10+ as Device Owner | Silent app updates, lock-task policy, OS update policy, key attestation enrollment, hardware-bound licensing. |
| CLI (`armadactl`) | `cmd/armadactl` | Operator workstation / CI | Thin client over the REST API. |
| Trends | `internal/trend`, `internal/server/forecasts.go` | Server | Forecasts from the history's hourly summaries (predictive maintenance); see [health.md](health.md#trends). |
| Planned servicing | `internal/server/servicing.go`, `internal/store/servicing.go` | Server | Service plans and records of work done. Due dates are worked out from the records, never stored; see [servicing.md](servicing.md). |
| Configuration as a file | `cmd/armadactl/declare.go` | Operator's machine or CI | `armadactl plan`/`apply`/`export` over the public API; see [declarative.md](declarative.md). |
| Site caches | `internal/agent/sitecache.go`, `internal/server/caches.go` | An agent at a site | Keeps release files for nearby devices; see [artifact-caches.md](artifact-caches.md). |
| Sites | `internal/server/sites.go` | Customer premises | A full server reporting a summary to a central one (federation, not replication). |
| Activity log checkpoints | `internal/eventchain` | Server (signs, stores, exports), `armadactl audit` (checks away from the server) | The event hash, signed checkpoints and the verifier both sides share. See [security.md](security.md#checkpoints). |
| Release trust | `internal/trust` | Offline machine (keys), server (documents), agent (`trust.json`) | Root, delegations and release manifests; the server stores and serves them, the agent verifies before installing. See [security.md](security.md#release-trust). |

## Request paths

```
device ──heartbeat (POST /api/v1/agent/heartbeat, device key)──▶ server ──▶ store
       ◀── update offer / queued actions / config ───────────────┘
device ──long-poll (GET /api/v1/agent/push)──▶ push hub (in memory) — wakes the device early
device ──download (GET /api/v1/agent/artifacts/{id}, range + delta)──▶ artifact files
device ──GET /v1/artifacts/{sha256} (no credentials)──▶ site cache agent ──GET /api/v1/agent/cache/artifacts/{sha256}──▶ server
       (optional, per site; the device checks the file and falls back to the server)
operator ──dashboard / armadactl (session or token)──▶ role + scope check ──▶ handlers
engine tick (every -engine-interval) ──▶ scheduled starts, stale updates, rollout evaluation,
                                        alerts, retention, backups
alerts ──▶ notification outbox (database) ──▶ per-channel workers ──▶ webhook / Slack / email
events ──▶ activity log (hash chained) ──▶ fan-out (cursor) ──▶ webhook outbox (database) ──▶ per-webhook workers
                     │                 └──▶ syslog forwarder (cursor in database) ──▶ SIEM (RFC 5424 over TLS)
                     └──▶ hourly signed checkpoint (audit key) ──▶ event + -audit-checkpoint-dir file
```

## Trust model in one paragraph

The server is trusted to decide *what* runs where; releases are signed with a server-held ed25519
key over (package, version, sha256) and agents refuse unsigned or mismatched artifacts. Operators
are authenticated per request (sessions, personal tokens, SSO, passkeys, TOTP) and authorised by
role (viewer < support < operator < admin) and by client scope (label selectors). Devices
authenticate with a per-device random key (hash stored server-side), optionally rotated, and on
Android with hardware key attestation. See [threat-model.md](threat-model.md) for what this does and
does not protect against.

## Decision records

Each record: the decision, why, and what was rejected.

### ADR-1 Single binary, SQLite, no mandatory infrastructure
- **Decision:** one Go server binary with embedded dashboard and SQLite.
- **Why:** customer-premises and air-gapped deployments must be installable by one person with no
  database administration. Most fleets (≤5,000 devices) fit comfortably (see `docs/scaling.md`).
- **Rejected:** microservices, Kubernetes, Redis/Kafka as requirements. PostgreSQL stays an
  *optional* future backend for multi-replica operation only.

### ADR-2 Pure decision functions for rollouts
- **Decision:** targeting, staging and progression live in `internal/rollout` as pure functions
  (`Decide`, `Evaluate`, `Bucket`, `WindowOpen`), with the server doing I/O around them.
- **Why:** they are the most safety-critical logic and must be exhaustively unit- and fuzz-tested.
- **Rejected:** embedding decisions in SQL or handlers.

### ADR-3 Hooks rather than package-manager integrations
- **Decision:** the agent runs operator-supplied install/health/rollback/confirm commands with the
  artifact path in the environment.
- **Why:** customer-premises software is heterogeneous (debs, tarballs, containers, A/B images
  through RAUC/SWUpdate/Mender-style bootloaders).
- **Rejected:** first-class integration with every package manager. Structured multi-step
  workflows are planned as an *optional* layer over hooks (backlog P5), not a replacement.

### ADR-4 Evidence-based rollout progression (2026-12)
- **Decision:** a stage advances only when its cohort shows enough verified successes; elapsed soak
  time is necessary but not sufficient. An empty canary never authorises a wider stage on its own.
  Manual advancement past an unmet gate needs an explicit, audited override with a reason.
- **Why:** the previous `Evaluate` advanced on time alone, so a canary in which no device updated
  (all offline, none matching, all stuck) silently promoted the release to the next stage.
- **Rejected:** keeping time-only advancement as the default for compatibility. Existing
  deployments keep working because the new gate defaults (at least one verified success per stage,
  no stuck devices beyond the limit) are what operators already assumed.

### ADR-5 Agent recovery must not depend on the candidate binary (2026-12, in progress)
- **Decision:** a small supervisor that is not replaced by ordinary self-updates starts the agent
  from A/B slots and restores the known-good slot when the candidate crash-loops or never confirms
  health.
- **Why:** today the *new* binary runs the code that decides to roll back. A binary that crashes
  before reaching that code is never rolled back.
- **Rejected:** relying only on systemd/launchd/SCM restart policies (they restart, they don't roll
  back), and a separate always-running watchdog daemon (more attack surface than a launcher).

### ADR-6 Durable queues in the existing database (2026-12, in progress)
- **Decision:** remote actions get leases and acknowledgements; alert notifications move to a
  database outbox with per-channel workers.
- **Why:** both are currently lost or stuck on a lost response, a restart or a slow destination.
- **Rejected:** an external broker (violates ADR-1).

### ADR-7 Agent privileges: a sandbox profile, and an agent that isn't root (2026-12)
- **Decision:** on Linux there are two independent, optional ways to limit the agent:
  - a systemd sandbox ([hardened profile](agent.md#service-profiles)) that limits what the agent and
    the commands it runs can write;
  - `run_as` ([an agent that isn't root](agent.md#an-agent-that-isnt-root)): the agent runs as an
    ordinary user and its supervisor does the root jobs.

  The default stays one root process without a sandbox: package hooks are arbitrary root commands
  (often a package manager), and changing the user affects access to peripherals.
- **The supervisor is the helper.** It already runs as root, starts the agent, and is replaced only
  by installing again. It passes the agent one end of a socket pair, so there is no second binary or
  service, no socket file and no peer to check. (The first design had a separate helper service.)
- **One interface, two implementations** (`rootOps` in `internal/agent/rootops.go`): `localOps` does
  the jobs in the agent's process, as before; `helperClient` asks the supervisor, which checks the
  request and then uses the same `localOps`. An agent that runs as root is unchanged.
- **Rules for requests** (`helper_ops.go`):
  - each is a named, typed request. It names something in the config, which the supervisor reads
    itself, never a path or (except `exec`, which needs `allow_exec`) a command;
  - releases are checked against the supervisor's own trust, and the copy it keeps is what is
    hashed, since the agent can change its download at any time;
  - only the last verified release can be installed; hooks are told only versions the supervisor
    has verified or seen running;
  - nothing in the state directory is trusted, because the agent owns it. The supervisor's records
    are in a folder next to it, whose parents must all be root's.
- **Versions:** the agent updates itself and the supervisor doesn't, so they can differ. An unknown
  request is answered as such, and that job fails with advice to install again. An unknown field is
  ignored, so a change of meaning needs a new request name.
- **Migration:** at the first start with `run_as` the state directory is still root's, so artifacts,
  slots and trust are moved out of it before it changes hands. Removing `run_as` reverses this,
  keeping only what is in the supervisor's record or can't harm a root agent.
- **What it buys:** a code-execution bug in the agent's network, JSON or TLS handling gives an
  ordinary user, not root, and can't replace the agent or install an unsigned release.
- **What it doesn't:** a taken-over agent, like a compromised server, can still ask for anything the
  config allows; hook commands still run as root. macOS and Windows are not split.

### ADR-8 Device keys bound to hardware (2026-12)
- **Decision:** a device can bind its identity to a P-256 signing key that its hardware holds and
  won't give out: a TPM 2.0 on Linux and Windows (`hardware_key`, opt-in), the Keystore on Android
  (always). The device key stays, but for a bound device every request also needs a **session**: a
  token good for an hour that the server gives for a signature over its challenge. The agent keeps
  the session in memory only.
- **Why not mTLS with per-device certificates:** many servers sit behind a proxy that ends TLS, so
  the server would have to trust a header from it. A certificate also needs issuing, renewing and
  revoking. With the key in hardware both prove the same thing; a header works through any proxy.
- **Nothing to store.** Challenges and sessions are a time and an HMAC under a key derived from
  the server's signing key. They survive a restart, cost no memory, work on several servers that
  share that key, and don't depend on the device's clock.
- **One way to bind**, for new and long-enrolled devices: `GET /api/v1/agent/session` gives a
  challenge, `PUT /api/v1/agent/hardware-key` binds, `POST /api/v1/agent/session` signs in. The
  first key offered is taken (trust on first use); an Android device can bind only the key it
  proved at enrollment, if it did.
- **The TPM key** is made under the TPM's storage root key and can't leave it. What is on disk
  (`hardware-key.json`) is the TPM's encrypted form, which no other TPM can load. `internal/hwkey`
  is pure Go. With `run_as` the supervisor uses the TPM, and signs only this kind of message.
- **A refusal never blocks the device.** A bound device proves which one it is, so a copy only
  raises the `device_identity` alert, even with `-device-clone-action block`.
- **Self-updates:** an agent on trial after an update doesn't bind the device, since the version it
  may go back to might not know how (unless the server insists on a hardware key).
- **What it doesn't do:** see [the limits](security.md#hardware-bound-device-keys). There is no TPM
  attestation, and macOS isn't covered: the Secure Enclave needs a signed app with an entitlement.

## Known structural debt

- Large files mixing concerns: `cmd/armadactl/main.go` (2.4k lines), `internal/store/store.go`
  (2.1k), `internal/server/admin_handlers.go` (1.7k), `internal/server/alerts.go` (1.3k),
  `internal/agent/agent.go` (1.3k). Splitting is planned by domain (backlog P4), not by line
  count, and only alongside functional work in that area. `internal/api` is split by domain
  (devices and rollouts in `types.go`; `agent.go`, `alerts.go`, `users.go`, `certs.go`,
  `reports.go`, `history.go`, `selfhealing.go`, `overview.go`, `config.go`).
- Dashboard sessions are `HttpOnly` cookies with a per-session CSRF token
  (`internal/server/sessions.go`); the API also takes bearer tokens.
- Client isolation is by label selectors (`client_scope`), which are mutable device metadata
  (backlog P2: immutable customer identifier).
