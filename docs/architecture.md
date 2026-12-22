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

### ADR-7 Agent privileges: a sandbox profile now, a privileged helper later (2026-12)
- **Decision:** the agent stays one root process. On Linux it can run in a systemd sandbox
  ([hardened profile](agent.md#service-profiles)) that leaves it its own work but limits what it
  and the commands it runs can write; `armada-agent doctor` reads the service's sandbox and says
  which configured folders it blocks. The full profile stays the default because package hooks
  are arbitrary root commands (often a package manager) that no fixed sandbox can allow.
- **Why not split now:** most of the agent's privileged work *is* running commands the device's
  owner configured as root (install, rollback, reload, exec). Splitting the network-facing part
  from a root helper only helps if the helper's requests are narrower than "run this hook", and
  for hooks they aren't. The sandbox gives most of the benefit for devices that don't need a
  package manager, without a second process, IPC protocol and install change on three platforms.
- **Design for the split (not built):**
  - `armada-agent` (network, state, decisions) runs as an unprivileged `armada` user with its state
    directory; `armada-agent-helper` runs as root, started by the service manager, listening on a
    Unix socket (Windows: a named pipe with an ACL for the agent's service SID) that only the agent's
    user can open (`SO_PEERCRED` checked).
  - The helper accepts typed requests only, each checked against the device's own config, which
    the helper reads itself (the agent can't change it): run the configured hook *N* for package
    *P* with artifact path *A* (inside the state directory, hash checked by the helper);
    write file *F* into managed folder *M* (name rules as today, link-safe write); write certificate
    *C*/key for managed cert *K*; reboot (if `allow_reboot`); run `exec` (if `allow_exec`); read
    a log in `log_files`; take a screenshot. No request names a path or command that isn't in the
    device's config.
  - Self-update replaces only the agent's slot binary, which the agent owns; the helper is updated
    by installing again (as the supervisor is today), so a compromised agent can't replace it.
  - What it buys: a remote-code-execution bug in the agent's network, JSON or TLS handling gives
    an unprivileged user, not root; the agent's device key is no longer readable by other root
    processes' bugs (it is, as root, today).
  - What it doesn't: a compromised server can still ask for anything the device's config allows
    (that is the job); hook commands still run as root.
  - Cost: a second binary and service on Linux, macOS (launchd) and Windows, a versioned request
    protocol both sides must accept across upgrades (agent and helper update separately), and a
    migration for existing installs. Tracked as backlog P2-10b.
- **Revised plan (2026-12-22, not built): the supervisor is the helper.** The supervisor (P0-5) came
  after this design. It already runs as root, starts the agent, and is replaced only by installing
  again, so on Linux and macOS:
  - it starts the agent as the `armada` user and passes it one end of a socket pair. There is no
    second binary or service, no socket file and no peer check. The typed requests above stay;
  - a protocol version is exchanged when the agent starts. A self-updated agent must work with the
    older supervisor it finds, so a request the supervisor doesn't know turns that feature off and
    `armada-agent doctor` says to install again;
  - **the supervisor must not trust files the agent can write.** Its own records (`slots.json`) move
    to a folder only root can write, and it never writes as root through the agent's folders, where
    a symbolic link could redirect it;
  - **it checks releases itself.** A hash given by the agent proves nothing. Before it runs an install
    hook as root it checks the signed manifest against the release trust in its own folder.
    Otherwise a taken-over agent could still have any file installed as root;
  - it is opt-in and starts with Linux. Windows keeps the original design (a service account and a
    named pipe), because a Windows service can't start a child as another user this simply.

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
