# Threat model

Armada can run code as root/SYSTEM on every managed device. Treat the control plane, its signing
key and its operator accounts as privileged infrastructure. This document states what is
protected, against whom, how, and what is **not** protected today. Gaps link to
[improvement-backlog.md](improvement-backlog.md).

Last reviewed: 2026-12-10, against `main` at `bfcd906`.

## Assets

| Asset | Where | Impact if compromised |
|---|---|---|
| Release-signing key (`signing.key`, ed25519) | Server data directory, also in backups | Attacker-signed code runs on every device that trusts it. |
| Device keys | Agent `state.json` (0600, state dir 0700); server stores SHA-256 only | Impersonate that device: read its offers, spoof its reports. |
| Operator credentials (passwords, sessions, tokens, TOTP, passkeys) | Server DB (hashes, TOTP encrypted with `secrets.key`) | Everything that role/scope allows. |
| Admin token | Server data dir (hash) | Full control, bypasses SSO/2FA (can be disabled). |
| `secrets.key` (AES-GCM) | Server data dir, backups | Decrypts TOTP secrets and other stored secrets. |
| License key (Android licensing) | Server data dir | Forge app licenses. |
| Customer data (inventory, logs, screenshots, support bundles) | Server DB and files | Cross-customer disclosure. |
| Backups (age-encrypted when a recipient is configured) | Folder / S3 | Everything above, if unencrypted or the age identity leaks. |
| Activity log | Server DB, hash-chained | Cover tracks after misuse. |

## Actors and trust boundaries

```
 [operators] --HTTPS--> [armada-server] --HTTPS--> [agents on devices]
   roles+scopes          holds keys,              trust: server-signed releases,
   SSO/2FA/passkeys      decides rollouts         own device key, pinned signing pubkey
 [customers' client accounts] --> scoped views/actions on their devices only
 [sites] --site token--> central server (summaries only)
```

Boundaries: Internet ↔ server; server ↔ device; operator role ↔ operator role; customer ↔
customer; device ↔ device.

## Threats, mitigations and gaps

Status: ✅ mitigated · ◐ partially · ✗ open.

| # | Threat | Mitigation today | Status | Gap / backlog |
|---|---|---|---|---|
| T1 | Malicious artifact injected in transit or on disk | Agent verifies ed25519 signature over (package, version, sha256) with a pinned public key; size/hash checked after download | ✅ | — |
| T2 | Compromised server/signing key pushes malware | Second-person rollout approval; unapproved rollouts capped at the first small stage; **release trust (P2-1)**: offline root with threshold, root-signed expiring delegations naming release keys per package, signed manifests checked on the device, chained root rotation | ✅ (Linux/macOS/Windows agent) | Protects only once an owner sets up a root and doesn't delegate the server's key (delegating it keeps dashboard uploads working but lets the server sign again). Trust on first use unless `release_root` is pinned. Android agent and agents older than this release still trust the server's key alone. |
| T3 | Downgrade / rollback attack (old vulnerable signed release) | `Decide` never offers older versions unless `allow_downgrade`; signed manifests carry a security version and the device keeps a per-package floor in `trust.json`, raised before install (P2-1) | ✅ (with release trust) | Without a root the device doesn't enforce it. Android agent not covered. |
| T4 | Compromised operator account | Roles, client scopes, 2FA/passkeys/SSO, throttling, approval for rollouts, step-up confirmation (P2-4) for wipe, exec, large bulk operations, tokens, passkeys, users, sites, offboarding | ◐ | A stolen session is limited to everyday operations after `-step-up-window`; a stolen password (without second factor) still steps up. Per-grant permissions (P2-5) limit what each account can do, but only where admins set them: defaults are the role's full set. |
| T5 | Cross-customer data access | Server-side scope check per request; authorization matrix test over every route (unauthenticated, each role below the route's, client accounts on fleet routes, another customer's IDs in every path slot, lists, no state change); the customer label changes only by an admin's audited transfer (P2-6), which cancels waiting actions and hides earlier history from the new customer | ✅ | Scope is still a label selector: labels other than the customer label (`site=`, `project=`) used as client scopes can be edited by fleet operators. Aggregates (customer reports, fleet charts) don't split a device's numbers at a transfer. The matrix covers path IDs and list responses, not IDs inside request bodies (those are checked per handler). |
| T6 | Stolen enrollment token | Expiry, use limits, revocation; enrollments logged | ◐ | No per-token IP/serial binding by default (pre-registration by serial exists). |
| T7 | Cloned / stolen device credential | Key rotation (automatic by age, or on request); Android hardware attestation; clone detection (P2-7): numbered check-ins and hardware changes put a device's identity in question, raise an alert and optionally block it until an admin clears it with a key rotation. Keys are checked against an in-memory index (P6) that every key change (rotation, retirement, deletion) updates under one lock with the database write: a removed key stops working before the change returns, also for check-ins racing it (tested deterministically, and under the race detector) | ◐ | Desktop keys are still software keys in a file: someone who copies the key from a machine that is then switched off for good is caught only if the hardware differs. No mTLS or TPM/Keychain/CNG-bound keys yet (P2-7b; needs hardware to validate). |
| T8 | XSS steals dashboard session | Strict CSP, all device text rendered as text; session in an `HttpOnly` cookie page script can't read; session list with sign-out | ◐ | P2-3. Script that does run can still act as the user while the page is open (it can read the CSRF token); only a stolen *token* is prevented. A token pasted into "Sign in with a token" is in `sessionStorage`. |
| T9 | CSRF | `SameSite=Strict` session cookie, plus a per-session CSRF token required on every state-changing request signed in by the cookie; bearer tokens aren't ambient | ✅ | P2-3. Sign-in itself has no CSRF token (low impact: it signs the attacker's own account in). |
| T10 | SSRF via client webhooks | Client channels: public HTTPS only, checked at connect time (DNS rebinding safe) | ◐ | Staff-configured webhooks may target internal hosts by design; document. |
| T11 | Lost alerts during outages | Durable outbox in the database; per-channel workers; backoff up to 24h; dead letters kept 30 days with manual retry; backlog metric and setup-check warning | ✅ | P0-4; event webhooks the same way since P2-11 (webhook outbox, fan-out cursor moved in the same transaction as the queued deliveries). |
| T12 | Stale/replayed remote actions | Actions bound to device; results bound to device id; expiry; agent journal refuses a repeated action ID | ✅ | P0-3. Android agent still once-only (no journal). |
| T13 | Tampering with the activity log | Hash chain, daily verification; hourly signed checkpoints chained to each other (P2-8) that catch truncation on the server; copies off the server (checkpoint folder, `armadactl audit checkpoints --save`, syslog/SIEM forwarding, event webhooks) and `armadactl audit verify`, which recomputes the chain off the server and catches a whole rewrite even with re-signed checkpoints | ✅ | Only as strong as the copy: with no copy elsewhere, whoever controls the server can rewrite the log and re-sign it (setup check says so). Events after the newest copied checkpoint can be changed unnoticed unless forwarded as they happen; syslog over TCP can lose the last messages before a broken connection. Tamper-*evident*, not tamper-proof. |
| T14 | Stolen backup | age encryption to a configured recipient; `-profile production` refuses to start with backups off or unencrypted (P3) | ◐ | Encryption is still optional on the standard profile; backups include `signing.key`. A manual `armadactl backup` download is as encrypted as the server's settings make it. |
| T15 | Installer tampering (`curl | sh`) | HTTPS required (http only to localhost or with `ARMADA_ALLOW_HTTP=1`; no redirects off HTTPS); `armadactl installer` writes a script from its own copy with the agent version and checksums verified against the release root's signed manifests and the root pinned in the agent config; the stock scripts and the `.deb` take the same pins from the environment; tested against a server that swaps the agent (P2-2) | ✅ with a pinned installer | The stock `curl …/install.sh` still trusts the server. GitHub release artifacts and `SHA256SUMS` aren't signed. `install.ps1` pinned path is tested only on the Windows VM (Platforms workflow). |
| T16 | Defective agent release bricks remote management | Smoke test (`-version`); supervisor not replaced by self-updates runs A/B slots, counts boots durably before starting a candidate, rolls back after 3 unconfirmed exits or a 10-min health deadline; reinstalling wins | ✅ | P0-5. Verified with real binaries on Linux, macOS and Windows hosted VMs. A release that is healthy for the deadline and breaks later isn't rolled back automatically (deployment failure gates and a new release handle that). |
| T17 | Power loss during update corrupts state | Atomic rename + fsync of file | ◐ | No directory fsync, no known-good copy, corrupt state stops the agent. **P0-2**. |
| T18 | Resource exhaustion (oversized bodies, decompression bombs) | Every request body read through a limit (checked for every write route with endless, multipart and gzip-bomb bodies, P2-9); agent caps API answers (32 MB) and downloads (declared size); revocation list capped; fuzz tests | ✅ | Per-route rate limits only on sign-in; a valid client can still make many small requests. |
| T19 | Path traversal and link following in config/certs/artifacts | `safeFileName`, config file name validation; agent writes through `os.Root` with an exclusive temp file and rename, refuses links and non-regular files (P2-9); restore extracts regular, named files only | ✅ | Windows ACLs on managed folders aren't checked (links there need privileges). |
| T18b | Credentials sent in the clear after a redirect | Agent, CLI and server clients refuse HTTPS→HTTP redirects; agent API calls stay on one server (P2-9) | ✅ | |
| T21 | A bug in the agent's network handling gives root on the device | Go (memory safe); bounded inputs (P2-9); optional hardened systemd profile (P2-10): read-only system except the state directory and configured folders, `NoNewPrivileges`, system call filter, reduced capabilities; doctor lists folders the sandbox blocks | ◐ | Default profile is unrestricted root (package hooks need it). The agent and its commands share one sandbox; an unprivileged agent with a root helper is designed (ADR-7), not built (**P2-10b**). macOS/Windows have no sandbox profile. |
| T22 | Remote support tunnel abused to reach the device or its network | Off by default on both sides: server `-tunnels` **and** an explicit `tunnel_targets` list on the device, which the server can't widen; fleet operators with the `tunnels` permission only, step-up for sessions; connecting needs the opener's own API token (no cookies); lifetime ≤ 8 h, idle 15 min, 2 per device, 16 connections; every open/close in the activity log with reason, duration and bytes | ◐ | The server relays plaintext of whatever protocol runs inside: use SSH/RDP-over-TLS. Whoever controls the server can open tunnels to listed targets (as with `exec`). Contents are not recorded. |
| T23 | Package inventory abused: a device floods the server, or reports false packages | Inventories are device-authenticated, bounded (20,000 packages, field lengths, 4 MB per check-in), deduplicated by hash and stored once per distinct list; an invalid list is ignored, not stored. Imports of vulnerability data are admin-only with step-up, bounded (1 GB, 8 MB per record), recorded in the activity log | ◐ | A compromised device can hide its vulnerable packages or claim others: the inventory is what the device says. The imported data is trusted as given (no signature on OSV exports); download it over HTTPS from osv.dev. |
| T24 | Snapshot or restore leaks one customer's setup to another, or pushes software past the usual checks | Snapshots hold public data only (versions, certificate names, location, configuration hashes; no private keys or secrets). Restoring needs a fleet-wide operator plus the deploy and certificate permissions for those parts; a snapshot can't be restored onto another customer's device; installs go through an ordinary deployment (approvals, freezes, release trust, platform checks) | ✅ | A restore installs the snapshot's exact version, which may predate a security fix released since (the plan shows the version; a device with a newer one keeps it unless `allow_downgrade`). The usual rollouts then move it on. |
| T25 | A site cache serves tampered files, learns device credentials, or gets releases meant for others | Devices check each file's size, SHA-256 and release signature and fall back to the server; they send the cache no credentials. The cache fetches with its own device key and gets a file only if it was offered to a device it serves; registering one is admin-only and refused if it would serve another customer's devices; added and removed in the activity log | ✅ | Over plain HTTP anyone on the site network sees which releases are installed and can read the files (use `tls_cert`). A slow or hostile cache can slow updates: a device keeps waiting while the cache makes progress, and moves on after two minutes without any. |
| T26 | A configuration file leaks secrets, or applying one does more than its author may | Apply uses the caller's own token through the public API: the same roles, permissions, step-up and validation as the dashboard, each change in the activity log. The server never returns secrets, so `export` writes `********`; files take secrets from `${VAR}`; a `********` can't become a new object's secret | ◐ | A file with secrets written into it is as sensitive as the secrets: keep them in environment variables. `--prune` deletes what a managed section leaves out; run `plan` first (it changes nothing). |
| T27 | A release archive writes outside its folder or exhausts the disk when a structured deployment unpacks it | Only signed, verified artifacts are unpacked; through `os.Root` (no path can leave the folder, also through links) plus checks refusing `..`, absolute paths, links to absolute or outside places, hard links and devices; size (`max_unpacked_mb`) and entry limits; a temporary folder removed on failure; a real `current` folder is never deleted | ✅ | Whoever can sign releases can ship any program to run as the service, as with install scripts. |
| T20 | Physical access to a device | State dir 0700/0600; Android Device Owner | ◐ | No disk-encryption enforcement; hardware-backed keys optional (P2-7). |

## Explicit non-goals and limits

- Without [release trust](security.md#release-trust) set up, or with the server's key delegated,
  artifact signing does not protect against a compromised control plane (T2). Then protect the
  server host like a code-signing system.
- Exactly-once execution of arbitrary remote commands cannot be guaranteed; Armada aims for
  at-least-once delivery with duplicate suppression on the device, and reports *unknown* outcomes
  instead of retrying non-idempotent actions blindly (P0-3).
- The hash-chained activity log is tamper-*evident*, not tamper-proof, and only as far as its
  signed checkpoints are copied somewhere the server's administrators can't change.
- Nothing here is post-quantum. Algorithm agility for long-lived devices is tracked in P2-1.
