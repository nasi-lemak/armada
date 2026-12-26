# Server configuration

| Flag | Env | Default |
|---|---|---|
| `-listen` | `ARMADA_LISTEN` | `:8080` |
| `-debug-listen` | `ARMADA_DEBUG_LISTEN` | off; a loopback address such as `127.0.0.1:6060` serves Go's profiler there, to diagnose slowness (see [operations](operations.md#diagnosing-slowness)) |
| `-data-dir` | `ARMADA_DATA_DIR` | `./data` |
| `-admin-token` | `ARMADA_ADMIN_TOKEN` | generated into `<data-dir>/admin-token` |
| `-tls-cert`, `-tls-key` | `ARMADA_TLS_CERT`, `ARMADA_TLS_KEY` | plain HTTP |
| `-heartbeat-interval` | `ARMADA_HEARTBEAT_INTERVAL` | `30s` (sent to agents) |
| `-offline-after` | `ARMADA_OFFLINE_AFTER` | `2m` |
| `-update-timeout` | `ARMADA_UPDATE_TIMEOUT` | `1h` (stuck installs become failures) |
| `-action-ttl` | `ARMADA_ACTION_TTL` | `168h` (remote actions not delivered by then expire; per action: `expires_in_seconds`) |
| `-action-result-timeout` | `ARMADA_ACTION_RESULT_TIMEOUT` | `6h` (an action received with no result by then is marked `unknown`) |
| `-notify-workers` | `ARMADA_NOTIFY_WORKERS` | `8` (alert notification channels sending at once, and separately event webhooks; see [alert delivery](alerts.md#delivery)) |
| `-max-concurrent-updates` | `ARMADA_MAX_CONCURRENT_UPDATES` | `0` (no limit): devices updating at once across all rollouts; see [freezes and limits](#rollout-freezes-and-concurrency-limits) |
| `-max-concurrent-updates-per` | `ARMADA_MAX_CONCURRENT_UPDATES_PER` | none; e.g. `site=2,customer=10`: devices sharing a label value updating at once |
| `-notify-max-attempts`, `-notify-max-age` | `ARMADA_NOTIFY_MAX_ATTEMPTS`, `ARMADA_NOTIFY_MAX_AGE` | `20`, `24h` (an alert notification or [event webhook](api.md#event-webhooks) delivery is given up on after either) |
| `-default-stages` | `ARMADA_DEFAULT_STAGES` | `5,25,50,100` |
| `-default-stage-duration` | `ARMADA_DEFAULT_STAGE_DURATION` | `15m` |
| `-default-max-failure-rate` | | `0.2` |
| `-max-artifact-mb` | | `2048` |
| `-history-resolution` | `ARMADA_HISTORY_RESOLUTION` | `5m` (0 disables history) |
| `-history-raw-retention` | `ARMADA_HISTORY_RAW_RETENTION` | `72h` |
| `-event-retention` | `ARMADA_EVENT_RETENTION` | `720h` (30 days of activity log; `8760h` for a year) |
| `-audit-checkpoint-every` | `ARMADA_AUDIT_CHECKPOINT_EVERY` | `1h`: sign a [checkpoint](security.md#checkpoints) of the activity log this often, if anything happened (`0`: off) |
| `-audit-checkpoint-dir` | `ARMADA_AUDIT_CHECKPOINT_DIR` | — (append each checkpoint to `armada-checkpoints.jsonl` here; use storage the server's administrators can't rewrite) |
| `-audit-syslog` | `ARMADA_AUDIT_SYSLOG` | — (forward every activity-log event to a [syslog collector](security.md#forwarding-to-a-siem): `tls://host:6514` or `tcp://host:514`) |
| `-audit-syslog-ca` | `ARMADA_AUDIT_SYSLOG_CA` | — (PEM CA certificates for the collector, instead of the system's) |
| `-audit-syslog-hostname` | `ARMADA_AUDIT_SYSLOG_HOSTNAME` | this machine's name (HOSTNAME in syslog messages) |
| `-device-clone-action` | `ARMADA_DEVICE_CLONE_ACTION` | `alert` (when a device's key seems to be used by two machines: `alert` raises an alert; `block` also refuses the device until an admin clears it; see [copied keys](security.md#copied-keys)) |
| `-device-hardware-keys` | `ARMADA_DEVICE_HARDWARE_KEYS` | `optional` (`required`: serve only devices [bound to a hardware key](security.md#hardware-bound-device-keys); the others can only enroll and bind) |
| `-device-key-max-age` | `ARMADA_DEVICE_KEY_MAX_AGE` | — (give devices a new key when theirs is older than this, e.g. `2160h`; see [device keys](security.md#device-keys)) |
| `-history-retention` | `ARMADA_HISTORY_RETENTION` | `2160h` (90 days) |
| `-session-ttl` | `ARMADA_SESSION_TTL` | `12h` (dashboard sign-in, sliding) |
| `-step-up-window` | `ARMADA_STEP_UP_WINDOW` | `10m`: sensitive operations need a sign-in or confirmation this recent (`0`: off) |
| `-step-up-bulk-devices` | `ARMADA_STEP_UP_BULK_DEVICES` | `25`: bulk operations on more devices need a confirmation too |
| `-customer-label` | `ARMADA_CUSTOMER_LABEL` | `customer`: the label that says which customer owns a device; it changes only by transfer (`""`: off; see [customers](customers.md#which-customer-owns-a-device)) |
| `-profile` | `ARMADA_PROFILE` | `standard`; `production` refuses to start with settings unsafe for production and makes the setup check stricter (see [security](security.md)) |
| `-rollout-approval` | `ARMADA_ROLLOUT_APPROVAL` | `second-person` (or `off`) |
| `-unapproved-max-percent` | | `10` (largest first stage allowed before approval) |
| `-trusted-proxies` | `ARMADA_TRUSTED_PROXIES` | none (comma-separated IPs/CIDRs) |
| `-smtp-host`, `-smtp-port`, `-smtp-username`, `-smtp-from` | `ARMADA_SMTP_HOST`, …, `ARMADA_SMTP_PASSWORD` (environment only) | no relay |
| `-report-brand` | `ARMADA_REPORT_BRAND` | `Armada` (name on customer reports and their emails) |
| `-tunnels` | `ARMADA_TUNNELS` | off ([remote support tunnels](tunnels.md); devices must also list the targets) |
| `-screenshots`, `-screenshot-retention` | `ARMADA_SCREENSHOTS`, `ARMADA_SCREENSHOT_RETENTION` | off, `168h` (remote screenshots; devices must also allow them) |
| `-group-labels` | `ARMADA_GROUP_LABELS` | `customer,project` (label keys the dashboard's picker offers) |
| `-attestation-status-file` | `ARMADA_ATTESTATION_STATUS_FILE` | — (offline copy of Google's attestation revocation list) |
| `-vuln-updates`, `-vuln-updates-every`, `-vuln-updates-url` | `ARMADA_VULN_UPDATES`, `ARMADA_VULN_UPDATES_EVERY`, `ARMADA_VULN_UPDATES_URL` | off, `24h`, osv.dev's exports ([download vulnerability data](vulnerabilities.md#automatic-updates) for the distributions devices run) |
| `-check-public-cert` | `ARMADA_CHECK_PUBLIC_CERT` | `true`: behind a reverse proxy, check hourly the certificate `-public-url` presents |
| `-disable-admin-token` | `ARMADA_DISABLE_ADMIN_TOKEN` | `false` |
| `-rotate-admin-token` | | replace the generated token at startup |
| `-password-login` | `ARMADA_PASSWORD_LOGIN` | `true` |
| `-require-2fa` | `ARMADA_REQUIRE_2FA` | `false` |
| `-oidc-issuer`, `-oidc-client-id` | `ARMADA_OIDC_ISSUER`, `ARMADA_OIDC_CLIENT_ID` | SSO off |
| | `ARMADA_OIDC_CLIENT_SECRET` | (environment only) |
| `-oidc-name`, `-oidc-allowed-domains`, `-oidc-create-role`, `-oidc-group-roles`, `-oidc-groups-claim`, `-oidc-scopes`, `-oidc-redirect-url` | `ARMADA_OIDC_…` | see [Single sign-on](users.md#single-sign-on) |
| `-scim-default-role` | `ARMADA_SCIM_DEFAULT_ROLE` | `viewer`, used only while no group mappings exist (see [SCIM provisioning](users.md#scim-provisioning)) |
| `-push-hold` | `ARMADA_PUSH_HOLD` | `50s` (agent long-poll; keep below your proxy's idle timeout; `0` disables) |
| `-central-url`, `-central-every` | `ARMADA_CENTRAL_URL`, `ARMADA_CENTRAL_EVERY` | — (report to a central Armada server as a site), `5m` |
| | `ARMADA_CENTRAL_TOKEN` | (environment only) the site token from the central server |
| `-backup-dir` | `ARMADA_BACKUP_DIR` | — (automatic backups into this folder; ideally another disk) |
| `-backup-every`, `-backup-keep` | `ARMADA_BACKUP_EVERY` | `24h`, `14` (how often, and how many to keep in each place) |
| `-backup-encrypt-to` | `ARMADA_BACKUP_ENCRYPT_TO` | — (age recipients; required with `-backup-s3-url`); restore with `-backup-identity` |
| `-backup-s3-url`, `-backup-s3-region` | `ARMADA_BACKUP_S3_URL`, `ARMADA_BACKUP_S3_REGION` | — (also upload to S3-compatible storage: `https://host/bucket/prefix/`), `us-east-1` |
| | `ARMADA_BACKUP_S3_ACCESS_KEY`, `ARMADA_BACKUP_S3_SECRET_KEY` | (environment only) |

The data directory holds `armada.db` (SQLite), `artifacts/`, `signing.key`, `license.key`, `secrets.key` and
`admin-token`. **Back it up.** The simplest way is to let the server do it:

```bash
armada-server ... -backup-dir /mnt/backups/armada
```

```bash
age-keygen -o armada-backup.key     # keep this file off the server, somewhere safe
```

```bash
ARMADA_BACKUP_S3_ACCESS_KEY=... ARMADA_BACKUP_S3_SECRET_KEY=... armada-server ... \
  -backup-s3-url https://s3.eu-west-1.amazonaws.com/my-bucket/armada/ -backup-encrypt-to age1...
```

- **Encryption:** a backup holds the server's private keys.
  - `-backup-encrypt-to` (one or more [age](https://age-encryption.org) public keys, or a file of
    them) encrypts each backup before it's written: `armada-backup-….tar.gz.age`.
  - Uploads to S3 require it, and the S3 URL must be https (http only to localhost).
  - Folder backups can use it too.
  - To restore, give the private key:
    `armada-server -restore armada-backup-….tar.gz.age -backup-identity armada-backup.key`. The same
    flag works with `-verify-backup`, and `age -d` decrypts it too.

- **What it does:**
  - makes a backup every day (`-backup-every`);
  - keeps the newest 14 in each place (`-backup-keep`);
  - retries within the hour if one fails.
- **Where backups go:** a folder, S3-compatible storage (AWS S3, MinIO, Wasabi, Backblaze B2; give a
  path-style URL), or both.
- **Monitoring:**
  - the overview warns admins when backups are off, the last one failed, or none has succeeded for
    two periods;
  - **Back up now** retries;
  - `armadactl backup status` and `armadactl backup run` do the same from the command line.
- **The activity log** records each backup (`server.backup`) or failure (`server.backup_failed`).

You can also take one by hand, from anywhere with an admin token:

```bash
armadactl backup -o /backups/armada-$(date +%F).tar.gz
```

The backup is a consistent snapshot taken while the server runs. It contains the database, the signing
keys and every artifact. It holds private keys, so store it like a password.

- **Check a backup:** `armada-server -verify-backup FILE` restores it in a temporary directory and
  checks it, changing nothing. Run it on every nightly backup.
- **Restore:** stop the server, then run `armada-server -data-dir NEW_DIR -restore FILE`. It refuses
  a directory that isn't empty, checks the result, and removes it again if the check fails. Then
  start the server on `NEW_DIR`.
- **`signing.key`:** every agent remembers this key from enrollment, so losing it means every device
  rejects new releases until it's enrolled again. Keep an extra copy offline.

Trying it out on real devices? Start with the [pilot checklist](pilot.md).

See the [operations runbook](operations.md) for backups from cron, restoring with systemd or
Docker, upgrades, access and incidents.

**Monitoring the server.** `GET /metrics` serves Prometheus metrics: devices by status, check-ins,
request latency by route, engine passes, queues, database size, backups and certificate expiry. Give
Prometheus a `-metrics-token` (it reads only the metrics). Scrape config, the metric list and
suggested alert rules are in the [operations runbook](operations.md#prometheus).

**Upgrading.** Replace the binary and restart. On start, the server brings the database schema up to
date:
- It first copies the database next to itself as `armada.db.before-v<N>-<time>`. If anything goes
  wrong, stop the server, put that file back as `armada.db`, and run the previous version. Delete these
  copies once you're happy.
- Each schema change is applied in a transaction. A failed one leaves the database untouched at its
  previous version, and the server doesn't start.
- To see what an upgrade will do without changing anything, run
  `armada-server -data-dir ./data -migrate-status`.
- An older armada-server refuses to open a database a newer one has upgraded, instead of corrupting
  it. To go back to an older version, restore the `before-v…` copy.

Deployment options: [`deploy/armada-server.service`](../deploy/armada-server.service)
(systemd), [`Dockerfile`](../Dockerfile) (published releases: `ghcr.io/<owner>/armada-server:<version>`,
for linux/amd64 and arm64) and
[`deploy/docker-compose.yml`](../deploy/docker-compose.yml). In production, put the server
behind TLS, either with `-tls-cert`/`-tls-key` or a reverse proxy.

On Debian or Ubuntu, the `armada-server` package from a [release](development.md#releasing)
installs the server, `armadactl` and the systemd service. Set `ARMADA_PUBLIC_URL` and other
settings in `/etc/default/armada-server`, then `systemctl start armada-server`. The service runs as
a throwaway system user and can only write to `/var/lib/armada-server`: for `-backup-dir` elsewhere,
or TLS files only root can read, add `ReadWritePaths=` or `LoadCredential=` with
`systemctl edit armada-server`.

**The server's certificate.** If it expires, every device stops checking in at once, so Armada
watches it:

- **With `-tls-cert`/`-tls-key`:** the files are re-read when they change, so a renewal (certbot,
  acme.sh, your CA's tooling) needs no restart. `kill -HUP` reloads them at once. A half-finished
  renewal (new certificate, old key) is ignored until the pair matches; the current certificate
  stays in use meanwhile.
- **Behind a reverse proxy:** the server checks hourly the certificate its `-public-url` presents,
  which is what devices see (`-check-public-cert=false` turns this off).
- **Warnings:** from 21 days before expiry, the Overview page shows a warning to fleet-wide accounts
  and the server logs one daily. Add an alert rule with the condition
  **Server's own certificate expiring** (`server_cert_expiry`) to be notified. It also fires if the
  public URL's certificate isn't trusted by standard roots (an incomplete chain, for example).

## Rollout progression

A rollout stage advances on **evidence**, never on time alone. When its soak time
(`stage_duration_seconds`) is up, the engine checks these gates on the stage's devices; if any
fails, the deployment stays running at the same percentage with the reason
`blocked: <gate>: <detail>`, and a `deployment.blocked` event is logged once:

| Gate | Passes when | Strategy field (default) |
|---|---|---|
| `soak` | the stage has run for its soak time | `stage_duration_seconds` |
| `cohort` | at least one device in the stage can take the release (not excluded, not already on it) | — |
| `successes` | enough devices are **verified**: reported the new version and stayed in touch through the observation period | `min_successes` (1), `observe_seconds` (0) |
| `completion` | that share of the installable devices finished (succeeded, failed or rolled back) | `min_completion_percent` (off) |
| `unresolved` | no more than that share of the offered devices are still downloading, installing, rebooting, observing or unaccounted for | `max_unresolved_percent` (0: wait for every offered device) |
| `contact` | the devices that took the release can still be heard from: fewer than half of them are offline now | `max_offline_rate` (sets the limit, and pauses) |

The deployment **pauses** (as before for failures) when, after `min_samples` results:

- failures and rollbacks pass `max_failure_rate` (resume acknowledges the ones so far);
- rollbacks alone pass `max_rollback_rate` (off unless set, 0–1);
- devices that took the update and then went offline pass `max_offline_rate` (off unless set, 0–1; without it, the `contact` gate holds the stage back).

**Small fleets.** A stage's percentage is a slice of the hash space, so 5% of 12 devices is often
nobody. Each stage before the last is widened to hold at least `min_stage_devices` (default 1)
devices that are online and can take the release. A device let into a stage stays in it.

**Stage devices** are sorted, on the deployment page and in `armadactl deployments get`, into:
verified, observing, installing, rebooting (an A/B update activating), offered, waiting for a
check-in, offline, failed, rolled back, unknown (went quiet mid-update), already on the version and
can't take it (wrong platform, unregistered Android app, peripheral firmware for another model).

**Why devices failed.** The deployment page (and `armadactl deployments get`) groups failed and
rolled-back devices by reason: their messages with what differs per device (numbers, addresses,
URLs, IDs, hashes) taken out, so 300 `connection refused` failures read as one line. Each group
shows how many devices, one device's message as sent, the versions they updated from, their
OS/architecture and customers (by `-customer-label`), and the first devices. A reason that only
one architecture or one customer has usually points at the cause. The API returns at most 20
groups and 20 devices per group (`failures` in `GET /api/v1/deployments/{id}`). The device table
below it filters by status and shows the 200 most recently updated.

**Advancing by hand** (`advance`) skips the soak time, not the other gates: it fails with
`409` and the gates that are not met. An **admin** can override with a reason of at least 10
characters (`{"override": true, "reason": "..."}`, or `armadactl deployments advance <id>
--override --reason "..."`). The override is logged as `deployment.override` with who, the
failed gates and the reason. It never replaces the second-person approval.

## Rollout freezes and concurrency limits

**Freezes** stop rollouts from offering new updates. Installs already under way finish; deployments
keep their status, so lifting a freeze carries on where they were.

- **Every rollout** (no selector) is the emergency stop: no device is offered a new update, no stage
  advances (by the engine, or by hand: `advance` returns `409`), and no scheduled rollout starts.
  Every deployment page shows it.
- **Some devices** (a selector: labels such as `customer=acme` or `site=sg`, a channel, a group or
  device IDs) holds just those devices. Unlike a [maintenance window](alerts.md#maintenance), a freeze needs
  no end time and doesn't hold alerts.

Freeze from the **Deployments** page (**Freeze…**), with `armadactl freezes create --reason "..."
[--label site=sg] [--for 4h]`, or `POST /api/v1/freezes`. A reason is required and is shown on
every rollout. A freeze lasts until it is lifted (`armadactl freezes lift <id>`) or until its
`ends_at`. Operators can freeze and lift; both are logged (`rollouts.frozen`,
`rollouts.unfrozen`). Lifted and ended freezes are listed for 100 days.

**Concurrency limits** cap how many devices are updating at once:

| Limit | Set with | Counts |
|---|---|---|
| Fleet | `-max-concurrent-updates 50` | every running or paused rollout |
| Per label value | `-max-concurrent-updates-per site=2,customer=10` | devices sharing the value (2 per site); devices without the label aren't limited by it |
| Per rollout | strategy `max_concurrent` | that rollout's devices |

A device is "updating" from the moment it is offered an update until it reports how it ended
(succeeded, failed, rolled back), or until the server fails it after `-update-timeout`. An offer the
device hasn't started within 15 minutes stops holding a slot. A device over a limit simply isn't
offered the update yet; it gets it on a later check-in, once others finish. Checking the limits
and recording the offer happen as one step, so devices checking in at the same moment can't
exceed them. `GET /api/v1/freezes` (and `armadactl freezes list`) shows the limits and how many
devices are updating now; so do the metrics `armada_updates_in_flight`,
`armada_rollout_freezes_active` and `armada_rollout_fleet_frozen`.

## Deployment states

Every change of a deployment's status, by an operator or by the engine, follows one table
(`internal/rollout/statemachine.go`):

```
awaiting_approval ──approve──▶ running | scheduled
scheduled ──start time, resume──▶ running
running ⇄ paused            (pause, resume; the engine pauses on failures)
running | paused ──complete──▶ completed
anything not final ──abort──▶ aborted
```

`completed` and `aborted` are final: nothing moves a deployment out of them.

A deployment completes only when an operator says so, except one with
`"complete_when_finished": true` in its strategy. The engine completes such a deployment once its
last stage is running and every targeted device has finished (verified, failed or rolled back),
was already on the version, or can't take it. Restores use this
([lifecycle.md](lifecycle.md#snapshots-and-restoring-onto-a-replacement)), so their one-device
deployments don't stay running and keep claiming the package.

- **Concurrent changes can't undo each other.** A deployment carries a `revision` that every
  change increments; a write based on an older revision is refused. An operator's request that
  loses such a race is re-checked against the new state (and refused if it no longer applies); the
  engine drops its decision and decides again on the next tick. So an engine tick that read a
  deployment just before an admin aborted it can't save over the abort.
- **Operations are safe to repeat.** `pause` on a paused deployment, `resume` on a running one,
  `complete` on a completed one and `abort` on an aborted one return `200` with the deployment
  unchanged and log nothing, so a client can retry after a lost response. Operations that don't
  apply return `409` with the reason (`deployment is already aborted`).
- **Late device reports don't rewrite outcomes.** Progress (`downloading`, `installing`) never
  replaces a final status; `succeeded` and `rolled_back` are final; `failed` (which the server
  also sets when an update takes too long) can still become `succeeded` or `rolled_back`, since
  the device's own outcome is better evidence than the timeout. `retry` resets failed devices to
  start again.
- **An offer that will never be carried out ends as `cancelled`** ("no longer needed" in the
  dashboard): the rollout was aborted or completed, or a newer version was offered, before the
  device installed it. It counts neither as a success nor as a failure. If the rollout still wants
  the device later, it is offered again.
- **A bad connection fails nothing.** A device that loses its connection during a download keeps
  the part it has and goes on at a later check-in; the update stays `downloading` with the reason.
  It fails when the complete file is wrong twice, or after ten tries in a row that got no further.

## What survives a power cut

- **A change that was answered with success is on disk.** Every request that changes something
  waits for the disk before its answer goes out. If the disk refuses, the answer is an error that
  says the change was made but could be undone. Plain check-ins don't wait: a power cut can
  undo the last ones, and the next check-in replaces them. A check-in that hands out a new device
  key, or takes in readings that a device collected offline, does wait.
- **Keys are never quietly replaced.** If `signing.key`, `license.key` or `secrets.key` is missing
  from a data directory that has data made with it, the server refuses to start and names the file.
  Put it back from a backup. (A new key would leave devices refusing every release, or stored
  secrets unreadable.)
- **An interrupted restore is recognisable.** While `-restore` runs, the data directory holds a
  file `RESTORE-INCOMPLETE`. If the restore is cut short, the file stays, no server starts on the
  directory, and running the same command again starts over.
- **Unfinished uploads and backups** of a server that was killed are deleted at the next start.

## When the server itself was away

A device's silence says nothing about the device while the server wasn't listening: it was stopped,
its disk was full, its machine was suspended or its clock was changed. The server records when it
last could take check-ins, and after such a gap:

- devices that were fine before it are **`unknown`** ("not heard from since the server was away"),
  neither online nor offline, until they check in. They have the usual offline limit plus the time
  their agents may wait between tries (as long as the server was away, at most 5.5 minutes). After
  that they count as offline. Devices that were offline before stay offline.
- no offline or site outage alert fires for the unknown ones, rollouts neither pause nor change
  their cohort because of them, and updates and actions get the lost time on top of their timeouts.
- the gap isn't recorded as an outage of the devices, except for one that restarted meanwhile.
- the activity log gets `server.back` with the times and the reason, if it lasted a minute or more.

While the disk is full, everything that would change something is refused with `507` and the
reason. Agents keep their results and send them later.

---

[← Armada documentation](../README.md#documentation)
