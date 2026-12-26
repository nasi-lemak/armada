# Operations runbook

What to do day to day and when something goes wrong. Commands assume the server runs either from
the provided systemd unit ([`deploy/armada-server.service`](../deploy/armada-server.service), data
in `/var/lib/armada-server`) or with Docker Compose
([`deploy/docker-compose.yml`](../deploy/docker-compose.yml), data in the `armada-data` volume).
Adjust paths if yours differ.

## What lives where

The data directory holds everything the server needs:

| File | What it is | If lost |
|---|---|---|
| `armada.db` | The database: devices, releases, rollouts, users, history, alerts | Everything is gone except artifacts |
| `artifacts/` | Uploaded release files | Devices can't download those releases |
| `signing.key` | Signs releases; every agent remembers this key from enrollment and checks each release against it | **Every device rejects new releases** until it is enrolled again |
| `license.key` | Signs Android app licenses | Issued licenses stop verifying |
| `secrets.key` | Encrypts stored secrets (SSO client secret, channel credentials, TOTP seeds) | Those secrets must be entered again; two-factor must be set up again |
| `admin-token` | The generated admin token (if you didn't set one) | A new one is generated at start |

Backups contain all of these except `admin-token`. They hold private keys: treat a backup like a
password. `signing.key` is the one file you can't recover from: keep an extra copy of it offline
(it's 45 bytes), separate from the nightly backups.

## Checking the server is healthy

- **Readiness:** `GET /readyz` returns `503` with the problem while the server can't write to its
  database (a full or read-only disk). Alert on it. Don't restart the server because of it: that
  doesn't free the disk, and the server goes on by itself once it can write.
- **Liveness:** `GET /healthz` returns `ok`. Point your uptime monitor at it (through the same URL
  devices use, so TLS and the proxy are checked too).
- **Logs:**
  - systemd: `journalctl -u armada-server -f`;
  - Docker: `docker compose logs -f armada`.
  - Add `-json-logs` for structured logs.
- **Dashboard:** the **Overview** page shows devices online and health problems. A red banner
  appears there if the server's own TLS certificate is near expiry.
- **Setup check:** the **Setup check** page (admins), or `armadactl doctor`, checks the settings
  a production server needs and says how to fix what's missing:

  | Check | Fix now when | Fix soon when |
  |---|---|---|
  | Admin token | | the shared token still works |
  | Two-factor sign-in | | password users have no authenticator or passkey (unless `-require-2fa`) |
  | HTTPS | `-public-url` is plain HTTP (not localhost), or the certificate is untrusted or expired | the certificate expires within 21 days |
  | Backups | off, or the last one failed or is overdue | none has finished yet, or they only go to one folder |
  | Alert rules | none of the recommended conditions is covered | some aren't: a fleet-wide, enabled rule that notifies a channel |
  | Notification channels | there are none | a delivery failed in the last day |
  | Activity log | its hash chain is broken | |
  | Agent versions | | devices run an older agent than the newest in use (or than the server) |
  | Silent devices | | active devices haven't checked in for a week |
  | Disk space | under 1 GiB or 2% free | under 5 GiB or 5% free |

  The recommended rules are `device_offline`, `health`, `update_failed`, `deployment_paused`,
  `cert_expiry` and `config`, plus `server_cert_expiry` when the server can see its certificate.
  The API is `GET /api/v1/setup-check`.
- **Alerts worth having** (Monitoring → Alert rules), each notifying your on-call channel:
  - `server_cert_expiry`: the server's certificate. If it lapses, every device stops checking in.
  - `deployment_paused`: a rollout stopped itself because updates were failing.
  - `device_offline` and `health`: for devices.
  - `cert_expiry`: certificates on devices.

### Prometheus

`GET /metrics` serves metrics in the Prometheus text format. Prometheus reads it with
`-metrics-token` (or `ARMADA_METRICS_TOKEN`, at least 20 characters) as a bearer token. That token
reads metrics and nothing else. Anyone signed in with fleet-wide viewer access can read them too;
client accounts can't.

```yaml
scrape_configs:
  - job_name: armada
    scheme: https
    authorization: { credentials_file: /etc/prometheus/armada-metrics-token }
    static_configs: [{ targets: [fleet.example.com] }]
```

| Metric | What it is |
|---|---|
| `armada_devices{status,lifecycle}` | Devices online/offline, by lifecycle (active, spare, repair, retired) |
| `armada_devices_health{health}` | Devices by their worst health check |
| `armada_alerts_firing{severity}` | Alerts firing now |
| `armada_deployments{status}` | Rollouts by status |
| `armada_heartbeats_total`, `armada_enrollments_total` | Check-ins and enrollments accepted |
| `armada_push_connections` | Agents holding a connection open for instant actions |
| `armada_http_requests_total{method,route,code}` | Requests, by route pattern (`/api/v1/devices/{id}`, never an ID) |
| `armada_http_request_duration_seconds{method,route}` | Response time histogram (agent long polls left out) |
| `armada_engine_tick_duration_seconds`, `armada_engine_last_tick_time_seconds`, `armada_engine_tick_errors_total` | The rollout and alert engine |
| `armada_notification_queue_length`, `armada_notification_oldest_pending_seconds` | Alert notifications waiting to be sent or retried, and how long the oldest has waited |
| `armada_notification_dead_letters`, `armada_notification_attempts_total{result}` | Alert notifications given up on (kept 30 days), and send attempts by result (`delivered`, `retry`, `dead`) |
| `armada_rollout_fleet_frozen`, `armada_rollout_freezes_active` | Whether every rollout is frozen, and how many freezes are in force |
| `armada_updates_in_flight` | Devices updating now, as the [concurrency limits](server.md#rollout-freezes-and-concurrency-limits) count them |
| `armada_webhook_queue_length`, `armada_webhook_oldest_pending_seconds` | Event webhook deliveries waiting to be sent or retried, and how long the oldest has waited |
| `armada_webhook_dead_letters`, `armada_webhook_attempts_total{result}` | Event webhook deliveries given up on (kept 30 days), and send attempts by result |
| `armada_database_size_bytes` | The database with its write-ahead log |
| `armada_backup_enabled`, `armada_backup_last_success_time_seconds`, `armada_backup_last_failed` | Automatic backups |
| `armada_tls_cert_expiry_time_seconds` | The `-tls-cert` certificate's expiry |
| `armada_site_last_report_time_seconds{site}` | When each site last reported (central server) |
| `armada_build_info{version}`, `go_*` | Version and Go runtime |

Suggested alert rules:

```yaml
groups:
  - name: armada
    rules:
      - alert: ArmadaDown
        expr: up{job="armada"} == 0
        for: 5m
      - alert: ArmadaEngineStuck # rollouts and alerts stop being evaluated
        expr: time() - armada_engine_last_tick_time_seconds > 600
      - alert: ArmadaBackupOverdue
        expr: armada_backup_enabled == 1 and (armada_backup_last_failed == 1 or time() - armada_backup_last_success_time_seconds > 2 * 86400)
      - alert: ArmadaNotificationsStuck # a channel keeps failing: alerts aren't reaching people
        expr: armada_notification_oldest_pending_seconds > 900
      - alert: ArmadaCheckinsStopped # devices exist but none are checking in
        expr: sum(armada_devices{lifecycle="active"}) > 0 and rate(armada_heartbeats_total[15m]) == 0
        for: 15m
      - alert: ArmadaSlowAPI
        expr: histogram_quantile(0.99, sum by (le) (rate(armada_http_request_duration_seconds_bucket{route!~"/api/v1/(backup|events)"}[10m]))) > 2
        for: 15m
      - alert: ArmadaTLSCertExpiring
        expr: armada_tls_cert_expiry_time_seconds - time() < 14 * 86400
      - alert: ArmadaActivityLogChanged # events were edited or removed outside Armada
        expr: armada_activity_log_intact == 0
      - alert: ArmadaAuditCopyFailing # checkpoints or events aren't reaching their copy elsewhere
        expr: armada_activity_log_checkpoint_export_ok == 0 or armada_syslog_forward_ok == 0
        for: 30m
```

## Backups

Take one nightly, keep several, keep a copy off the server, and **check that each one restores**.

**Automatic backups:**
- **Setting them up:** start the server with `-backup-dir` (another disk) and/or `-backup-s3-url`
  (off the machine). It makes one every `-backup-every` and keeps `-backup-keep` in each place.
- **When something is wrong:** the overview warns, and `armadactl backup status` exits non-zero. Put
  that in your monitoring.
- **Checking they restore:** still do this, e.g. weekly: `armada-server -verify-backup` on the
  newest file in the folder, or on one fetched from the bucket.

Or take them from cron on another machine:

```bash
#!/bin/sh
# /etc/cron.daily/armada-backup
set -e
export ARMADA_SERVER=https://fleet.example.com
export ARMADA_TOKEN=ut_...            # a personal API token of an admin user
f=/backups/armada-$(date +%F).tar.gz   # .tar.gz.age with -backup-encrypt-to
armadactl backup -o "$f"
armada-server -verify-backup "$f"     # restores it in a temporary directory and checks it
                                      # (add -backup-identity KEYFILE if it's encrypted)
find /backups -name 'armada-*.tar.gz' -mtime +30 -delete
```

- **What `-verify-backup` checks:** that the archive is complete, the keys read, and the database
  passes SQLite's integrity check and opens with this version. It also checks every release has its
  artifact.
- **What it prints:** devices, releases, users, and a fingerprint of the signing key. That
  fingerprint should stay the same from one night to the next.
- **When it fails:** it exits non-zero, so cron mails you.
- **Encryption:** with `-backup-encrypt-to`, the server encrypts downloads too, not only automatic
  backups. `armadactl backup` then writes `….tar.gz.age`; check it with
  `armada-server -verify-backup FILE -backup-identity KEYFILE`. Keep the identity off the server, so
  that whoever can take a backup still can't read the keys in it. Without `-backup-encrypt-to`, pipe
  the download through `age` or `gpg`: `armadactl backup -o -` writes to stdout, and
  `armada-server -verify-backup -` reads from stdin.
- **Who can download one:** admins only. From the dashboard, a session must have signed in or
  confirmed within `-step-up-window` (a backup holds the server's keys). Each download is in the
  activity log.

## Restoring

Devices keep their own keys, so a restored server is recognised as soon as it's reachable at the same
address. Nothing needs doing on the devices.

1. **Stop the server.** Keep the old data directory: move it aside, don't delete it.
2. **Restore the newest good backup** into an empty directory. `-restore` refuses a directory that
   isn't empty, checks the result like `-verify-backup`, and removes what it wrote if the check fails.
3. **Start the server** and check it (see below).

systemd (the unit uses `DynamicUser`, so the real directory is under `/var/lib/private`; systemd fixes
file ownership on start):

```bash
systemctl stop armada-server
mv /var/lib/private/armada-server /var/lib/private/armada-server.old
armada-server -data-dir /var/lib/private/armada-server -restore /backups/armada-2026-11-13.tar.gz
systemctl start armada-server
```

Docker Compose (restores into a fresh volume; the old one is kept under another name):

```bash
docker compose down
docker volume create armada-data-old && docker run --rm -v deploy_armada-data:/from -v armada-data-old:/to alpine cp -a /from/. /to/
docker volume rm deploy_armada-data
docker compose run --rm -v /backups/armada-2026-11-13.tar.gz:/backup.tar.gz:ro armada -restore /backup.tar.gz
docker compose up -d
```

(The volume's name is `<project>_armada-data`: check it with `docker volume ls`.)

**After restoring:**
- **Admin token:** sign in with your users. The admin token is whatever you set, or a newly generated
  one in `admin-token`.
- **Check the dashboard:** the device count matches, devices come online within a few heartbeats,
  and **Releases** lists your releases.
- **Anything after the backup is lost:** devices enrolled since the backup must be enrolled again,
  and releases uploaded since must be uploaded again. Devices check in and report their current
  versions, so the dashboard catches up by itself.
- **The activity log's copies elsewhere show the gap:** checkpoints signed after the backup are in
  the `-audit-checkpoint-dir` file and any `armadactl audit checkpoints --save` copy, but not on the
  restored server. The server stops appending to that file and the setup check says so; `--save`
  refuses too. That's the record of what was lost: keep both files, note the restore, and move them
  aside so new ones start. `armadactl audit verify --checkpoints OLD-FILE` reports the lost events.

**If `signing.key` is lost** (no backup could be restored): the server makes a new key, and every
device rejects releases signed with it, because each agent remembers the key it saw at enrollment.
That's deliberate: it's what stops a stolen server or a man in the middle from pushing software. The
devices must be enrolled again: on Linux, stop the agent, delete its `state_dir`, and start it with an
enrollment token; Android devices need provisioning again. This is why `signing.key` deserves an
offline copy.

## Upgrading

1. **Back up**, and verify the backup (above).
2. **Preview the database changes:** `armada-server -data-dir … -migrate-status` shows what will
   change, without changing anything.
3. **Replace the binary** (or `docker compose pull && docker compose up -d`) and restart.
   - **Automatic backup:** before changing the database schema, the server copies it to
     `armada.db.before-v<N>-<time>`.
   - **Failed upgrade:** if an upgrade step fails, nothing changes and the server doesn't start.
4. **Going back:** stop, restore the `before-v…` copy as `armada.db` (or restore the backup), and
   start the older binary. An older server refuses a database a newer one upgraded; it never
   corrupts it.

## Certificates

- **The server's certificate.**
  - **With `-tls-cert`/`-tls-key`:** renew it as usual (certbot, acme.sh). The server picks up the
    new files by itself within a minute; `systemctl kill -s HUP armada-server` makes it immediate.
    The log says `TLS certificate reloaded`.
  - **Behind a proxy:** renew it on the proxy. Armada only watches it.
- **Certificates on devices:** see [Certificates on devices](certificates.md). With a renewal policy,
  the only manual step is getting the client to sign the CSRs. If they're slow, the Certificates
  page shows what's waiting and since when, and the policy keeps reminding them.

## Release signing keys

Set up [release trust](security.md#release-trust) so the server alone can't make devices install
something. Do the key steps on a machine that isn't the server, ideally one kept offline; the
commands that sign only send signed documents to the server.

**Once:**

1. Make root keys, for example three, each kept by a different person or on a separate USB stick:
   `armadactl trust keygen --out root1.key` (and `root2.key`, `root3.key`).
2. Set the root, needing two of the three to sign:
   `armadactl trust init --root-key root1.key --root-key root2.key --root-key root3.key --threshold 2`.
   It prints the root's hash. Put it in the agent config you install with as `release_root`, so new
   devices don't simply trust the server's first answer. Android setup QR codes made from now on pin
   it by themselves.
3. Say which keys may sign releases:
   - Dashboard uploads keep working if you delegate the server's key:
     `armadactl trust delegate --root-key root1.key --root-key root2.key --server`. Limit it to some
     packages with `--server-packages myapp,config`.
   - For the strictest setup, delegate only an offline release key (`armadactl trust keygen --out
     release.key`, then `--key ci=release.key`) and upload with `armadactl releases upload
     --signing-key release.key`. A build machine can sign with `armadactl trust sign` and hand the
     manifest to whoever uploads (`--manifest`).
4. `armadactl trust` (or **Releases** in the dashboard) shows the result. The setup check fails if
   delegations are missing or expired.
5. Make installers that don't trust the server: `armadactl installer --release-root sha256:… -o
   install.sh` (and `--windows -o install.ps1`). Make new ones when you release a new agent; older
   ones keep installing the version they pin, which then updates itself.

**Every few months:** delegations expire (180 days by default; the setup check warns 14 days
before). Renew with the same keys: `armadactl trust delegate --root-key root1.key --root-key
root2.key --renew`. Devices refuse updates once they expire.

**Fixing a security bug:** upload the fixed release with `--security-version` one higher than the
last. Devices that install it refuse older releases of that package from then on.

**A release key is lost or leaked:** run `trust delegate` again without it. The new list replaces
the old one, and devices refuse the old list once they have seen the new one.

**A root key is lost or leaked:** rotate while you still have enough root keys:
`armadactl trust rotate-root --root-key root1.key --root-key root2.key --new-root-key new1.key
--new-root-key new2.key --new-root-key new3.key --threshold 2`. The delegations are signed again with
the new root. Devices follow the rotation at their next update. Update `release_root` in the config
you install new devices with.

**Too many root keys are lost to rotate:** there is no way back from the server. On each device,
remove `trust.json` from the state directory and set `release_root` to the new root's hash. Android
devices have no such way in: wipe them and set them up again with a new QR code.

## Access

- **Rotate the generated admin token:** restart once with `-rotate-admin-token`. The old token stops
  working at once.
- **In production:** sign in with users (SSO, passkeys or two-factor) and run with
  `-disable-admin-token`. If the identity provider is down, remove the flag and restart to get the
  break-glass token back.
- **Someone leaves:** disable them on the Users page (or in your identity provider, if SCIM is set
  up). Their sessions and personal tokens stop working immediately.
- **Locked out of every admin account:** stop the server, start it without `-disable-admin-token`,
  and read `admin-token` from the data directory.

## Incidents

**The server is down.**
- **Devices keep running** what they have, and retry until it's back.
- **What pauses:** update offers and actions, until the server is back. Rollouts resume where they
  stopped.
- **What to do:** check the logs, disk space (`df` on the data directory), and the certificate.
  Then restore if the data is damaged.

**A device misbehaves and you need help from someone else** (your team, the app's vendor):
download its **support bundle** (device page → Support bundle, or `armadactl devices bundle <id>`).
A connected device is asked for its agent log first. The zip has `README.txt` listing what's in it.
Passwords, tokens and private keys that can be recognised
are replaced with `[removed]`. Logs and command output can hold others, or other confidential details:
read it before you send it outside your organization. On the device
itself, `sudo armada-agent doctor` checks its setup.

**A bad release is going out.**
- **Pause** the rollout (Deployments → Pause, or `armadactl deployments pause <id>`). Devices that
  haven't updated won't.
- **Abort** it to stop it for good.
- **Roll back** devices that already updated: **Go back to …** on the rollout's page fills in a new
  rollout of the version they came from, to those devices only. Pause or abort the bad one first.
  From the command line: a new rollout of the previous release with `--allow-downgrade`.
- **Already happening automatically:** rollouts pause themselves when the failure rate passes the
  limit, and each device rolls back if its health check fails.

**A device is lost or stolen.**
- **Android:** Wipe it (device page → Wipe device, typed confirmation), revoke its app licenses, then
  retire it.
- **Other devices:** retire it. Its key stops working at once.

**A client contract ends.**
- **Their devices:** select them (Devices → filter by `customer=…` → select all) and use bulk
  **Retire** if the hardware is gone, or **Mark as spare** if it comes back to you.
- **Their access:** disable their users or groups, and delete their alert rules, channels, report
  schedules and renewal policies.

**Many devices offline at once.**
- **Check the server first:** the TLS certificate, the proxy, DNS, and that `/healthz` is reachable
  from outside.
- **One site only:** if just one client or location is affected, it's their network, not the server.
  Maintenance windows stop the alerts while it's being fixed.

## Sites without internet access

See [Cloud, on-prem and offline sites](sites.md). For an
on-prem server, the routine differs in a few ways:

- **Android revocation list:** refresh `-attestation-status-file` monthly. Download
  `https://android.googleapis.com/attestation/status` on a connected machine and copy it over the
  file. The server reloads it by itself.
- **Releases:** upload them from a machine on the same network (`armadactl releases upload`).
- **The server's TLS certificate:** if it comes from an internal CA, every agent needs that CA in
  `ca_cert`. Renew the server's certificate before it expires; the overview warns 21 days ahead.
- **Proxied sites:**
  - when devices reach a cloud server through a proxy, a proxy outage looks like a network
    disconnection on every device at once;
  - the *Disconnections* card shows this as many devices dropping out at the same time;
  - the agents' errors name the proxy.

## Capacity

One server with SQLite handles **10,000 devices** at the default 30-second heartbeat with room to
spare, and 25,000 without errors but with slow tails. See [scaling.md](scaling.md) for what to
change beyond that.

After an outage the whole fleet comes back at once: [measured too](reliability.md#a-whole-fleet-reconnecting).

**Measured** with `tools/loadtest` ([development.md](development.md#load-test)): a real
`armada-server` with simulated devices sending realistic check-ins (health checks, metrics,
packages), each holding a push long-poll, a staged rollout to every device, and an operator
reading the dashboard. Three minutes per size, on a 4-vCPU Intel Xeon at 2.1 GHz with 16 GB of
RAM and a local SSD, with the load generator **on the same machine** (it used a fifth to a third
of a core), so these numbers are on the pessimistic side.

| Devices | Push | Heartbeats/s | Heartbeat p50 / p99 (max) | Errors | Device list p99 | Server CPU | Peak RSS | Database |
|---|---|---|---|---|---|---|---|---|
| 1,000 | yes | 33 | 1.4 / 3.9 ms (161 ms) | 0 | 24 ms | 9% | 118 MB | 6.7 MB |
| 5,000 | yes | 166 | 1.2 / 11 ms (680 ms) | 0 | 130 ms | 35% | 402 MB | 15 MB |
| 8,000 | yes | 266 | 1.0 / 14 ms (1.1 s) | 0 | 293 ms | 46% | 736 MB | 22 MB |
| 10,000 | no | 333 | 1.1 / 15 ms (392 ms) | 0 | 343 ms | 49% | 409 MB | 26 MB |
| 25,000 | no | 833 | 1.5 / 1,392 ms (2.7 s) | 0 | 648 ms | 111% | 1.4 GB | 58 MB |

CPU is of one core (100% = one core busy). "Device list" is the dashboard's full device list. In
three minutes a rollout reaches its first stages only: stages advance on evidence and soak time,
not load.

- **Up to 10,000 devices:** check-ins answer in a millisecond or two, and 99% within 15 ms.
- **25,000 devices** (the row above is from before the P6 changes below): 99% of check-ins now
  answer within 21–626 ms, with no errors. Check-ins still queue for the database's one writer, so
  the slowest 1% varies from run to run; devices retry, and a 30-second heartbeat has room for
  that. [scaling.md](scaling.md) says what comes next.

**25,000 devices before and after P6** (same machine, the build before and after, alternating, three
two-minute runs each, no push, a rollout to every device; ranges are over the three runs):

| | Before | After |
|---|---|---|
| Heartbeat p50 | 1.4–1.9 ms | 0.9–1.0 ms |
| Heartbeat p95 | 18–558 ms | 6–12 ms |
| Heartbeat p99 | 655–2,615 ms | 21–626 ms |
| Heartbeat max | 1.5–5.0 s | 0.3–1.7 s |
| Update report p99 | 104–747 ms | 9–11 ms |
| Dashboard device list p99 | 623–1,153 ms | 578–709 ms |
| Server CPU | 103–119% | 88–99% |
| Peak RSS | 0.9–2.4 GB | 411–447 MB |
| Database (with its WAL) | 58 MB | 70 MB |

What changed: device keys are checked in memory; reads run on 4 read-only connections beside the
writer; a check-in writes its device row and health together and takes the writer for fewer steps;
and a rollout stage that has just started is sized once instead of by every check-in arriving
meanwhile (at 25,000 devices that was hundreds at once, each copying every device: the multi-second
stalls and the 2.4 GB). The database is larger by the WAL left from enrollment, which the read
connections keep SQLite from reusing at once; it is capped back to 16 MB when reused.
- **Push connections** each hold a socket: the server needs an open-file limit well above the
  number of devices. `deploy/armada-server.service` and `deploy/docker-compose.yml` set 65,536;
  set it yourself elsewhere (`docker run --ulimit nofile=65536`). The test machine's limit
  (20,000, shared with the load generator's sockets) capped push runs at 8,000 devices.
- **Memory** grows with push connections (roughly 50 KB each, measured) and with the device list (a few KB
  per device).
- **Fleet-wide pages cost the most.** Each open dashboard tab refreshes its page every 10 seconds.
  *Upkeep* refreshes once a minute. With many people watching a large fleet, give the
  server a couple of cores. Run the load test on your own hardware to see where you stand, and
  watch `armada_http_request_duration_seconds` in [Prometheus](#prometheus).
- **What the measurements changed:**
  - Push long-polls used to end within the same second for every device, so a fleet that
    connected together (after a restart) reconnected together every 50 seconds. Holds now vary
    by up to a quarter.
  - The in-memory device list was locked while a check-in waited for the database; now it is
    locked only to install the change.
  - SQLite parsed every query's SQL each time, a fifth of the CPU and all of it while holding the
    database. Statements are now prepared once per connection.
  - At 8,000 devices with push, these took check-in p99 from 551 ms to 14 ms and the dashboard
    summary's p99 from 2.2 s to under 1 s.
- **Disk growth comes from:**
  - artifacts (delete old releases you no longer deploy);
  - history (`-history-retention`, 90 days by default);
  - the activity log (`-event-retention`, 30 days by default; `8760h` keeps a year for audits).

### Diagnosing slowness

Start the server with `-debug-listen 127.0.0.1:6060` and reach it through an SSH tunnel. It serves
Go's profiler, without authentication, so it refuses any address but a loopback one. It also
records where requests wait on locks. Then, from your machine:

```bash
ssh -L 6060:127.0.0.1:6060 fleet.example.com
```

```bash
go tool pprof -top http://127.0.0.1:6060/debug/pprof/profile?seconds=30
```

```bash
go tool pprof -top http://127.0.0.1:6060/debug/pprof/block
```

`profile` shows where CPU time goes; `block` and `mutex` show what requests wait for. Attach the
files (`curl -o cpu.pprof …`) to a bug report. Turn it off again when you're done.
