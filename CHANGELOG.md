# Changelog

Notable changes, newest first.

**Proposed versioning policy** (awaiting the owner's decision, as it is a promise to users):
semantic versioning; a minor release may add API fields, flags and database migrations (applied
automatically on start, never removed); a major release may remove something deprecated for at
least one minor release; agents may lag the server by any number of minor releases. What the code
does today matches it: migrations only append, and the server keeps working with older agents.

## Unreleased

**Licence:** Armada is now under the AGPL 3.0. `pkg/license`, `android/client` and `examples`, made to
be built into other software, are under Apache 2.0. See [Licence](README.md#licence).

The hardening programme in [docs/improvement-backlog.md](docs/improvement-backlog.md). Every item
lists its tests; [docs/implementation-progress.md](docs/implementation-progress.md) records what was
verified and how.

### Operator experience
- The overview and Monitoring list incidents, not single alerts: devices, customers, when it
  started, who is on it, what to do. Monitoring has tabs with their own addresses.
- Alert rules, channels, monitors and self-healing rules can be edited in the dashboard.
- The device list groups by customer, project, site or platform, with chosen columns, compact rows
  and saved views; it stays quick with thousands of devices and is readable on a phone.
- A rollout names its devices, failed ones first, and lists those it is still waiting for.
- Every incident has a page: whether it is over, what its devices have in common, what changed in the
  day before, and notes, internal or shared with the customer.
- Devices say when Armada has them updating or restarting. If nearly the whole fleet goes silent at
  once, the overview points at the server's own network first.
- **A page says when it is no longer up to date**: if the server can't be reached, what is on the
  screen stays, with the time it is from, and it catches up by itself. A page that didn't load says
  so and offers to try again; a link to something that is gone says that.
- `armadactl incidents KEY` shows one incident; `--note` adds to its notes.
- Webhooks and certificate renewal policies can be edited; seldom-used forms are folded away.
- Customer accounts no longer see choices, links and advice that aren't for them.
- `tools/demofleet` fills a test server with a realistic fleet.
- Activity messages about updates read "rolled back" instead of "→ rolled_back" (the event types are
  unchanged).

### Privacy fixes
- **A rollout's "update failed" alert named other customers' devices** to the customer whose device
  failed first, and wasn't shown to the others. Each customer now sees its own failed devices only.
- Support bundles have recognisable passwords, tokens and private keys removed.

### Deployment safety and recovery
- A rollout started from the dashboard is reviewed first: which devices and customers get it, how
  soon, and what stands in the way (this version failed there before, no room, frozen, critical
  health problem, everyone at once). It is refused if other devices match by the time it starts
  (`expect` in the API). `armadactl … --dry-run` shows the same.
- Devices are chosen by name, or on the device list; new rollouts from the dashboard watch each
  device for 5 minutes before counting it as good.
- **A configuration template that couldn't be filled in removed the files a device already had.** The
  device now keeps them and reports the error, and a field that doesn't exist can't be saved.
- A change no longer fails at once with "database is locked" when another program writes to the same
  database in between; it waits its turn, up to five seconds.
- **Windows: an agent update could get stuck when a virus scanner or backup had a file open** at the
  wrong moment. Replacing a file is now tried for two seconds, here and on a Windows server. If an
  update can't be recorded at all (a full disk), it isn't started and is reported as rolled back.
- A configuration change can be tried on a few devices first. It goes on to the others only when
  those applied it and stayed well, and stops when one fails or goes silent.
- Configuration changes are reviewed before they are saved: which devices get, change or lose it,
  and where another profile wins (`config apply --dry-run` too). Scheduled actions show how many
  devices match while they are written; **Update these** on the overview opens a filled-in rollout.
- **Go back to …** on a rollout puts its devices on the version they came from, step by step.
- Rollout stages advance on evidence (verified installs, completion, failure, rollback and offline
  limits), not soak time alone; deployments follow an explicit state machine; freezes and
  per-rollout concurrency limits.
- Agent state is written transactionally; install success is durable before it is reported.
- Remote actions have leases, acknowledgements, expiry and an agent journal: a lost response is
  redelivered and runs once.
- Alert notifications and event webhooks go through a durable outbox with backoff and dead letters.
- Bad networks and crashes: a lost enrolment answer no longer spends the token and locks the device
  out; error and sign-in pages from proxies are never taken for the server's answer; an interrupted
  download resumes instead of failing the update; offers that a newer rollout replaced end as
  `cancelled` instead of staying `pending`. **New update status:** `cancelled`.
- Power cuts: the server confirms a change only once it is on disk, refuses to start without a key
  its data depends on (it used to make a new one), and recognises an interrupted restore. Agents
  flush what was installed before they report success.
- The server knows when it was away itself (stopped, disk full, clock changed). Devices then read
  `unknown` until they had time to reconnect, instead of the whole fleet going offline with an alert
  each. **New device status:** `unknown`.
- Full and read-only disks are named as such: `507` with the reason, `GET /readyz`, an item on the
  overview; on devices a new `agent-storage` health check, and downloads that can't fit don't start.
- Agents spread out their retries, so a fleet doesn't come back all at once.
- Bulk operations are on record before their first change, finish when the browser leaves, list
  failed devices apart from skipped ones, read `interrupted` after a server crash, and can be sent
  again with the same `request_id`. A scheduled action interrupted by a crash no longer runs twice.
- A device's wrong clock is a health check (`clock`); its reports are corrected and its maintenance
  windows go by the server's time.
- **Changed:** a rollout stage doesn't advance while half or more of the devices that took the
  release are offline (gate `contact`; `max_offline_rate` sets another limit).
- Two people editing the same rule, profile, schedule, plan or group: the second to save is told
  (`409`) instead of overwriting. API clients opt in with the header `Armada-Updated-At`.
- Agents append to their backlog file instead of rewriting it, which spares flash storage.
- A second server on the same data directory refuses to start.
- A test fleet of real server and agent processes is killed at random behind a faulty network, in
  every CI run and weekly with new seeds.
- Agent self-updates run under a supervisor with A/B slots that rolls back a release that crashes,
  hangs or can't reach the server. (Fixed: with no `state_dir` in the config, the new version was
  never tried. The installers always write one.)

### Security
- Release trust: offline root keys with a threshold, delegated release keys, signed manifests and
  anti-rollback checked on devices; pinned installers.
- Signed offline bundles (`armadactl bundle export|verify|import`) carry releases and release
  trust to air-gapped sites, checked against the root the site trusts before anything is imported.
- Dashboard sessions are `HttpOnly` cookies with CSRF tokens; step-up confirmation for wipes,
  commands, large bulk operations, tokens, users and other sensitive changes; granular permissions
  on grants.
- Customer isolation tested route by route; the customer label changes only by an audited transfer.
- Copied device keys are detected (numbered check-ins, hardware changes) and can be blocked.
- Devices can be bound to a key in their hardware, so a copied device key is refused: a TPM 2.0 on
  Linux and Windows (`hardware_key`), the Keystore on Android (automatic). An administrator unbinds a
  device whose board was replaced; `-device-hardware-keys required` turns the others away.
- The activity log gets hourly signed checkpoints, copies off the server, `armadactl audit verify`
  and syslog forwarding.
- Every request body is bounded; no HTTP client follows a redirect off TLS; the agent refuses links
  where it writes managed files (fixes a local privilege escalation through a planted link).
- A hardened systemd profile for the agent (`ARMADA_AGENT_PROFILE=hardened`); `armada-agent doctor`
  reports what its sandbox blocks.
- On Linux the agent can run as an ordinary user (`run_as`, or `ARMADA_AGENT_USER` when installing).
  Its supervisor stays root, does the jobs that need it, and verifies every release itself.
- `-profile production` refuses to start with unsafe settings.
- Releases carry an SPDX SBOM and signed build provenance for every file and the Docker image.
- `go-jose` updated to 4.1.6 (GO-2026-6810, GO-2026-6812, GO-2026-6813, reachable through single
  sign-on).

### Operations
- The Platforms tests (installs on real Windows, macOS and Linux machines, Android emulators) run for
  every code change on `main` and weekly, not only by hand.
- Planned servicing: service plans say which devices need what work and how often, with a checklist
  and instructions. The Servicing page, alerts (`service_due`), reports and `armadactl service`
  show what is due and overdue; each device keeps a history of what was done, by whom and what was
  found. Purchase and warranty dates in the inventory. See [docs/servicing.md](docs/servicing.md).
- Structured deployments: a package's `deploy` block unpacks each release into its own folder,
  switches a `current` link, restarts the service, checks it (service, HTTP, TCP) and switches
  back on failure, with no install or rollback scripts. Unsafe archive entries are refused.
- Configuration as a file: `armadactl plan`, `apply` and `export` manage alert rules, channels,
  device groups, configuration profiles, monitors, certificate policies, self-healing rules,
  scheduled actions, event webhooks and site caches from a JSON file, matched by name, with
  references by name and secrets from `${VAR}`. `plan --detailed-exitcode` exits 2 when the server
  has drifted from the file; `--prune` deletes what a managed section leaves out.
- Predicted failures: forecasts of disks filling, memory running out, storage wearing out and
  temperatures rising, from the health history (robust trend fits that ignore spikes and restart
  after a cleanup). On the overview and device page, in What needs attention, as a `forecast` alert
  condition and in `armadactl forecasts`.
- Site caches: an agent with `artifact_cache` keeps release files for the devices at its site, so
  each file crosses the site's link once. Devices check each file against the release and fall back
  to the server; they send the cache no credentials, and the cache only gets files offered to
  devices it serves (`armadactl caches`, a Site caches card on the Releases page).
- Error messages in the dashboard (red toasts) are readable in dark mode (contrast was 2.8:1).
- Device snapshots and restore: replacing a device saves a snapshot of the old one (exact package
  versions, managed certificates' names, location, configuration and OS packages). A restore
  brings the replacement to the same versions through a one-device deployment, renews the
  certificates for the same names and copies the location, after showing the plan
  (`armadactl devices replace … --restore`, `devices snapshot`, `devices restore`, a Snapshots card
  on the device page). Deployments can complete themselves (`complete_when_finished`).
- Vulnerability records are stored per package and looked up per device report, so the server no
  longer holds them in memory (4.2 GB for the full osv.dev exports before, 2 MB now). AlmaLinux
  advisories get the rating from their title. A weekly workflow imports the full exports and checks
  real AlmaLinux, Alpine, Debian, Rocky Linux and Ubuntu images.
- "What needs attention": one prioritised list of what is broken or waiting, with the customers it
  touches and the next step, on the overview, at `GET /api/v1/attention` and in
  `armadactl attention`.
- A rollout's failures are grouped by reason, with the versions, platforms and customers in each
  group.
- Incidents: a site outage pages once, with its devices' offline alerts grouped under it; firing
  alerts that are one problem are shown and acknowledged together (`GET /api/v1/incidents`,
  `POST /api/v1/alerts/ack`, `armadactl incidents`).
- The Android agent acknowledges and journals remote actions, so each runs once.
- A device's page starts with what needs doing on it, most urgent first, each with its next step.
- Windows installers as packages: `"installer": "msi"` or `"exe"` instead of an install script.
  Exit codes 3010/1641 count as installed-needs-restart, and msiexec failures are explained.
  `success_exit_codes` and `restart_exit_codes` work for any package.
- Windows agents check BitLocker, Microsoft Defender, the System event log (disk and file system
  errors, unexpected shutdowns, blue screens, hardware errors) and certificates in
  `LocalMachine\My`.
- Faster under load: check-in p99 at 8,000 devices fell from 551 ms to 14 ms. Push holds vary so
  devices don't reconnect in lockstep, the device list isn't locked during database writes, and
  SQL statements are prepared once.
- `-debug-listen` serves Go's profiler on a loopback address.
- Remote support tunnels: `armadactl tunnel DEVICE --to 127.0.0.1:22 --reason R` reaches SSH, RDP
  or a local web UI on a device through the server, with nothing listening on the device. Off
  unless the server runs with `-tunnels` and the device lists the target in `tunnel_targets`;
  fleet operators with the new `tunnels` permission; every tunnel's reason, duration and traffic
  in the activity log ([docs/tunnels.md](docs/tunnels.md)).
- A health check that hangs no longer holds back the device's other checks: after two minutes it
  is reported as unknown until it returns.
- Vulnerability inventory: Linux agents report their OS packages (dpkg, apk, rpm). The server
  matches them against OSV records imported offline with `armadactl vulns import`, for Debian,
  Ubuntu, Alpine, AlmaLinux and Rocky Linux. `armadactl vulns`, the Vulnerabilities page and a
  card on each device show findings with severity and the fixing version
  ([docs/vulnerabilities.md](docs/vulnerabilities.md)).
- Automatic updates of the vulnerability data, off by default: with `-vuln-updates` the server
  downloads osv.dev's data for the distributions its devices run, then daily only what changed.
- Security updates can be installed from Armada on Linux devices that allow it (`allow_os_updates` in the
  agent config, off by default): `armadactl vulns fix`, **Install fixes** on the device page, in bulk
  (`os-update`) or on a schedule ([docs/vulnerabilities.md](docs/vulnerabilities.md#installing-the-fixes)).
- Alert rules can watch for serious vulnerabilities (`vulnerability`): one alert for the critical
  ones (or high too) found at the same time that an update fixes.

### Performance
- At 25,000 devices, 99% of check-ins answer within 21–626 ms instead of 655–2,615 ms, and the
  server peaks under 450 MB instead of up to 2.4 GB (three runs each, before and after). Device
  keys are checked in memory, reads run beside the writer on read-only connections, a check-in
  writes less, and a rollout stage that has just started is sized once rather than by every
  check-in arriving meanwhile, which stalled check-ins for seconds on large fleets.

### Verification
- Fault-injection tests for the agent and server restarts mid-rollout.
- Platforms workflow: real installs on Linux (both profiles), macOS and Windows, and the Android agent
  on emulators with Android 10 to 16.
- Backups tested against a real S3-compatible service in CI.
- `tools/loadtest`: measured capacity of one server.

### Fixes
- Android: app updates no longer fail on Android 11 and later (the agent couldn't see the app it had
  just installed) or on Android 10 (it couldn't read the APK's certificates). On Android 10 the old
  agent also refuses its own update, so install the new one by setting the device up again.
- Android: after a restart the agent starts before anyone unlocks the device.
- `-android-allow-unattested` also accepts devices whose attestation isn't valid, such as emulators.
- Events logged in the first moments after the server started could be skipped by event
  webhooks: the fan-out's starting point was read after them. It is now fixed before the server
  takes a request.
- `armadactl trust delegate --key NAME=FILE:pkg` no longer cuts a Windows path at its drive letter.
- A resumed agent download on Windows is written at its offset, so an oversized response is cut
  back; the network check names refused and unreachable connections on Windows and macOS too.
- A WebSocket tunnel's close code reaches the other end on Windows when data is still arriving.
- A request the client gave up on is logged at debug level and answered 503, not logged as an
  internal error.
- Release scripts keep Unix line endings in a Windows checkout (`.gitattributes`).

### Behaviour changes to note when upgrading
- **Android agents now check signed release manifests**, as the Go agents do. If the server has a
  release root, a device takes it at its next check-in after the agent updates, and from then on
  refuses an APK without a manifest signed by a delegated key. Before you deploy the new Android
  agent, check `armadactl trust`: delegate the server's key for your Android packages, or upload
  them with `--signing-key`. Fleets without a release root see no change. New setup QR codes pin
  the root.
- Windows devices report the new checks above, so a drive without BitLocker, Defender turned off
  or a certificate in `LocalMachine\My` expiring within 30 days now makes the device's health
  `warning` (or `critical`), and health alert rules fire on it. Fleets that don't use BitLocker
  or Defender can set `encryption_optional` or `defender_optional` under `health.windows` in the
  agent config.
- A managed certificate or config path that is a symbolic link is now refused instead of followed.
- Linux agents send the list of installed OS packages to the server: once, then whenever it
  changes. Turn it off with `"software_inventory": false` in the agent config. The server accepts
  check-ins up to 4 MB (it was 1 MB) to fit a large package list. Agents compress check-ins, so
  even 20,000 packages is a few hundred KB on the wire. If a reverse proxy refuses one as too
  large, the agent stops sending that list until it changes.
- The setup check has a new "Vulnerability data" item, a warning once devices report packages
  and no data is imported (or it is more than 30 days old).
- A notification or webhook-delivery ID that isn't a number now returns 404 instead of 500.
- With `-backup-encrypt-to`, `GET /api/v1/backup` (`armadactl backup`) returns an age-encrypted
  archive (`.tar.gz.age`) instead of a plain one. Restore or check it with `-backup-identity`.
- Downloading a backup from a dashboard session needs a recent sign-in or confirmation, like other
  sensitive operations. API tokens are unaffected.
- `deploy/armada-server.service` and `deploy/docker-compose.yml` raise the open-file limit to
  65,536 (one socket per device with push).
- A `device_offline` alert for a device that is part of a firing `site_outage` is no longer notified
  on its own, if the site rule reaches the same channels (it is notified if the site recovers and
  the device doesn't). An alert that was never notified no longer sends a "resolved".
