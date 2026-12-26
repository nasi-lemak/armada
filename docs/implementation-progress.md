# Implementation progress

Running log of the hardening programme in [improvement-backlog.md](improvement-backlog.md). Newest
entries first. Another session should be able to resume from here without repeating the audit.

## Current focus

Phases 1 (P0), 2 (P2 security) and 3 (production verification, except physical hardware and 50,000 devices) are done. P7 is partly done; the licence and versioning policy are waiting on the owner. Phase 4 (operational experience) is done. Phase 5 (advanced operations) is done. Phase 6 (scale) is in progress: the single-server items are done and measured (P6 in the backlog). The final audit is in [final-audit.md](final-audit.md). Not done: multi-replica HA (P6, design only), physical hardware (including TPMs), and the owner's decisions (licence, versioning, root-key ceremony).

## Log

### 2026-12-26 — M1-2 Error states, and a stuck update on Windows

- **Audit of error states:** a missing rollout, an unknown address and an unreachable server each left
  a message for six seconds and then a blank or half page; worse, a page kept showing old states as
  if they were current. Two quickly opened pages could also swap their refreshes.
- **Now:** `main.js` tells "not up to date, as of …", "didn't load" and "nothing here" apart.
- **Platforms run on b61d166** failed `TestSupervisorRollsBackCrashingCandidate` on Windows once: the
  supervisor's record couldn't be replaced while it was being read, and the update then hung as
  pending. A real fault, not the test's: `disk.Rename` retries, `TestRenameOverAnOpenFile`, and
  `TestSupervisorRecordCannotBeSaved` covers a record that can't be written at all.

- **Further CI runs:** two agent tests depended on the machine's speed (`TestSplitStopsCommands`,
  `TestActionDuplicateDeliveryRunsOnce`), now fixed. `TestForecastsCommand` failed on Windows with
  "database is locked": a transaction that reads before it writes was refused at once when another
  program wrote in between. Transactions now take the write lock as they start and wait for it;
  `TestTwoWritersTakeTurns` fails without that.
- `armadactl incidents KEY` shows one incident and adds notes; tried against a server with 136
  simulated devices, and covered by `TestIncidentCommand`.

### 2026-12-26 — M3 Deployment safety: review first

- **Audit:** rollouts were staged and gated, but the form started one without showing whom it hits; an
  empty target meant everyone without saying so; device IDs were typed; undoing one was left to the
  reader. Configuration changes went to every device at once with no preview at all.
- **Now:** rollouts and configuration changes end in a review (`preview.go`, `configpreview.go`,
  `rolloutform.js`); a rollout is refused when other devices match by the time it starts; going back
  is one button.
- **Found on the way:** a configuration template that failed for a device made the server leave that
  item out of what the device should have, so **the agent removed its files**. One wrong field could
  have done that to a whole fleet. Such devices now keep what they have.
- **Trials** (`configtrial.go`): a configuration change on a few devices first. The others keep the
  version before, which the profile carries, so nothing is lost on a restart. Kept in the profile's
  stored JSON: no migration; an older server ignores it and gives the change to everyone.
- **Tests:** `TestConfigTrial`, `TestConfigTrialOfNewProfile`, `TestPreviewChecks`, `TestConfigPreview` (devices then do what the preview said), smoke
  test for both forms. Removing each safeguard makes its test fail.

### 2026-12-26 — M2 Incidents: what they share, what changed, notes

- **Audit:** grouping, acknowledgement, escalation, maintenance holds, runbooks and a device timeline
  were there. Missing: one place per incident, comparison with healthy devices, what came before,
  notes, and an answer to "is it over?". An incident disappeared once its alerts resolved.
- **Now:** [the incident page](alerts.md#an-incidents-page) (`internal/server/incident.go`,
  migration 44 `alert_notes`); `Device.busy`; a `server_network` attention item; `scrub.go`.
- **Found on the way (customer view):** a rollout's failure alert showed one customer the names and
  errors of other customers' devices, also in the activity log; customers whose devices failed later
  saw no alert. Fixed at the source and in what each account is shown.
- **Tests:** `TestIncidentPage` (two outages of one site stay apart, partial recovery, what a customer
  sees), `TestIncidentNotes`, `TestIncidentOfRollout`, `TestRolloutAlertPerCustomer` (no customer reads
  another's name on seven endpoints), `TestAttentionServerNetwork`, `TestScrub*`; the smoke test
  writes notes as staff and reads them as the customer.
- **Limits:** traits are compared as devices are now, not as they were at the start; secrets are found
  by form or name, so a bundle can still hold one.

### 2026-12-26 — M1-1 Operator experience, seen with a realistic fleet

- **Method:** `tools/demofleet` fills a server with four customers, their sites, 136 devices (or
  thousands with `-extra`) and things going wrong: a site down, full disks, a failing drive, a bad
  release. Every page was then looked at in a browser, as an admin and as a technician on a phone.
- **Worst findings:** 3,136 devices were drawn as one page of 84,787 elements; one site outage was
  listed as nine alerts and again as nine offline devices; a rollout listed devices by ID and didn't
  say which it was waiting for; alert rules, channels, monitors and self-healing rules could only be
  deleted and made again; an offline device was shown as "ok".
- **Now:** [the device list](customers.md#the-device-list) with groups, columns and saved views;
  attention and Monitoring list incidents with devices, customers, start and runbook; Monitoring has
  tabs with addresses and every rule has Edit; the device page starts with health and actions, and
  what is rarely needed is folded; forms open when asked for (or when there is nothing yet).
- **Tests:** `operatorviews_test.go`; the smoke test edits a rule and a channel (nothing else may
  change), groups, hides a column across a reload, and measures the phone width. That test caught
  the rule form adding settings that mean nothing for the rule's kind.

### 2026-12-26 — M0-2 Full disks, read-only disks, the server's own absences (part 1)

- **Tried for real:** server and agent on small tmpfs file systems, filled up and remounted
  read-only while running. Before: every request answered "internal error", `/healthz` said `ok`,
  the agent's partial download stayed and kept the disk full, and a device that could run nothing
  looked healthy.
- **Worst finding, by reading:** devices were judged offline by their last check-in alone. After
  any absence of the server over two minutes the first engine tick would have marked the whole
  fleet offline, sent an alert per device, paused rollouts and timed out updates. Now
  `internal/server/blindspot.go`: see [server.md](server.md#when-the-server-itself-was-away).
- **Tests:** `blindspot_test.go` (stopped for an hour, stopped twice, clock set back a day, disk
  full by SQLite's own page limit), `ownstorage_test.go` (`/dev/full`).
- **Windows:** CI failed on `TestRestoreInterrupted`: the test's simulated crash kept a file open,
  which a dead process doesn't. The restore also ignored errors when it cleaned up; it reports them
  now.
- **Limits:** suspending the machine and stepping the clock under a running server are detected by
  comparing wall and monotonic time; that comparison itself has no test yet.

### 2026-12-26 — M0-2 Clocks, two servers, bulk operations (part 2)

- **Clocks:** check-ins carry the device's time (`sent_at`) and answers the server's
  (`server_time`). Before, a clock two hours ahead lost the readings kept while cut off, and a
  device's maintenance window opened at the wrong hour. Android sends its time but goes on using
  its own clock for windows.
- **Two servers:** `server.lock` in the data directory (flock / LockFileEx), released by the system
  however the process ends. A rolling restart is waited for, 5 s. File systems without locks: a warning.
- **Bulk operations:** the record was written once at the end, with the request's context. A browser
  that left cancelled the rest and lost the record; a crash left queued reboots nobody knew of; a
  repeated request ran twice; failures counted as skipped. A scheduled run interrupted by a crash
  ran again at the restart.
- **Tests:** `clock_test.go` (both sides), `TestSecondServerIsRefused`, `bulk_recovery_test.go`.

### 2026-12-26 — M0-2 Edits, storms, long absences (part 3); M0 done

- **Conflicting edits:** `internal/server/edits.go` compares `updated_at` for ten kinds of objects
  and runs edits one at a time. The dashboard and `armadactl apply` send it.
- **Storm:** `tools/loadtest -outage` kills the server and measures the way back. 10,000 devices in
  the same second: all served in 8.4 s, none refused, no false alert.
- **Vanished after success:** with the defaults (`observe_seconds` 0, no `max_offline_rate`) a
  release that cuts devices off went through every stage as a full success. New gate `contact`.
  One existing test advanced a rollout an hour after its only device was last heard from; it now
  checks in first, and the test covers the block too.
- **Backlog:** rewritten in full every five minutes while offline (up to megabytes); now appended.
  The first version could load more than a week's readings from the file; its test caught that.
- **Overview of the evidence:** [reliability.md](reliability.md).

### 2026-12-26 — M0-1 Bad networks, crashes and power cuts (done; M0 goes on)

- **Method:** `internal/chaostest` runs a real server process and six real agent processes, killed
  with SIGKILL at random, each behind a proxy that drops, delays, repeats, cuts off and forges
  answers (sign-in pages, 407, 502). When the faults stop, everything must settle, and what the
  server says must match what the devices' own files say. Seeded; 11 seeds run here. Seed 2 locked a
  device out before the fixes.
- **Defects found and fixed:** a lost enrolment answer spent a one-use token and left a ghost
  device; a proxy's 4xx was taken for Armada's (enrolment given up, results dropped); offers of
  ended rollouts stayed `pending` for ever; one cut connection failed an update and counted
  towards auto-pause; an unsupervised self-update could leave no agent binary; push gave up until a
  restart after one 404; Android could lose queued reports.
- **Power cuts, by reading and by test:** the database commits without waiting for the disk, so a
  confirmed change could be undone. `Store.Flush` (shared between waiting requests, 0.08 ms on
  this machine) now runs before each successful answer to a change. Key files were written without
  a flush and a missing one was silently replaced by a new one: now refused. A `deploy` release was
  switched to before its files were flushed.
- **Limits:** SIGKILL loses nothing that the kernel already has, so it isn't a power cut; the flush
  points are tested by injecting failures at them. The Android part is compiled and unit tested in
  CI only.

### 2026-12-25 — Licence: AGPL 3.0, Apache 2.0 for embedded parts (done)

- **Decision:** the owner left the choice to the maintainer of this programme. AGPL 3.0 for Armada,
  because the owner can relax it later, while code released under Apache 2.0 can't be taken back.
  Apache 2.0 for `pkg/license`, `android/client` and `examples`: they are built into other people's
  software, which the AGPL would have reached.
- **What changed:** `LICENSE` (the text published by SPDX), one in each Apache folder, and
  `THIRD_PARTY_LICENSES.txt` in releases, `.deb` packages and the Docker image; the SBOM names each
  licence. A release fails on a library without a licence known to go with Armada's.
- **Verified:** all 27 Go modules are MIT, BSD or Apache 2.0, on every platform; a full release was
  built and its packages checked.
- **Not covered:** an Android agent APK that someone distributes needs the notices of its libraries
  (Tink and the Kotlin standard library, both Apache 2.0). The project publishes no APK.

### 2026-12-25 — Security updates merged; a test that failed by chance fixed

- [#13](https://github.com/nasi-lemak/armada/pull/13) brought P5-10 and the Windows fix into `main`
  (1659593). CI, the Vulnerability data workflow, Windows, Linux amd64 and the Android emulators
  passed on it.
- Linux arm64 failed in `TestHardwareKeyRequests`: the test looked for "401" in an error's text, and
  the test server's random port was 44015. It now counts what the server really answered. The agent
  itself was right.
- macOS found no free machine at GitHub at first. Run again on `main` it passed, as did arm64, so
  every platform is green on 1659593 (Platforms run 51784956733).

### 2026-12-25 — P5-10 Installing security updates (done)

- **What changed:** Armada can have Linux devices that allow it (`allow_os_updates`) install the
  updates that fix their known vulnerabilities: one device, in bulk, or on a schedule. See
  [vulnerabilities.md](vulnerabilities.md#installing-the-fixes).
- **Code:** `internal/server/osupdate.go` (which packages, and when not), `internal/agent/osupdate.go`
  (apt, apk, dnf), `vuln.Fixable`, the `os-update` root job for `run_as`, a doctor check.
- **Verified:** full Go test suite; browser smoke test; 26 mutations, all caught after adding a case
  (an update stopped halfway).
- **For real** (`scripts/osupdate-live.sh` in the Vulnerability data workflow, on 44febcf): agents,
  server, `armadactl`, the full osv.dev data and the distributions' own repositories. Findings an
  update fixes, before and after: Debian 12.1 135 → 0, Ubuntu 22.04 350 → 0, Alpine 3.18.0 22 → 0,
  AlmaLinux 9.2 380 → 0, Rocky Linux 9.2 219 → 0. Reading that log showed that the check for a
  held package had held nothing (the package wasn't in the image) and passed; it now uses one that
  is there, and fails if it isn't.
- **Not verified:** a physical or virtual machine with a kernel update and running services.

### 2026-12-25 — Licence merged; a Windows failure on main fixed

- [#12](https://github.com/nasi-lemak/armada/pull/12) brought the licence into `main` (26d21e6).
- The Platforms run on it failed on Windows: the licence check found none for Go itself, because Go's
  folder is a link on GitHub's Windows machines and `filepath.WalkDir` doesn't follow one. CI only
  runs that test on Linux. Fixed in `tools/release/licenses.go`, with a test through a link.

### 2026-12-25 — Merged to main; every platform green

- [#11](https://github.com/nasi-lemak/armada/pull/11) brought the programme into `main` (f3b85f1).
- **Verified on f3b85f1:** Platforms run 51759232398 passed on every machine: macOS, Windows, Linux
  (amd64 and arm64; both profiles; the agent not as root) and Android 10, 12, 13, 15 and 16 emulators.
  This is the first macOS pass that includes planned servicing and the vulnerability updates. CI, the
  Vulnerability data workflow and the weekly dependency scan (started by hand once) passed too.
- The weekly schedules are active from this commit; none has fired by itself yet.

### 2026-12-25 — P5-9 Automatic vulnerability updates and alerts (done)

- **What changed:** with `-vuln-updates` the server keeps its vulnerability data current from osv.dev
  by itself; an alert condition (`vulnerability`) tells about new serious ones; Armada's own
  dependencies are scanned weekly. See [vulnerabilities.md](vulnerabilities.md#automatic-updates).
- **Code:** `internal/server/vulnfeed.go` (updates), `internal/server/vulnalerts.go` (background
  scan and alerts), the importer in `vulns.go` shared by both ways in, migration 41 (`vuln_seen`),
  `.github/workflows/vulncheck.yml`.
- **Found while testing:** the scan was far too slow when every device has a different package list
  (2 min 13 s for 1,500); it now looks each package version up once (1.5 s; 19 s for 25,000).
- **Verified:** full Go test suite; race detector on the vulnerability tests; browser smoke test with
  accessibility checks; 35 mutations, all caught after adding two missing cases (a device taken out
  of service between scans, the same package on two releases).
- **CI:** all jobs green on 27d99e2.
- **From the real osv.dev** (Vulnerability data workflow on 9f92b4b): the first update brought 17,650
  records for Alpine and Rocky Linux in 11 s; the next fetched exactly the 50 records removed before
  it, in 0.7 s. The run also showed Ubuntu's export near the 1 GB limit on imports (956 MB, 920 MB
  two weeks earlier), so the limit is now 4 GB.
- **Not verified:** the weekly schedules (this scan and the vulnerability data check) only start once
  the branch is merged: GitHub reads schedules from the default branch.

### 2026-12-25 — Platforms runs on its own

- The Platforms workflow (real installs on hosted Windows, macOS and Linux, and the Android
  emulators) now runs for every code change on `main` and every Wednesday, as well as by hand. The
  schedule starts working once this branch is merged: GitHub reads it from the default branch.

### 2026-12-25 — P5-8 Planned servicing (done)

- **What changed:** service plans, due dates, checklists, a service history per device,
  postponements, and purchase and warranty dates. See [servicing.md](servicing.md).
- **Server:** migration 40 (`service_plans`, `service_records`); `internal/server/servicing.go`,
  `internal/store/servicing.go` (latest state per device and plan kept in memory, dropped on every
  write). Alerts: `service_due`, one per plan and customer, not held by maintenance.
- **Surfaces:** Servicing page, device page, attention, timeline, reports, offboarding, support
  bundle, `armadactl service`, `service_plans` in configuration files, CSV import, runbook.
- **Found while testing:** a postponement on the day a device was serviced was accepted but did
  nothing (dates have no time), so it is now refused with the reason; a new owner saw the last
  service date of a device serviced on the day it was transferred; a client's alert stayed on the
  first device after it was done and, if the other was in maintenance, didn't end.
- **Verified:** full Go test suite; browser smoke test with accessibility checks; 20 mutations, all
  caught after adding two missing cases; `TestScale` at 25,000 devices (three plans, 75,000
  records): list 145 ms, a device's own 0.6 ms, alert engine tick 307 ms.
  CI green on db047dc. Platforms run 51737247896 on 285b412: Linux (amd64, arm64, both profiles,
  agent not root), Windows and Android 10, 12, 13, 15 and 16 passed.
- **Not verified:** macOS. GitHub had no free machine for it, twice; nothing ran there. The last
  macOS pass is on 8b664f3, before planned servicing.

### 2026-12-25 — P2-7b Device keys bound to hardware (done; not tried on physical hardware)

- **What changed:** a device can bind itself to a signing key in its TPM 2.0 (Linux, Windows;
  `hardware_key`) or Android Keystore (automatic). Its device key then works only with a session
  that takes a signature by that key, so a copied state directory, disk image or backup is refused.
  See [ADR-8](architecture.md) and [security.md](security.md#hardware-bound-device-keys).
- **Server:** migration 39 (`devices.bound_key`); stateless challenges and sessions; every agent
  route needs a session once bound (the test reads the routes from `server.go`); refusals raise the
  `device_identity` alert for 24 hours without blocking the device; admin reset;
  `-device-hardware-keys required`.
- **Agents:** `internal/hwkey` (pure Go, go-tpm); a transport adds and renews the session; the
  supervisor does the signing with `run_as`. Android: `DeviceSession.kt`.
- **Found on the way:** the hardened profile's `ProtectClock` closes device files, so its drop-in
  now allows the TPM. A device with an older drop-in must be installed again.
- **Verified:** tests on both sides with a stand-in TPM; Kotlin unit tests; browser smoke test;
  21 mutations, all caught after adding three missing checks (the alert ending, doctor reporting a
  refusal, failures reported once). Platforms run 51726888451: see the
  [matrix](compatibility-matrix.md#hardware-bound-device-keys). CI runs the TPM code against swtpm.
- **Not verified:** a physical TPM, a phone's TEE or StrongBox, and any TPM on Windows.

### 2026-12-24 — P2-10b An agent that isn't root (Linux, opt-in; done)

- **What changed:** `run_as` in the config (`ARMADA_AGENT_USER` when installing). The supervisor
  stays root, starts the agent as that user and does its root jobs over a socket pair. It reads the
  config itself, checks every release against its own trust on its own copy, and keeps artifacts,
  slots and trust in `/var/lib/armada-helper`. Devices move over and back without enrolling again.
  Doctor checks the setup. See [ADR-7](architecture.md) and [agent.md](agent.md#an-agent-that-isnt-root).
- **Bugs found on the way:**
  - with no `state_dir` in the config, the supervisor and the agent used different folders, so a
    self-update was never tried. The installers always write one (`TestParseConfigStateDir`);
  - going back to root, interrupted, with `run_as` then restored, could lose the device's identity or
    bring back an old state later (`TestSplitAfterInterruptedEnd`, failed before the fix);
  - in the hardened profile the agent couldn't start: with `User=` (even `root`) and a system call
    filter, systemd drops `CAP_SETUID`. Only the real-systemd run showed it (51673131168). The unit no
    longer sets `User=`; it sets root's `HOME` and so on itself.
- **A test that depended on the hour:** `TestForecastLeakAndWear` expected a warning for a forecast
  that lands on the 30-day "critical" threshold when it starts at 22:00 or 23:00 UTC. Its example is
  now 38 to 39 days out at every hour, with a tighter tolerance. The product was right.
- **Verified:** `internal/agent/split_linux_test.go` with the real binary, a real server and a real
  unprivileged user, and a hostile agent speaking the protocol; CI runs it as root with the race
  detector. 13 checks were removed one at a time on scratch copies, and a test failed each time.
  Platforms run 51674133006: install, restart, self-update, rollback of a crashing release and
  return to root, with the full and the hardened profile; the agent's process has no capabilities.
- **Not verified:** physical devices; peripherals (serial, USB, Bluetooth) as the agent's user; real
  products' package hooks; review by someone else.
- **Not done:** macOS and Windows; `run_as` isn't the default.

### 2026-12-22 — The Android agent runs on real Android (emulators)

- **New:** `TestAndroid` (`internal/platformtest`, `scripts/android-emulator.sh`), run by the Platforms
  workflow on Android 10, 12, 13, 15 and 16. It uses the shrunk release build as device owner
  against a real server with a release root pinned as the setup QR code pins it.
- **Two bugs stopped every app update, and no unit test could see them:**
  - Android 11+ hides other apps unless an app asks to see them. The agent installed an app, then
    reported "installer reported success but nothing is installed", which pauses the rollout. It now
    has `QUERY_ALL_PACKAGES`.
  - Android 10 leaves an APK file's certificates out unless `GET_SIGNATURES` is asked for too, so
    each update was refused as "not signed with a registered certificate".
- **Fixed by reading the code, before the first run:**
  - After a restart the agent didn't start until someone unlocked the device. Its settings were
    already kept where they can be read before that; its components weren't marked for it, and
    downloads and disk readings used locked storage. The test covers the fixed agent; the old one
    was not run on an emulator to show the failure.
  - `-android-allow-unattested` refused an attestation Google doesn't vouch for, which is what an
    emulator sends, though it accepted none at all (`TestAndroidUnattestedDevelopmentDevice`).
- **Verified:** Platforms run 51010766101, all five versions, every step. Run 51009962734 shows both update
  bugs (Android 10 and 15).
- **Not verified:** a physical device, scanning the QR code, hardware attestation, licenses, wipe and
  lock, a full-size app.

### 2026-12-22 — Android checks signed releases (P2-1 on Android)

- **Gap closed.** The Android agent trusted the server's key alone, so whoever took over the server
  could install any APK signed with a registered certificate. It now follows the same rules as the
  Go agent: a release root, delegated keys, signed manifests and a security-version floor.
  - `ReleaseTrust.kt` is `internal/trust` in Kotlin; `ReleaseGate.kt` decides on an offer before
    anything is downloaded and stores the trust. Neither uses Android classes.
  - The device takes the root at its first check-in, not only at the first update.
  - Two copies on disk, because nobody can repair a file on a locked-down device. If both are
    damaged it installs nothing.
  - The manifest is also checked against the offered versionCode, which the APK check already
    compares with the APK itself.
- **Pinned by the setup QR code.** The server puts its current root's hash in the code
  (`TestAndroidProvisioningPinsReleaseRoot`, including after a rotation); `armadactl android qr`
  prints it. A QR code made by a server that is already compromised is no protection.
- **Kept in step with Go.** `internal/trust/vectors_test.go` plays 70 steps through the Go
  code and records each outcome in `trust_vectors.json`; `ReleaseTrustTest` replays them. The Go
  test fails if the file is out of date.
- **Verified:** the full Go suite; the Kotlin classes and their tests on a desktop JVM (there is no
  Android SDK here). 35 mutations of the Kotlin checks: 30 caught at once. Two showed missing
  tests, now added (a document whose own type is wrong; a pinned root the server doesn't offer).
  Three change nothing: the floor of 0 already refuses a negative security version, and two checks
  that a key counts once each cover for the other.
- **Not verified:** nothing has run on an Android device or emulator.
- **Docs corrected:** T17 (power loss) still described the state before P0-2; the audit's verdicts
  listed all of Linux on ARM as experimental, though arm64 passes on a VM.

### 2026-12-11 — Every Go test on Windows, macOS and arm64 (Platforms run 48830089408)

- **First native run.** The Platforms workflow gained Linux arm64 and a step running the whole Go
  suite on each machine. Installs, restarts, self-updates and supervisor rollbacks passed on all
  five, arm64 included. The test step failed on Windows (25 tests), macOS (2) and arm64 (1).
- **Product bugs found and fixed:**
  - `armadactl trust delegate --key NAME=FILE:pkg` cut a Windows path at its drive letter
    (`C:\...`). The package list now follows the last colon, only when what's before it is a key
    (`TestKeyAndPackages`, which a first-colon split fails).
  - A resumed download was opened append-only, which on Windows can't be truncated: an oversized
    response left the extra byte (later caught by the checksum, at the cost of a fresh download).
    Now written at its offset; a failed truncate is reported.
  - The network check's "connection refused" and "no route" labels matched Linux wording only
    (`TestNetCheckErrorText` with Windows messages fails on the old code).
  - The WebSocket close sent its frame and closed the socket at once. With unread data that
    resets the connection, and Windows then drops the close frame, so the other end saw an abort,
    not the tunnel's close code. It now half-closes, reads what is still coming for up to a second,
    then closes. `TestCloseFrameArrivesWithUnreadData` covers it, but Linux delivers the frame
    either way, so only the Windows run tells the difference. The second Windows run (48835413796)
    still failed it: a client's connection comes from Go's HTTP client as a response body, not a
    socket, so it had nothing to drain and closed at once. Now both sides drain through the
    connection's own reader, behind a lock that `ReadMessage` holds too (no second reader), and a
    one-second timer ends both.
  - A missing key file was reported in the system's words ("no such file" on Linux, "cannot find
    the file" on Windows); armadactl now says "no such key file" everywhere.
  - No `.gitattributes`: a Windows checkout converts to CRLF, so a server built there would embed
    a broken `install.sh`. Scripts, units and the Dockerfile now keep LF, and
    `TestShellHasUnixLineEndings` checks the embedded script.
  - `tools/loadtest` built the server without `.exe` on Windows.
- **Second run (48835413796):** Windows went from 25 failing tests to 3 (the two above and the
  WebSocket close); arm64 and Linux passed; macOS got no runner (GitHub capacity) and didn't run.
  CI's Go job failed once in `TestSmallRun` with one server error that the tool counted but didn't
  print; three local race runs passed, and the tool now prints the server's error lines.
- **Third run (48839037711):** the WebSocket and key-file fixes held on Windows; CI was green. The
  one Windows failure was `TestSmallRun`, and the printed lines showed why: `internal error:
  context canceled`, logged at ERROR when a client went away mid-request. That is not a server
  fault, and operators alert on ERROR lines. A cancelled request is now logged at debug level and
  answered 503 (`TestInternalErrorCancelledRequest` fails on the old code). macOS again got no
  runner.
- **Fourth run (48842152245):** Windows, Linux amd64 (both profiles) and arm64 passed every Go
  test. macOS ran and failed once: `TestPushRunsActionsImmediately` saw no check-in within 8 s of a
  wake. It passed on macOS in the first run and in 40 local runs (10 under the race detector).
  The 8 s bound was not raised. Instead, the test now prints when the device was last seen
  against when the wake was sent, with the agent's debug log, so a repeat says where the time
  went.
- **Fifth run (48843494705):** Windows, Linux and arm64 passed; macOS passed the push test this
  time but failed `TestHookOutboxDisabledHook`: the first webhook request never came within 5 s,
  although the outbox loop runs every second and is woken by each event. The cause was a product
  bug. The fan-out's starting point ("the newest event") was read on the outbox loop's first pass,
  in its own goroutine, not when the server started. An event logged before that pass counted as
  already fanned out and was never sent. On a fast machine the loop nearly always runs first; on a
  busy runner it didn't. In production the window is the first moments after a start, or longer
  if that first read failed (it was retried on the next pass, by which time more events could
  have been logged and skipped). The position is now read in `New`, before the server takes a
  request, and a failure stops the start. `TestHookOutboxEventsRightAfterStart` logs an event
  straight after start on one CPU, 20 times. It fails on the old code at the first server.
  The earlier arm64 failure of the expiry test (below) was most likely the same bug, not the
  300 ms it was put down to; the longer max age stays because the test needs it either way.
  Ruled out first: a stale read from the read pool. modernc resets a statement when its rows are
  closed, which ends the read transaction, and `TestReadPool` checks read-after-write.
- **Sixth run (48847163530):** macOS passed every Go test for the first time since the first run,
  as did Windows and Linux amd64. arm64 failed `TestPushRunsActionsImmediately`, and the
  diagnostics added after the fourth run showed why. The wake went out at 50.869360 and the
  device was last seen at 50.869. The server keeps last-seen to the millisecond (`UnixMilli`),
  while the test took its "before" to the nanosecond. Nothing else checks in there: the interval
  is 30 s, and finishing an action doesn't trigger a check-in. So that check-in was the answer to
  the wake, within 0.64 ms, and read as older than the wake. The next one was 30 s away. The test
  now requires the agent's heartbeat count to have gone up since just before the wake, and the
  server's last-seen to be no earlier than the wake's millisecond. The 8 s bound is unchanged.
  Mutation: a wake endpoint that reports the device connected without waking it fails the new
  check, with "heartbeats 4 before the wake, 4 now". 30 plain and 10 race runs pass. The fourth
  run's macOS failure of this test came before these diagnostics, so its cause isn't known; this
  is the likely one.
- **Seventh run (48849315424, `b15f2f0`):** every job green. The whole Go suite passed natively on
  Windows, macOS, Linux amd64 and Linux arm64 in the same run, for the first time. CI for
  `cefd04b` (48847173270) was green on all seven jobs.
- **Tests that assumed Linux, made portable:**
  - The supervisor tests now name the fake agent `.exe` on Windows.
  - The "no success report without confirming" check put a folder where the confirmation goes
    instead of using `chmod`, which Windows and root ignore. It now runs as root too, and a
    mutation that reports anyway is caught.
  - The fake Nagios plugin and fake smartctl are played by the test binary instead of `/bin/sh`.
  - `sed -i.bak` instead of GNU `sed -i`.
  - A test held a backup file open, which stopped pruning on Windows.
  - The hook outbox expiry test allowed only 300 ms for the first send, which a busy arm64
    runner missed.
- **Skipped only where the feature doesn't exist:**
  - permission-mode assertions on Windows (no Unix modes; noted for key files in security.md);
  - the systemd sandbox tests off Linux;
  - the `.deb` postinst on Windows;
  - the load test's CPU and memory figures off Linux (they come from `/proc`).

### 2026-12-11 — Regression pass: compiled programs in the repository

- Two Linux executables were tracked at the repository root: `armada-agent` (11.5 MB, since
  2026-12-06, although `.gitignore` lists it) and `release` (4.2 MB, added by mistake with P2-2,
  `go build ./tools/release` run at the root). Nothing referred to them. Removed; `/release` ignored.
- `scripts/ci.sh go` now fails when git tracks an ELF, Mach-O or Windows executable. Checked both
  ways: clean on the tree, and it named an ELF and an `.exe` staged to try it.
- The full `go test ./...` passed after P5-7.
- Two table rows rendered broken on GitHub: a `|` inside a code span ends the cell (T15 in the
  threat model, P2-8 in the backlog). Escaped; `docs` now also checks that every table row has as
  many cells as its header (it named the T15 row when the fix was undone).
- Race tests for `cmd/armadactl` and `internal/trust` passed.

### 2026-12-11 — P5-7 signed offline bundles for air-gapped sites (done)

- **What:** `armadactl bundle export|verify|import` (`cmd/armadactl/bundle.go`). A bundle is a tar
  file: `bundle.json` first (format, release trust with every root version and the delegations,
  and per release its fields and signed manifest), then `artifacts/<sha256>`.
- **Trust decision:** the importer checks against the root it already has, or one pinned with
  `--release-root`, never the bundle's own. The export runs the same check against the server's
  first root, so a bundle that a site would refuse is never written.
- **Import:** newer roots and delegations go in first through the existing step-up endpoints, then
  each release is uploaded with its manifest so the server's own release-trust check runs too. A
  release already there with the same file is skipped; one with a different file is reported and
  left alone, and the command exits non-zero.
- **Tests:** `TestOfflineBundle` (two real servers through the CLI: refusals on export, verify,
  import with and without a pin, same fields and manifests on both sides, re-import, a root
  rotation followed, a wrong pin, an old bundle after rotation, a clash, a site with its own
  root), `TestOfflineBundleTampering` (17 altered bundles, each refused by both verify and import
  with the site unchanged, then the good one imported) and `TestBundleIndexChecksumIsAChecksum`.
- **Mutations:** 19, all caught. Five survived at first (a release listed twice, a checksum that
  isn't one, the platform and version code checks, links, a short file caught only by the later
  checksum); the tests gained a case for each. One mutation was invalid as first written (`false
  && a || b` only disabled the first comparison) and was redone per field.
- **Found on the way:** the vendor stores a manifest as uploaded (indented), the bundle carries it
  compacted. Both verify, as signatures cover the canonical form; the test compares manifests by
  signed content and signatures, not bytes.
- **Not done:** a run across a real disconnected network.

### 2026-12-11 — P6 single-server scale: device keys in memory, read connections, fewer writes

- **Baseline** (`tools/loadtest`, 25,000 devices, no push, 2 minutes, a 4-CPU container): the
  profiles showed check-ins waiting for the database's one connection, not for CPU. The block
  profile put 47% of the waiting on getting that connection; long dashboard reads (device list,
  summary) held it for hundreds of milliseconds at a time.
- **Device keys from memory** (`internal/store/keyindex.go`): a map from key hash to device,
  loaded on first use. Rotation, retirement and deletion change it under one lock with their
  database write; a generation counter makes a load or a lookup that read the database before a
  change finished throw away what it read. Unknown hashes are looked up in the database (new
  enrollments). Tests: every key change, a reopened store, a failed write, lookups racing changes
  under the race detector, and a test hook that lands a change exactly between a lookup's read
  and its keeping it. 12 mutations, all killed (the first version of the tests missed 4: the
  race windows, and a deleted device's key left in the index, which the device lookup still
  refused).
- **Read connections** (`internal/store/store.go`, `sqlDB`): a SELECT outside a transaction runs
  on one of 4 read-only connections (`query_only`); everything else on the one writer. WAL lets
  them run alongside it. Checked that nothing depended on one connection: the device, group and
  key caches already discard reads that raced a change; nothing holds a read open while writing
  outside a transaction (that would have deadlocked before). The driver resets cached statements
  when their rows close, so a read connection holds no old snapshot; `TestReadPool` checks reads
  after writes from 4 goroutines, a read during an open write transaction (answers, without the
  uncommitted change), that read connections can't write, and that `Close` waits for them.
  `journal_size_limit` (16 MB) shrinks the WAL after reads kept it from being reused; sampled
  over a 5-minute run, the WAL stayed at its high-water mark from enrollment (30 MB) and didn't
  grow.
- **Fewer writes per check-in:** the heartbeat and the health report are one UPDATE
  (`store.RecordCheckIn`); the check-in count is one conditional UPDATE when it moves on (the
  transaction only for a first count or one going back); `ClaimActions` asks a read connection
  whether anything waits before taking the writer. 8 mutations of these fast paths, all killed.
- **Measuring honestly:** the first "before" run (p99 2.5 s) was one run, and the first runs
  after the changes looked no better at p99 (one stalled for 6.7 s, at 5 GB). Repeating them
  showed every build, before and after, stalling for seconds now and then. Not the read
  connections (a build without them stalled too) and not checkpoints (under 1% of CPU); with no
  rollout the stalls went. **Cause:** when a rollout stage starts, every check-in arriving before
  the stage's size was known worked it out itself, each copying all 25,000 devices: hundreds at
  once. Now one sizes it and the rest wait for its answer (`sizeStage`);
  `TestStageSizedOnceForConcurrentCheckIns` (sized 30 times without the fix; a waiter ignoring
  the answer got different offers, caught after the first version of the test missed it).
- **Result** (alternating builds, three runs each, rollout on): heartbeat p95 18–558 ms → 6–12 ms,
  p99 655–2,615 ms → 21–626 ms, max 1.5–5.0 s → 0.3–1.7 s, update reports p99 104–747 ms →
  9–11 ms, peak RSS 0.9–2.4 GB → 411–447 MB, CPU 103–119% → 88–99%. The database is 12 MB larger
  (WAL). CI green: run 48792070636 (read connections, check-in writes) and run 48795690838 (stage
  sizing fix), all 7 jobs each.
- **Bug found on the way:** `TestForecastsFromHistory` failed on the commits before this work
  depending on the time of day. A forecast's severity came from its unrounded days while alert
  rules compare the rounded ones, so a disk forecast of 7.04 days ("7.0", threshold 7) fired a
  "within 7 days" alert at warning. Severity now follows the days as shown;
  `TestForecastSeverityMatchesShownDays` checks the boundary over 4,000 series.

### 2026-12-11 — P5-6 structured deployment workflows (done)

- **Agent:** `internal/agent/deploy.go` (`DeployConfig`), wired into `installPackage`,
  `runHealth`, the rollback path and `packageVersions`; doctor and sandbox checks. No server
  change: reports carry the step in their message, which the grouped failure reasons pick up.
- **Found on the way:** the end-to-end test showed a rollback's restart command saw
  `ARMADA_VERSION` as the failed version (as rollback hooks do). `ARMADA_RELEASE_VERSION` and
  `ARMADA_RELEASE_DIR` now name the release being started. Reinstalling the version that already
  runs restarts and checks it rather than unpacking over the live folder.
- **CI flake found and fixed:** tests failed now and then because their data folder couldn't be
  removed. Instrumenting the driver showed `database/sql`'s own opener starting a replacement
  connection while the server closed (a query interrupted by the shutdown leaves its connection
  unusable while another waits), finishing after `Close` returned and recreating the database
  file. `Store.Close` now waits (up to 10 s) until no connection is open. Reproduced 30 times
  in 300 runs before, none in 300 after; `TestCloseWaitsForConnectionsInUse` fails without the
  wait. The race-enabled CI run also gets 20 minutes per package (the server package took 7.7
  minutes on GitHub and over 10 on a 4-CPU container).
- **Lost work:** the session's container was replaced before P5-5 was committed; it was
  rewritten from the design and the parts kept in the transcript, and its test and mutations
  were run again in full.

### 2026-12-11 — P5-5 declarative configuration (done)

- **CLI:** `cmd/armadactl/declare.go`. A table of the ten kinds (API path, server-only fields,
  fields that force a replace, secret paths, how references are named) drives `plan`, `apply` and
  `export`; nothing on the server changed.
- **Compare:** a deep subset check of the file's fields against the server's object, numbers as
  numbers, lists exactly; secret paths left out on both sides.
- **Apply:** creations and updates kind by kind (groups and channels first), resolving names again
  after each creation; deletions last in reverse order. An update sends the server's object with
  the file's fields over it.
- **Found on the way:** the first version of the test passed with an exact-match compare and with
  updates that dropped fields set elsewhere, because nothing in it had a server default or a field
  set outside the file. A configuration profile (the server fills in the file mode) and an alert
  rule's repeat interval set through the API now cover both. Applying an exported file to another
  server would have set channel secrets to `********`; it is refused now. References to a name the
  server has twice used to pick one of them silently; they stop the apply now.
- **CI:** `TestHookOutboxDeadLetters` failed once on GitHub (Go stable): it read a retried
  delivery's status as soon as the receiver had the request, before the outbox recorded the
  answer. It now waits for the recorded status (same assertions, five-second limit).

### 2026-12-11 — P5-4 predictive maintenance trends (done)

- **Fit:** `internal/trend`. The Theil–Sen slope (pairs subsampled above 200 points) and the
  intercept as a median. A forecast needs the rise over the span to exceed 3 × 1.4826 × the MAD of
  the residuals, and starts again after a fall of at least the reset size. The level now is the
  higher of the median of the last three readings and the line's value.
- **Server:** `store.TrendHistory` streams bucketed hourly summaries one series at a time (6-hour
  buckets over 14 days; daily over 90 days for wear). `internal/server/forecasts.go` has the rules
  per check kind and unit, a 30-minute fleet cache, the routes, the attention item and the
  `forecast` alert condition (`within_days`, `check_kinds`), plus a runbook.
- **Dashboard:** a Predicted to fail card on the overview and on the device page; the alert rule
  form has the condition.
- **Tests:** seven unit tests; two server tests driven through real heartbeats, `Tick` and the
  history roll-up (disk: 2%/day, 90% after ten days gives about 5 days, critical, the alert fires
  once and resolves after a cleanup; a memory leak whose restart hides the faster earlier leak;
  wear in whole-percent steps); a CLI test.
  - Mutations: no reset, mean instead of median slope, no noise test, no scoping and the kinds
    filter ignored were caught; the memory bucket mutation survives (see the backlog).
- **Found on the way:** two files of the site cache change weren't gofmt'd. The full Go check
  caught it, and `TestServerResponsesAreBounded` caught a reworded error message in the shared
  download code. The wording is back to "more than the N bytes expected".

### 2026-12-11 — P5-3 site artifact cache (done)

- **Server:** migration 38 (`artifact_caches`, and an index on `device_updates(release_id)` for
  the offer check), `internal/server/caches.go`.
  - Update instructions carry the device's caches (`caches`); a gateway's peripherals get the
    gateway's.
  - `GET /api/v1/agent/cache/artifacts/{sha256}` serves a cache device only files offered to a
    device it serves.
  - Registration is refused for retired, Android or peripheral devices, duplicates and
    cross-customer labels.
- **Agent:** `internal/agent/sitecache.go`.
  - The cache side: a listener (optional TLS), one fetch per file, `503` with progress while
    filling, failures held for a minute, LRU eviction, and a report in each heartbeat.
  - The device side: no credentials sent, `Range` resume, two-minute stall and one-minute idle
    limits, size and SHA-256 checked before the usual signature check, then delta or full
    download from the server. `downloadTo` and the cache share `saveBody`.
- **Tests:** `TestArtifactCaches`, `TestSiteCacheFetchesOnce`, `TestSiteCacheServerRefuses`,
  `TestSiteCacheEvicts`, `TestSiteCacheStalls`, `TestSiteCacheEndToEnd`, `TestCachesCommand`;
  the dashboard smoke test adds, is refused for another customer's label, lists and removes a
  cache.
  - Mutations caught: no customer guard, fetch authorisation always allowed, no SHA-256 check on
    the device, no single fetch per file, the device key sent to the cache.
- **Dashboard:** red toasts in dark mode had 2.77:1 contrast (found by the smoke test's
  accessibility check on the new refusal); they use a darker red fill now.
- **Vulnerability data:** after migration 37 the weekly run (48717480053) rates AlmaLinux 9.2's
  findings critical 1, high 117, medium 230, low 18 (all 366 were `unknown` before).
- **CI flake:** `TestProductionProfile` failed once in CI (48717484416) because files were left in
  its data directory after the server closed. The test now logs each file's age relative to the
  close, to tell a late writer from a slow close next time.

### 2026-12-11 — P5-2 snapshots and replacement restore; vulnerability data at full size (done)

- **Vulnerability data, live:** the new Vulnerability data workflow imports the full osv.dev
  exports (AlmaLinux, Alpine, Debian, Rocky Linux, Ubuntu: 171,673 records, 57 releases) and
  matches nine real images read by `armada-agent inventory`.
  - The first run (48713153181) passed every expectation but showed the in-memory index took
    4.2 GB of heap.
  - Records are now stored per package (migration 36, `vuln_targets`) and looked up per report
    through `vuln.Source`.
  - Second run (48714531706): same findings, heap held 2 MB, peak RSS 851 MB during the imports,
    database 1.5 GB, matching 6–44 ms per device.
  - AlmaLinux findings were all `unknown`: its records carry the rating in the title. Read from
    there now (migration 37 re-rates stored records). The live test asserts most AlmaLinux and
    Rocky findings have a rating.
- **P5-2 server:** migration 35 (`device_snapshots`), `internal/server/snapshots.go`. Replacement
  takes a snapshot (removed again if the swap fails).
  - The restore plan diffs packages, certificates, inventory, configuration and OS packages.
  - Applying it creates one-device deployments with `complete_when_finished`, certificate
    renewals with an exact CSR spec, and the inventory copy.
- **Tests:** `TestSnapshotReplaceAndRestore` (API, scoping, plan, apply, completion, an older
  label rollout taking over afterwards, downgrade, cross-customer) and `TestReplaceAndRestore`
  (CLI, real server and two real agents, real install and CSR). The dashboard smoke test covers
  the replacement's restore.
  - Mutations: removing self-completion, the customer guard or the platform check were caught.
  - `max_failure_rate: 0` instead of 1 survives: it's equivalent, because self-completion is
    checked before the failure pause.
- **Dashboard:** the plan first rendered as a 4-column table that was cut off in the device page's
  narrow column (seen in a screenshot); it is a list now.

### 2026-12-11 — P5-1 vulnerability inventory (done)

- **Packages and version comparison:** `internal/vuln` implements version comparison for dpkg (epoch, upstream and revision, `~`), rpm
  (`rpmvercmp` with `~` and `^`) and apk (suffixes, `-rN`). It also has OSV parsing, a
  CVSS 3.1 base-score calculator and the index. The version tests use vectors from each tool's
  documented behaviour; 7 mutations of the comparison code were all caught.
- **Agent:** `internal/agent/software.go`.
  - It reads `/var/lib/dpkg/status`, `/lib/apk/db/installed` or `rpm -qa`.
  - It rescans when the database changes or every 6 hours, and sends the list only when the
    server says it holds a different one.
  - Tested on recorded output and live on this container's Ubuntu 24.04 (837 packages). Tested
    against a server that ignores the list (older) and one that returns 413.
- **Server:** migration 34, `internal/server/vulns.go`.
  - Heartbeats may be 4 MB; a 20,000-package list is tested.
  - Imports are streamed to a temp file and written in batches.
  - The index loads on first use; findings are cached per set until the next import.
  - `TestVulnImportAndMatch` and `TestSoftwareInventoryHeartbeat` cover zip and array
    imports, newer-wins, withdrawal, filters, customer scoping, the permissions on import,
    set sharing and GC on device delete, and the setup check. 7 mutations were all caught.
  - The body-limit and gzip-bomb guard tests flagged the larger limits, as they should; the
    limits are now registered there.
- **CLI:** `TestVulnsCommand` runs a real agent on this machine against a real server: real
  package list → import → list. **Dashboard:** Vulnerabilities page and device card in the
  smoke test, including a client account seeing only its own devices.
- Fixed on the way: `TestPushRunsActionsImmediately` treated an acknowledged (running) action as
  finished (CI flake in run 48698638955).
- Not done: a run against a full OSV export (no downloads in this environment); application
  dependencies; Fedora/RHEL/SUSE ecosystems.

### 2026-12-11 — P4-5 Windows features; P4-6 remote support tunnels (done)

- **Windows (P4-5):** MSI/EXE installers as packages and Windows health checks (BitLocker,
  Defender, System event log, `LocalMachine\My` certificates). Unit tests run on recorded probe
  output. On the hosted Windows Server 2025 VM (Platforms workflow): the live probe
  (`TestWindowsChecksLive`, ~1.5 s), a real exe installer exiting 3010
  (`TestExeInstallerLive`), and the installed LocalSystem service reporting every check
  (`TestPlatform`; run 48695894755 green on all four platforms). Getting there took three VM
  runs that each found something the unit tests couldn't: the `Cert:` drive is missing under
  `-NoProfile` (now `X509Store`), `volmgr` 46 ("crash dump initialization failed") was counted as
  a disk error, BitLocker reports data volumes as `Data`. The last "no health reported" failure
  was the test's own bug: it read the device's `health` (a status string) instead of `checks`.
  Chasing it showed that one hung check held back every result; now each check gets 2 minutes,
  then reports unknown and isn't restarted until it returns (`TestHealthRunnerHungCheck`,
  mutation-checked), and the PowerShell runner returns with its progress even if the process
  won't exit. "Expired 1 days ago" fixed (`TestCertWhen`). Not run on physical Windows, Windows
  10/11 desktop editions or a domain-joined machine.
- **Tunnels (P4-6):** see the backlog entry for scope. A small RFC 6455 implementation
  (`internal/ws`) avoids a new dependency; dialing forces HTTP/1.1 so it works against servers
  with HTTP/2. Mutation checks (each change made, tests run, change reverted): allowing any
  target, not closing connections when the tunnel closes, byte counting, the creator-only connect
  rule, refusing cookie sessions, the `tunnels` permission, step-up, the tunnel/device match on
  the agent's routes: all killed. A separate fleet-role check in the handler survived, being
  redundant with the route's role and the permission; removed, and the permission moved into
  the route table so the OpenAPI document shows it.
- **Verified locally:** `go test ./internal/server ./internal/agent ./internal/ws` and the
  armadactl tunnel test (3× with `-race`); `scripts/ci.sh dashboard` (smoke + a11y, with the
  tunnels card and Close); Windows and macOS cross-builds; `go vet`.
- **CI:** runs 48691848144 (32a41f4) and 48693502126 (e681c18) green in every job.
- **Windows VM:** Platforms run 48698714123 green on all four platforms; on Windows it ran
  `TestTunnelEndToEnd`, `TestTunnelRefusedByDevice` and armadactl's `TestTunnelCommand` (they
  need no shell, so they no longer skip there), plus the Windows checks and exe installer.
- **File splits:** store.go, admin_handlers.go and armadactl's main.go split by domain; a
  verbatim check compares the moved lines with the originals (all identical).

### 2026-12-11 — P4 device page summary; `internal/api` split

- **What changed:** `GET /api/v1/devices/{id}` returns `attention`, and the device page opens with
  it: the device's problems from the cards below, most urgent first, each with a next step.
  `internal/api/types.go` is split by domain (moved verbatim, checked line for line).
- **Verified:** `TestDeviceAttention` (through the API: a health alert fires; acknowledging it
  makes it info; two days silent is critical; maintenance makes it expected; a spare is not
  "offline"), `TestDeviceAttentionItems` (latest update per package, config, certificate
  thresholds, waiting actions, key rotation, order). Writing it caught doubled counts in titles
  ("1 1 action…"), fixed. Browser smoke test: the seeded device's card lists its critical disk,
  alert and expiring certificate.
- **CI:** run 48689748945 (073af50: P4-3 Android journal, P4-4 incidents) green in every job,
  both Go toolchains included; no recurrence of the TestPasskeys cleanup flake (seen once, in run
  48684219615; not reproduced in 150 local race runs; the test helper now lists what is left if
  the data directory can't be removed). Full local `scripts/ci.sh go` green on 2970931.

### 2026-12-11 — P4-4 Incidents (done)

- **What changed:** a `device_offline` alert for a device among a firing `site_outage`'s offline
  devices is grouped under it (`grouped_under`): stored and shown, but not notified, repeated or
  escalated on its own. Only when nobody loses a page: same client scope, and the site rule reaches
  every channel the device rule does (escalation steps included). If the site recovers and the
  device doesn't, it pages then; alerts never notified resolve without a "resolved". Firing alerts
  are grouped into incidents (site outage + devices; else one rule, same normalised reason, starts
  chained within 30 minutes): `GET /api/v1/incidents`, an Incidents card on Monitoring,
  `armadactl incidents`, and bulk acknowledgement `POST /api/v1/alerts/ack` (each alert checked as
  a single ack would be; skipped ones say why).
- **Verified:** `TestIncidentGroupsSiteOutage` (real rules, enrolled devices, engine ticks, webhook
  deliveries: one page for the site, none per device; the unrelated device pages; incidents;
  bulk ack incl. viewer refused, unknown ID skipped, re-ack skipped, input bounds; site recovery
  pages the still-offline device and no "resolved" for silent ones). Mutations (grouping off;
  "resolved" for never-notified alerts) both fail it. `TestSiteOutageCovers`,
  `TestIncidentClustering`, `TestClientAlerts` (another client sees no incident and can't
  acknowledge by ID), `TestIncidentsCommand`, and the browser smoke test (card rendered from a
  stubbed list, accessibility-checked, Acknowledge all against the real server).
- **Not verified:** a real site outage on hardware (pilot checklist item updated).

### 2026-12-11 — P4-3 Android action acknowledgements (done)

- **What changed:** the Android agent announces `action-ack` and keeps an action journal in its
  device-protected preferences (written with `commit()`). It records an action before
  acknowledging it, its start before running it, and its result before sending it. Undelivered
  results are re-sent at each check-in. At process start, actions interrupted mid-run are
  reported `unknown`; the network check is re-run, and recorded-but-never-started actions run.
  Repeats are recognised for a day after the result is delivered. A reboot, restart or wipe
  records its result before it takes effect.
- **Verified:** `ActionJournalTest` (6 JVM tests: a repeat runs once, also after a restart; an
  action that can't be recorded is neither acknowledged nor run; results survive restarts;
  interruption → `unknown` except netcheck; pruning keeps undelivered results; an unreadable
  journal starts over). `scripts/ci.sh android` (build, unit tests, lint) passes locally.
- **Not verified:** on a physical device or emulator; the server side of the protocol is the one
  already tested with the Go agent (P0-3).

### 2026-12-11 — P3 production verification (done, except physical hardware); P4-1, P4-2

- **What changed:**
  - `-profile production` refuses unsafe settings at start-up and makes the setup check stricter.
  - Backup downloads are encrypted for `-backup-encrypt-to` and need step-up from a dashboard
    session.
  - The backup S3 client is tested in CI against a real S3 gateway (VersityGW).
  - `tools/loadtest` drives a real `armada-server` with simulated devices: heartbeats, push
    long-polls, a staged rollout and dashboard reads. It measures latency, CPU, RSS and database
    size, and can save profiles (`-pprof`) from the server's new loopback-only `-debug-listen`
    profiler.
  - Release engineering (P7 items): pinned actions, SBOM, provenance attestations,
    SECURITY/CONTRIBUTING/CHANGELOG.
  - P4-1: "what needs attention" (`GET /api/v1/attention`, the overview's action list,
    `armadactl attention`).
  - P4-2: a rollout's failures grouped by reason, plus a status filter and row cap on the
    deployment page's devices.
- **Found by measuring, and fixed:**
  - Push long-polls all ended within the same second (p50 50.0 s, p95 51.1 s): the fixed hold
    kept a fleet that connected together in lockstep, a reconnect storm every 50 s after a
    restart. Holds now vary by up to a quarter (`TestHoldJitter`).
  - The in-memory device list was locked across each check-in's database write, so readers waited
    on the database queue. Now a per-device striped lock orders writes, and the cache lock only
    installs the change.
  - SQLite parsed every query's SQL every time: 22% of CPU, all while holding the one connection.
    There is now a per-connection statement cache (`TestStatementCache`; a mutation that shares a
    statement in use is caught).
  - Check-in p99 at 8,000 devices with push: 551 ms → 14 ms. Dashboard summary p99: 2.2 s →
    under 1 s. 25,000 devices without push: p99 5.1 s → 1.4 s, with 0 errors throughout. The
    table is in operations.md#capacity; scaling.md has the next steps (one transaction per
    check-in, a read pool, in-memory device auth).
  - The server unit and compose file set an open-file limit of 65,536 for push sockets.
- **CI fixes:** a real data race in the agent (the network check cloned the TLS config while the
  transport set up HTTP/2 in it); test races and timing in the revocation, bounded-response and
  systemd tests; and the load test's own log buffer.
- **Verified:**
  - CI run 48676543091: the vulnerability scan passes with go-jose 4.1.6.
  - CI run 48679190670: the dashboard (with the attention list), upgrade, S3 and Android jobs
    pass; the Go jobs failed only on the load test's log race, since fixed.
  - `go test ./...`; `-race` on the store, agent and load test packages; load runs at
    1,000–25,000 devices on recorded hardware.
- **Not verified:**
  - physical hardware;
  - the release attestation steps, which run only on a version tag;
  - capacity with the load generator on a separate machine (results here are pessimistic);
  - 50,000 devices.

### 2026-12-10 — P2-10 agent privilege separation (done; P2-10b deferred)

- **What changed:** a hardened systemd drop-in for the agent (read-only system except the state
  directory and configured folders, `NoNewPrivileges`, private `/tmp`, system call filter, reduced
  capabilities; exposure 9.4 → 3.1), installable with `ARMADA_AGENT_PROFILE=hardened` and shipped
  in the `.deb`. `armada-agent doctor` reads the service's sandbox and names the folders it
  blocks. A per-feature compatibility table in agent.md. ADR-7 designs the unprivileged agent +
  root helper split.
- **Behaviour decisions:** the full profile stays the default: hooks are arbitrary root commands
  the owner configures, often a package manager, which no fixed sandbox allows. The split into a
  root helper isn't built because hooks would still be "run this as root"; the sandbox gives the
  benefit now for devices that don't need a package manager. Doctor reads `systemctl show` because
  it runs outside the sandbox and its own write checks would pass.
- **Verified:** Platforms run 48672965286 on a hosted Ubuntu VM with real systemd: install with the
  hardened profile, enroll, restart, self-update, rollback of a crashing release, and inside the
  agent's mount namespace the state directory writable, `/usr/local/bin`, `/etc`, `/root` not,
  `NoNewPrivs: 1`, doctor reporting the sandbox; the full-profile jobs passed in the same run.
  `systemd-analyze verify`/`security --offline` in the test suite; `go vet ./...`, `go test ./...`.
- **Not verified:** physical devices; package hooks of real products under the sandbox.

### 2026-12-10 — P2-9 input and resource audit (done)

- **What changed:** tests that read the route table and attack every write route with endless,
  multipart and gzip-bomb bodies, and every route with an ID with IDs that don't exist (also under a
  real parent). Bounded agent responses and downloads, no redirects off TLS anywhere (agent, CLI,
  server clients, S3), a capped revocation list, and link-safe agent file writes.
- **Found:** a planted symbolic link in a `managed_config` folder or at a certificate path let a
  local user get the root agent to overwrite any file (local privilege escalation); 500s on
  non-numeric delivery IDs; the agent read API answers and downloads without limit; every HTTP
  client in the project followed HTTPS→HTTP redirects with credentials or backup data.
- **Behaviour decisions:** a link where the agent manages a file is an error, not followed, even if
  it points inside the folder (simplest rule to explain and audit). Same-server redirects stay
  allowed for the agent's API (reverse proxies use them); downloads may redirect to another server
  (a CDN) but never off TLS.
- **Limits:** Windows folder ACLs aren't checked; rate limits are still per sign-in only.
- **Verified:** `go vet ./...`, `go test ./...`, gofmt, the tests and mutations listed in the
  backlog entry.

### 2026-12-10 — P2-8 audit integrity (done)

- **What changed:** the activity log's head is signed hourly (and after retention) as a checkpoint
  chained to the previous one, with a key derived from the signing key. Checkpoints are events, go
  to an optional folder, and can be pulled and checked from another machine (`armadactl audit
  checkpoints --save`). `armadactl audit verify` recomputes the whole chain off the server against
  the saved copy. Events can be forwarded to a SIEM over RFC 5424 syslog (TLS), resuming from a
  stored position.
- **Behaviour decisions:** the audit key is derived rather than stored so backups and restores need
  no change and it signs nothing else. The server never appends to a checkpoint file from another
  history (after a restore) and `--save` never overwrites: the mismatch is the evidence. A
  rewrite re-signed with the server's own key is accepted by the server's own checks (it can't know
  better); the docs and setup check say a copy elsewhere is what matters.
- **Limits:** TCP syslog can't confirm delivery (webhooks can); events after the newest copied
  checkpoint aren't attested.
- **Verified:** `go vet ./...`, `go test ./...`, upgrade test (migration 33), docs test, dashboard
  smoke, the tests and mutations listed in the backlog entry.

### 2026-12-10 — P2-7 device identity: copied-key detection (done; P2-7b deferred)

- **What changed:** agents number their heartbeats (an epoch saved durably before the first check-in
  of each run, plus a counter). The server keeps the highest number per device (migration 32) and
  puts a device's identity in question after two check-ins numbered below it within a day, or when
  its machine ID or serial changes: event, `device_identity` alert condition, dashboard banner,
  runbook. `-device-clone-action block` refuses every copy until an admin clears it (step-up,
  reason, new key by default so only one copy keeps working). `armadactl devices clear-identity`.
- **Found on the way:** the agent's state file kept an old value for any `omitempty` field that was
  empty when it listed known fields, mistaking it for one written by a newer agent; the new epoch
  was silently lost on save. Known fields are now read from the struct tags.
- **Behaviour decisions:** one out-of-order check-in is tolerated (a retried request, a restored
  backup); alert is the default, block is opt-in because a false positive takes a device offline.
  Restoring a machine from an image of an enrolled device looks like a copy; the agent docs say to
  enroll images on first boot.
- **Deferred then, done on 2026-12-25 (P2-7b):** keys bound to hardware.

### 2026-12-10 — P2-2 installer trust (done)

- **What changed:** `armadactl installer` writes install scripts that don't trust the server at
  install time: the agent version and per-platform digests come from signed manifests verified
  against the owner's pinned release root, the script text comes from `armadactl`, and the root is
  pinned in the device's config. The stock `install.sh`/`install.ps1` take the same pins from the
  environment, require HTTPS (except localhost or `ARMADA_ALLOW_HTTP=1`) and can download and
  verify without installing. The agent download takes a `version`. The `.deb` writes
  `release_root` too. Install scripts moved to `web/installer` so `armadactl` can embed them.
- **Found on the way:** `${var:+...}` with double quotes inside a heredoc loses the quotes, so the
  first version wrote invalid JSON; caught by running the config block for real. The stray
  "Admin API." duplicate comment in the router was removed.
- **Behaviour decisions:** the installer pins one version; a newer release doesn't break it (the
  device installs the pinned version and updates itself through release trust). `--trust-server` is
  allowed but labelled. A server URL can still be overridden on the device (it may use another
  name); the pins can't.
- **Limits (documented):** the stock one-liner still trusts the server; GitHub release artifacts
  aren't signed; `install.ps1` can't run here, so its pinned path is covered by the Platforms
  workflow on a Windows VM, not locally.
- **Verified:** `go vet ./...`, `go test ./...`, the installer tests listed in the backlog entry with
  mutations, the `.deb` postinst test.

### 2026-12-10 — P2-1 release trust (done)

- **What changed:** new package `internal/trust` with three signed document types (root,
  delegations, release manifest). The server stores the root chain and delegations, serves them to
  agents, accepts manifests with uploads and signs them itself only when the root delegates its key.
  Agents keep `trust.json`, trust the server's first root or a pinned `release_root`, follow root
  rotations, and refuse releases without a valid manifest once they have a root. A per-package
  security version stops rollbacks. `armadactl trust` runs the key ceremony; the dashboard shows the
  state and warnings; the setup check fails on missing or expired delegations.
- **Found on the way:** signing the exact bytes made documents fragile (pretty-printing, Go's HTML
  escaping of `<`), so signatures and hashes now cover canonical JSON. The trust cache was cleared
  after the PUT handlers built their reply, so they answered with stale state; cleared right after
  the write now. A key listed under a made-up ID was accepted; IDs must match keys.
- **Behaviour decisions:** trust on first use by default (pinning is one config line, printed by
  `trust init`), because requiring a pin would break every existing install. The trust file is
  separate from the device state so a re-enrollment or damaged state can't fall back to the old
  check; a damaged trust file fails closed. The security floor is raised before install, so a
  failed install can't be used to roll back. The root has no expiry; delegations expire (180 days
  by default) and can be renewed with the same keys. The server's key may be delegated to keep
  dashboard uploads working; leaving it out is the strict setup.
- **Limits (documented):** Android agent and older agents check only the server's signature;
  losing too many root keys needs a manual reset on each device; expiry uses the device clock.
- **Verified:** `go vet ./...`, `go test ./...`, `-race` on the trust, agent, server and CLI tests,
  the browser smoke (root and delegations signed by Node, server-signed manifest shown), upgrade
  test from 5 earlier releases (migration 31), docs links; mutations listed in the backlog entry
  caught.

### 2026-12-10 — P2-6 customer isolation (done)

- **What changed:** an authorization matrix test over every API route (`authz_matrix_test.go`); the
  customer label (`-customer-label`, default `customer`) can no longer be changed by label edits,
  bulk operations or imports, only by `POST /api/v1/devices/{id}/transfer` (admin, `access`
  permission, step-up, reason). A transfer cancels actions the device hasn't received and is logged
  as `device.transferred`. Migration 30 adds `devices.customer_since`; client accounts see a
  device's records only from then on. CLI `armadactl devices transfer`; dashboard **Move to another
  customer…** on the device page (`/me` now tells the dashboard the label key).
- **Found on the way:** an RMA swap copied labels onto the replacement, so a device owned by another
  customer could be moved in without a transfer, and a spare (perhaps a returned unit) brought its
  earlier history to the new customer. Now a replacement owned by another customer is refused, and
  every customer change (transfer, first customer, swap) restarts what client accounts see.
- **Behaviour decisions:** removing a device from its customer is a transfer too (it hides the device
  from them). Giving a customer-less device its first customer stays an operator task (enrollment
  tokens and pre-registration usually set it). Fleet-wide staff keep the full history. The old
  customer loses the device's history (export first; documented).
- **Limits (documented):** aggregate data (customer reports, fleet charts) isn't split at the
  transfer; actions already handed to the device finish and their results are fleet-staff only;
  client scopes built on other labels (`site=`) are still editable by fleet operators; the matrix
  checks IDs in paths and list responses, not IDs inside request bodies (handlers check those).
- **Verified:** `go vet ./...`, `go test ./...`, the browser smoke (transfer step, client view),
  upgrade test from 5 earlier releases, docs links; mutations listed in the backlog entry caught.

### 2026-12-10 — P2-5 granular permissions (done)

- **What changed:** grants (and group mappings) can carry an allow-list of permissions: `actions,
  logs, screenshots, exec, wipe, releases, deploy, approve, certs, config, audit, access`. The role
  stays the gate on every route; the permission is checked on top of it, by one route table
  (`routePermissions`) for routes with a fixed permission and in handlers where it depends on the
  request (action type, approve vs. other deployment operations, command fixes and checks,
  attachment type, support bundles).
- **Behaviour decisions:** an empty list means everything the role allows, so existing users keep
  their access; least privilege is opt-in (an owner decision to tighten defaults would break
  existing accounts). A permission counts only on the grant that gives the needed role, so grants
  can't be combined into more than any one of them allows. Admin-only routes not in the table
  (backups, signing key, setup check) stay role-only. Command self-healing fixes and command checks
  now need a step-up too (they were a way around P2-4).
- **Interfaces:** `permissions` on grants, group mappings and `GET /me`; `x-armada-permission` in
  OpenAPI; `armadactl users set --grant ROLE/PERM+PERM`, `groups map --only`, `whoami`; dashboard
  Permissions box in Access and group mappings.
- **Tests:** `permissions_test.go`; browser smoke saves permissions through the Access editor. Eight
  mutations (each check removed in turn) are caught; the first version of the tests missed one
  (dropping the role condition in the per-device check) and a case was added for it.
- **Limits:** action output in a device's action list is still visible to anyone who can see the
  device (a user without `logs` can read logs someone else fetched). Scheduled actions run with the
  operator role of their scope, not the author's permissions; the author's permission is checked
  when the schedule is created, changed or run now.

### 2026-12-10 — P2-4 step-up authentication (done)

- **What changed:** sessions record when the person last proved who they are (`verified_at`,
  migration 29; sign-in counts). Sensitive operations made with a session older than
  `-step-up-window` (10m) get `403 step_up_required` listing the methods this user has. The user
  confirms with a password, a 6-digit authenticator code, a passkey (ceremony bound to the
  session) or single sign-on with forced re-authentication (`prompt=login`, `max_age=0`, and the
  callback refuses an `auth_time` from before the request). The dashboard's `api()` shows
  **Confirm it's you** and retries the request once; passkey registration now goes through `api()`
  too. The old fixed 15-minute check for adding a passkey became a step-up with a 15-minute floor
  that stays even when step-up is off.
- **Guarded:** Android wipe, `exec` (instant, bulk, scheduled), bulk operations above
  `-step-up-bulk-devices` (25, counted from the request's `expect`), personal and SCIM token
  creation, passkey add/remove, users create/change/delete, group mappings, sites and site tokens,
  offboarding. Everyday operations (reboots, rollouts, freezes, maintenance) are not.
- **Behaviour decisions:** only dashboard sessions are asked. Personal API tokens and the admin
  token are exempt: they are made for scripts and can't answer a prompt, and creating a personal
  token itself needs a step-up. Recovery codes don't count (they are for losing the phone, and
  using one up for a step-up would be a surprise). Failures count towards the sign-in throttle and
  a success clears the user's counters.
- **Tests:** `stepup_test.go` (each method, throttling, every guarded route, off, passkey floor,
  SSO re-auth and stale `auth_time`); race detector on step-up, passkey and SSO tests; browser
  smoke (the smoke server uses a 3s window: dialog appears, passes the accessibility check,
  confirming creates the token). Mutations caught: unbinding the passkey ceremony from the session,
  not counting failed passwords, dropping the 15-minute passkey floor.
- **Found on the way:** the test helper `callAny` failed on an empty body when no output was
  wanted; it now skips decoding then.
- **Limits:** the window is per session, not per operation: one confirmation covers every
  sensitive operation for `-step-up-window`.

### 2026-12-10 — P2-11 durable event webhooks (done)

- **What changed:** event webhooks no longer use an in-memory channel (2000 entries, dropped when
  full or on restart, 4 quick retries). Events go through a database outbox like alert
  notifications. A fan-out reads new activity-log events after a stored cursor and, in one
  transaction, queues a delivery per matching enabled webhook and moves the cursor, so nothing is
  lost between recording an event and queuing it, and nothing is queued twice. Deliveries are
  per-webhook FIFO with one send in flight, retried with the `-notify-*` backoff and limits,
  dead-lettered and retryable. The notification outbox's dispatch loop was turned into a small
  shared runner (`outboxState.start/idle/launch`) used by both; it now also wakes at a retry time
  under a second instead of waiting for the next one-second tick.
- **Behaviour decisions:** the cursor starts at the newest event on upgrade (history is not
  replayed); a turned-off webhook gets no new events and holds waiting ones, and on re-enable those
  past their deadline are given up on rather than sent in a burst; auto-disable now counts
  deliveries given up on (each after its full retry allowance) rather than short retry bursts;
  vendor webhooks' deliveries are visible to admins only, like vendor channels.
- **Interfaces:** migration 28 (`hook_outbox`); API deliveries list/get/retry; `armadactl webhooks
  deliveries|retry`; dashboard Deliveries panel with Retry; metrics
  `armada_webhook_{queue_length,oldest_pending_seconds,dead_letters,attempts_total}`; setup check
  "Event webhooks"; `-notify-*` flag help covers webhooks.
- **Tests:** `hookoutbox_test.go` (restart + crash-window event, ordering/isolation, dead letters
  and retry with access checks, turned-off webhook, upgrade cursor) and the updated
  `TestEventHooks`; race detector on webhook and outbox tests; dashboard smoke shows a queued
  delivery retrying; manual run of the CLI against a live server (retry, dead letter, manual retry,
  404, metrics). Mutation: selecting every pending row instead of each webhook's oldest was caught
  (two requests in flight to one webhook).
- **Found on the way:** `TestCanaryNeedsVerifiedSuccess` flaked once (canary of 3: devices sharing
  the cutoff bucket widen the stage, as noted under P1-2). Fixed without loosening the gates: it now
  accepts 2 or more canary devices (never all), and any tied extras install alongside the first, so
  every gate message is still checked exactly. Verified with a forced 3-device canary and 30 runs.
- **Limits:** single server process (same as the notification outbox). Delivered rows are kept 3
  days, which at high event rates × many webhooks is the main growth of this table; pruning is
  hourly.

### 2026-12-10 — P2-3 cookie sessions and CSRF (done)

- **Before:** the dashboard kept its session token in `localStorage`; an XSS could copy it and use
  it elsewhere until it expired. No way to list or end your own sessions.
- **Design:** sign-ins (password, 2FA, passkey, SSO exchange) that send
  `X-Armada-Session: cookie` get the session in an `HttpOnly`, `SameSite=Strict`, `Path=/` cookie
  (`Secure` when the request came over HTTPS) and a CSRF token in the body instead of the token.
  The CSRF token is `sha256("armada-csrf\0" + session hash)`: stable for the session and across
  restarts, no new storage. `authenticate` falls back to the cookie when there is no bearer header
  (only `st_` session tokens); `guard` requires the CSRF header for cookie-authenticated
  non-GET/HEAD/OPTIONS requests. The dashboard keeps no session token; a typed-in token is kept in
  `sessionStorage` for the tab. Sessions are browser-session cookies (no expiry): the server's idle
  timeout still applies. `armadactl` and other bearer clients are unchanged.
- **Also:** `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{id|others}`, account card.
- **Limits:** script running in the page can still make requests as the user (it can read the
  CSRF token from memory); the change stops token theft, not XSS itself (the CSP is the defence).

### 2026-12-10 — P1-1 agent failpoints (done)

- `internal/agent/failpoint.go`: `fault(point)` calls a test hook stored in an
  `atomic.Pointer`; nil in production. Points: `stage`, `install`, `installed`, `record`,
  `reboot`, `reboot-finish`, `rollback`, `selfupdate-staged`, `selfupdate-pending`.
- `internal/agent/failpoint_test.go`: a shell-managed package whose version lives in a file. For
  each point: an injected error gives the expected outcome (failed, rolled back with the old
  version restored, "could not record"); a simulated crash (panic recovered by the test) is
  followed by a new agent on the same state directory, invariants are checked, and the update
  offered again installs. A/B updates: crash before reboot → next start reports `rolled_back`;
  crash after reboot before saving → next start reports one success; save error keeps the
  pending record. Self-update: a crash or error before activation never asks the supervisor to
  switch and leaves no pending record behind (a crash after saving it is reported `rolled_back`).
- **Bug found:** a crash after the install command but before the record made the retry use
  the half-installed version (from `version_command`) as `ARMADA_PREVIOUS_VERSION`, paired with
  the old version's artifact, so a failed retry "rolled back" to the new version. Now the
  recorded version stays the rollback target when the device already runs the target version;
  a version changed outside Armada is used with no artifact (`ARMADA_PREVIOUS_ARTIFACT` empty)
  instead of the artifact of a different version.

### 2026-12-10 — P1-2 restart mid-stage (done)

- `TestRestartMidStage`: a canary with one device verified and others installing; the server is
  closed and reopened on the same data directory. The stage, its start time and every device's
  progress are unchanged, the canary is the same devices (the widened stage cutoff is recomputed
  from progress records), no device outside it is offered the update, and the stage advances on
  the restarted server once the soak time and evidence are in. No code change was needed.
- Noted: stage widening is "at least `min_stage_devices`" because devices can share one of the
  100 buckets; `TestCanaryNeedsVerifiedSuccess` expects exactly 2 of 4 and can fail if two
  devices tie at the boundary (rare). The new test accepts at least 2.

### 2026-12-10 — P0-7 freezes and concurrency limits (done)

- **Before:** the only way to hold rollouts was to pause each deployment, or a maintenance window,
  which needs a selector and an end time and also holds alerts. Nothing limited how many devices
  updated at once beyond stage percentages.
- **Design:** `internal/server/freezes.go`. `rollout_freezes` (migration 27, JSON docs like
  maintenance). Active = not lifted and before `ends_at`. `decideUpdate` drops a new offer for a
  covered device (progress already recorded is left alone). A fleet-wide freeze also makes
  `evaluateDeployment` skip advancing (auto-pause on failures still happens), `startScheduled`
  skip, and manual `advance` return `409`. Limits: in flight = updates of running/paused
  deployments that are downloading/installing, or pending and offered within 15 min
  (`offerHold`); `Server.offerMu` makes check-then-record atomic. Lifted/ended freezes pruned
  after 100 days (never an active one). Metrics, CLI (`armadactl freezes`), dashboard panel on
  Deployments with a banner on each deployment.
- **Tests:** `internal/server/freezes_test.go`: validation; fleet freeze keeps an existing offer
  but makes no new one, shows on the deployment, refuses `advance`; lift (twice) resumes offers;
  scoped freeze by label; timed freeze ends; events; pruning keeps active freezes; engine holds
  stage advance and scheduled start until lift; 8 devices checking in concurrently with a fleet
  limit of 3 and 1 per site get exactly 3 offers, never 2 in a site (without the lock this gets 5
  or 6, checked); slot freed on success and after an unstarted offer expires; per-rollout
  `max_concurrent`; negative value refused. Dashboard smoke: freeze, banner on a deployment, lift.
  CLI checked by hand against a running server.

### 2026-12-10 — P0-6 deployment state machine (done)

- **Found:** every deployment write was an unconditional `UPDATE`, so an engine tick that read a
  deployment before an admin aborted it could save `running`/`paused` (or a new stage) over the
  abort. Device update reports only protected `succeeded`: a late `installing` could overwrite
  `failed` or `rolled_back`, and repeating `abort` returned `409`.
- **Design:** `internal/rollout/statemachine.go` holds the transition table (`CanMove`), which
  operations apply to which status and which are already done (`CheckOp`), and which device
  reports may change an update (`AcceptUpdateReport`). Migration 26 adds `deployments.revision`;
  `UpdateDeploymentState` writes only `WHERE revision = ?` and returns `store.ErrStale`
  otherwise. `saveDeployment` checks the transition, then writes. Operator operations re-read and
  re-check up to 5 times on a stale write (then `409`); the engine (`startScheduled`,
  `evaluateDeployment`) drops a stale decision until the next tick. Events are logged only after a
  successful write. Retry resets failed devices only after the state is saved.
- **Behaviour change:** repeating a done operation (`abort` twice, `pause` on paused, `resume` on
  running, `complete` on completed) returns `200` unchanged instead of `409`/re-saving; `resume` on
  a running deployment no longer restarts the soak clock.
- **Tests:** `internal/rollout/statemachine_test.go` (full transition matrix, op table, report
  matrix); `internal/server/statemachine_test.go`: engine decision from before an abort is refused
  without error or event; store `ErrStale`/`ErrNotFound`; idempotent pause/resume/abort with one
  event each; 8 goroutines of pause/resume racing 20 engine ticks (exercises the stale-retry path
  ~35 times a run), abort is final afterwards; late reports after `failed`/`rolled_back`/`succeeded`.
  Race detector clean.

### 2026-12-10 — P0-5 crash-safe agent self-update (done)

- **Platforms runs** on the branch at `8af5815`, all three hosted VMs (ubuntu, macos, windows)
  green: run 48632075220 (fresh 1.0.0: crashing 1.0.2 "went back to 1.0.1") and run 48632080920
  (`legacy_ref=bdeee37`, a pre-supervisor 1.0.0 replaced in place; crashing 1.0.2 "went back to
  the installed agent"). Hosted VMs only; no physical hardware.

- **Design:** the installed `armada-agent` is now a supervisor by default
  (`internal/agent/supervisor.go`, `cmd/armada-agent/main.go`): it runs the agent as a child from
  `state_dir/agent/slots/{a,b}` or from itself ("base"), and is never replaced by a self-update.
  The protocol is three files: `slots.json` (supervisor only), `activate.json` (agent → supervisor,
  written after the pending record in `state.json`), `confirm.json` (agent → supervisor, per boot
  ID, written after the first successful heartbeat and before the success report). Exit code 75
  asks for a restart. The supervisor stops the agent by closing its stdin (portable to Windows),
  then kills it after 30 s.
- **Rollback rules:** boots counted durably before each candidate start; 3 unconfirmed exits or no
  confirmation within `self_update_health_timeout` (10 min) → back to the previous slot with a
  recorded reason, which the returning agent reports as `rolled_back`. A changed launcher binary
  (package upgrade, reinstall) takes over. A damaged `slots.json` is set aside and the launcher runs.
- **Migration:** older agents replace the installed binary in place as before; the new binary
  starts as the supervisor. Verified by building 1.0.0 from `bdeee37` in the platform test
  (`ARMADA_PLATFORM_LEGACY_REF`).
- **Tests:** `internal/agent/supervisor_test.go` runs copies of the test binary as fake agents:
  healthy promotion (twice, alternating slots), immediate crash ×3 → rollback, hang and
  ignore-stop → deadline rollback and kill, boot count surviving supervisor restarts, refused
  activations (missing binary, bad slot name), reinstalled launcher wins, damaged record; agent
  side: slot staging + pending record + activation before restart, wrong-version binary refused,
  rollback report carries the supervisor's reason, no success report if the confirmation can't be
  written. Race detector clean (×4). `internal/platformtest` (direct mode, real binaries, real
  server, Linux): enroll, restart in place, update to 1.0.1, crashing 1.0.2 rolled back with
  "exited 3 times without reporting healthy", still 1.0.1 online; same with the legacy 1.0.0.
- **Found on the way:** the first version deadlocked when the supervisor's log and the agent's
  output shared a locked writer (as in `main`); unit tests passed a plain buffer and missed it.
  The platform test caught it. Fixed, and the promotion test now uses the same wiring.
- **Behaviour changes:** `armada-agent -version` reports the installed binary, not the running
  slot (the platform test now asserts the installed binary is unchanged after a self-update). On
  Windows, `restart-agent` no longer restarts the service process. The Platforms workflow gained
  a `legacy_ref` input and a crashing-release step.
- **Limits:** not yet run on macOS and Windows (Platforms workflow). A release healthy for the
  deadline that breaks later isn't rolled back by the supervisor. Two copies of the binary are kept
  in the state directory.

### 2026-12-10 — P0-4 durable notification outbox (done)

- **Store:** migration 25 `notification_outbox` (frozen fingerprint `8c11e96e801b`), partial
  unique index on `dedupe_key WHERE status='pending'`. `internal/store/outbox.go`:
  `QueueNotification`, `DueNotifications` (each channel's oldest pending row, if due),
  `RecordDeliveryAttempt`, `RetryNotification`, `ListNotificationDeliveries`,
  `NotificationOutboxStats`, `PruneNotificationOutbox`.
- **Server:** `internal/server/outbox.go` replaces `notifyLoop`/`enqueueNotification`. A
  dispatcher wakes on enqueue or every second, starts one goroutine per idle channel with work due
  (capped by `NotifyWorkers`), records each attempt, backs off with jitter, dead-letters past
  `NotifyMaxAttempts`/`NotifyMaxAge`. `Close` cancels sends in flight; those aren't recorded as
  attempts and are sent after the restart. Outbox timing uses wall-clock time, not `s.now`, so
  tests that move the engine clock don't stall delivery (and there's no data race on `s.now`).
- **Surfaces:** API (`/api/v1/notifications…`), CLI (`armadactl notifications`), dashboard
  (Monitoring → Notification delivery, Retry / Retry now), setup check (given-up notifications in
  the last day; backlog over 15 min), metrics, prune in the hourly retention pass.
- **Behaviour change:** `alert.delivery_failed` is now logged when a notification is given up on
  (after up to 24h of retries), not after three quick failures. The setup check's wording changed
  accordingly (`setupcheck_test.go` updated; it now also tests the backlog warning).
- **Tests:** `internal/store/outbox_test.go` (ordering, dedupe, backoff head-of-line, dead letter,
  retry, conflicts, stats, prune); `internal/server/outbox_test.go`: restart mid-send redelivers
  once with the same delivery id path, a hanging channel doesn't delay another, dead-letter after 3
  attempts with backoff gaps and a constant `X-Armada-Delivery`, access (viewer can't see or retry
  vendor channel notifications), manual retry, order (resolved never overtakes firing) and dedupe,
  alert engine → outbox. Race detector clean on alert/channel/outbox tests. Dashboard smoke test
  now waits for the failing smoke channel's notification to show as retrying and clicks Retry now.
- **Found on the way:** `api.HeartbeatRequest` wasn't gofmt-formatted after P0-3; fixed.
- **Limits:** single server process only (no lease across servers; see scaling.md). Event
  webhooks kept their own in-memory queue until P2-11. Scheduled report emails are sent directly.

### 2026-12-10 — P0-3 durable remote actions (done)

- **Server:** migration 24 adds `attempts`, `dispatched_at`, `acked_at`, `expires_at`, `acks` to
  `actions`. `store.ClaimActions` (lease-based redelivery only for agents announcing
  `action-ack`), `AckActions`, `SweepActions` (expired / unknown, run every engine tick, logs
  `action.expired` / `action.unknown`, fails a waiting certificate renewal), `CompleteAction`
  (duplicate results are no-ops; late results replace `unknown`). New flags `-action-ttl`,
  `-action-result-timeout`; request field `expires_in_seconds`; agents may report `unknown`.
- **Agent:** `internal/agent/actions.go` journal; capability announced in every check-in; ack
  endpoint 404 from older servers is ignored.
- **Surfaces:** dashboard and CLI treat `running` as pending; `expired`/`unknown` shown as
  outcomes. Docs: [api.md#action-delivery](api.md#action-delivery), server flags, agent state.
- **Compatibility:** older Go agents and the current Android agent send no capability and keep
  once-only delivery; their unanswered actions become `unknown` instead of staying `sent` forever.
- **Tests:** `internal/store/actions_test.go`, `internal/agent/actions_test.go` (a fault-injecting
  proxy in front of a real server: dropped heartbeat response, blocked ack, blocked/dropped result,
  restart mid-action, legacy agent), `internal/server/actions_delivery_test.go`.
- **Not done here:** the Android agent's journal (backlog P3, Android parity).

### 2026-12-10 — P0-2 transactional agent state (done)

- **State store** (`internal/agent/state.go`): `update` mutates a deep copy and publishes it only
  after `writeFileDurable` (tmp + fsync + rename + directory fsync; Windows skips the directory
  sync, filesystems that can't sync a directory are tolerated). `state.json.bak` refreshed after
  each commit. Corrupt primary → backup → fresh state with salvaged identity; damaged files kept.
  Unreadable (I/O, permission) is still a hard error. `schema` field; unknown top-level fields kept.
- **Install path:** success recorded before it is reported (retried; failure reported honestly);
  stale artifact removed after the commit; rollback in `installPackage` and after a reboot update
  use `context.WithoutCancel` + their own timeout. Reboot-update completion is one commit
  (installed record + clear pending + outbox), retried at the next start if it fails.
- **Found on the way:** `flushOutbox` replaced the outbox with the undelivered snapshot, dropping
  any report queued while it was sending; it now removes only what was delivered.
- **Decision:** a missing `state.json` is not restored from the backup — deleting it is the
  documented way to re-enroll a device.
- **Tests:** `internal/agent/state_test.go` (write failure leaves memory and disk unchanged,
  corrupt variants, both-corrupt salvage, unreadable is an error, unknown fields kept, outbox
  removal, install success needs a durable record, rollback under a cancelled context — verified
  to fail on the old code), doctor test for damaged state.

### 2026-12-10 — P0-1 evidence-based rollout progression (done)

- **Engine:** `rollout.Evaluate(d, elapsed, cohort)` replaces the time-only check. New
  `internal/rollout/progression.go`: `Tally` (per-device buckets), `StageCutoff` (small-fleet
  widening), `Gates` (soak, cohort, successes, completion, unresolved), rollback/offline pauses.
  The server builds the cohort per tick (`internal/server/progression.go`); a held stage reads
  `blocked: <gate>: <detail>` and logs `deployment.blocked` once.
- **Manual advance:** 409 with the unmet gates; admin override with a reason, logged as
  `deployment.override`; approval still required.
- **Surfaces:** `progression` in `GET /api/v1/deployments/{id}`; gates and breakdown on the
  deployment page; `armadactl deployments get` prints them; `advance --override --reason`; new
  `create` flags. Docs: [server.md#rollout-progression](server.md#rollout-progression).
- **Behaviour change:** existing tests that advanced an empty canary on time alone
  (`TestStagedRolloutAcrossFleet`, `TestRolloutNeedsSecondPerson`) now assert the stage is held
  and advance only after canary devices report the new version. No assertion was weakened.
- **Found on the way:** the customer-picker bar's muted text was 4.39:1 on its tinted background
  (WCAG AA needs 4.5); fixed. Caught by the a11y check on the newly-tested deployment page.
- **Tests:** `go vet ./...`, `go test ./...` pass; `scripts/ci.sh dashboard` passes (smoke test
  now checks the gates on a deployment page).
- **Limits:** the widened cutoff is kept in memory; after a restart it is recomputed (devices
  already offered the update stay in the cohort via their progress record). Query cost per heartbeat
  is unchanged except one cohort computation per deployment stage (backlog P4 item on heartbeat
  query amplification still applies).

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
