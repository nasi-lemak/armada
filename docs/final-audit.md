# Final audit (December 2026)

This audit closes the programme in [improvement-backlog.md](improvement-backlog.md). It checks
where Armada stands against its brief: a safe, secure, reliable fleet manager that one person can run
as a single binary with SQLite, with no mandatory infrastructure. For each claim it gives the
evidence, mostly a named test or a measurement. It says plainly what wasn't done or couldn't be
verified here.

Day-to-day evidence is in [implementation-progress.md](implementation-progress.md), and the
verdicts in [production-readiness.md](production-readiness.md).

## Scenarios

Each scenario was run as written, against real binaries or a real server, unless marked
otherwise. "Hosted VM" means GitHub's Ubuntu, macOS and Windows runners. Nothing here was run on
physical devices.

| # | Scenario | Evidence | Result |
|---|---|---|---|
| 1 | Enroll a device with a token; the token's limits hold | `TestEnrollmentTokenLimits`, Platforms workflow (hosted VMs) | ✅ |
| 2 | Staged rollout to a fleet; a stage advances only on verified successes | `internal/rollout` tests, `TestEndToEndPackageUpdateAndRollback` | ✅ |
| 3 | An empty or all-offline canary does not promote a release | P0-1 tests in `internal/rollout` | ✅ |
| 4 | A failing release is rolled back on the device; the rollout pauses at its failure limit | `TestEndToEndPackageUpdateAndRollback`, `TestDeployEndToEnd` | ✅ |
| 5 | Power is cut (failpoint) at each step of an install, a reboot or a self-update | `TestInstallFailpoints`, `TestRebootFailpoints`, `TestSelfUpdateFailpoints` | ✅ (simulated) |
| 6 | A new agent release crashes or hangs on start; the supervisor rolls it back | `TestSupervisorRollsBack*`, Platforms run on Linux, macOS and Windows | ✅ hosted VM |
| 7 | Agent state file corrupted; one copy or both | `TestStateCorruptPrimaryFallsBackToBackup`, `TestStateBothCorruptStartsFreshKeepingIdentity` | ✅ |
| 8 | The server restarts in the middle of a canary stage | `internal/server/restart_test.go` | ✅ |
| 9 | A remote action's response is lost, delivered twice or interrupted by a restart | `TestActionLostResponseRedelivered`, `TestActionDuplicateDeliveryRunsOnce`, `TestActionInterruptedByRestart` | ✅ |
| 10 | A notification channel is down for hours; alerts survive a restart | P0-4 outbox tests | ✅ |
| 11 | The server is taken over: can it ship code? | `TestReleaseTrustEndToEnd` (no without a delegated key), `TestUpdateRejectsBadSignature` | ✅ with release trust |
| 12 | A signed old release is replayed (rollback attack) | Anti-rollback in `TestReleaseTrustEndToEnd` | ✅ |
| 13 | Root key rotation reaches devices and air-gapped sites | `TestReleaseTrustEndToEnd`, `TestOfflineBundle` | ✅ |
| 14 | An installer is swapped in transit or on the server | `TestPinnedInstaller`; Platforms run 48660024350 | ✅ |
| 15 | One customer's operator tries every route on another customer's devices | `TestAuthorizationMatrix` (P2-6) | ✅ |
| 16 | A dashboard session is stolen through CSRF; a sensitive action runs without recent sign-in | P2-3 and P2-4 tests | ✅ |
| 17 | Every write route gets an endless or gzip-bomb body | P2-9 route sweep | ✅ |
| 18 | The activity log is edited or truncated | `TestAuditCheckpoints`, `TestAuditTruncation` | ✅ |
| 19 | A device's credentials are copied to another machine | `TestCopiedIdentityIsCaught` | ✅ detection |
| 20 | A release archive tries to write outside its folder | `TestDeployUnpackRefuses` (seven unsafe archives) | ✅ |
| 21 | A site cache serves a tampered file, or stalls | `TestSiteCache*` | ✅ |
| 22 | A dead device is replaced by a spare and restored | `TestReplaceAndRestore` (real server, two real agents) | ✅ |
| 23 | An air-gapped site receives releases; the bundle is tampered with | `TestOfflineBundle`, `TestOfflineBundleTampering` (17 kinds) | ✅ |
| 24 | A disk is about to fill or fail; the server predicts it | `TestForecastsFromHistory`, `TestForecastSeverityMatchesShownDays` | ✅ |
| 25 | Configuration kept in a file, planned and applied | `TestDeclarativeConfig` | ✅ |
| 26 | Back up, lose the server, restore | `TestBackupRestore`, `TestRestoreAndVerifyBackup`; S3 against a real gateway in CI | ✅ (folder and S3 gateway) |
| 27 | Upgrade a server from each older release's database | `TestUpgrade` (CI "Upgrade from older releases") | ✅ |
| 28 | 10,000 and 25,000 devices on one server | `tools/loadtest` ([operations.md](operations.md#capacity)) | ✅ 10,000; 25,000 with slow tails |
| 29 | An operator uses the dashboard end to end in a browser | CI "Dashboard (browser)" | ✅ |
| 30 | Android device as Device Owner | `TestAndroid` on emulators with Android 10 to 16 (Platforms run 51010766101, after this audit) | ◐ emulator; no hardware attestation, licenses or QR scan |
| 31 | BLE peripheral firmware update | `TestEndToEndPeripheralFirmware` against a simulated peripheral | ◐ simulated |
| 32 | Two server replicas behind a load balancer | Not built | ❌ (design only) |

## 1. Executive summary

Armada is ready for **supervised pilots** of up to about 10,000 Linux, macOS and Windows devices on
one server. The work on deployment safety, recovery, security and operations is done, and each
part is tested against real binaries. It is **not** ready for large unattended fleets yet, for
three reasons: nothing has run on physical hardware, the Android agent has run only on emulators,
and there is no high availability. The owner still has to choose a versioning policy and hold a root-key ceremony before the first release.

## 2. Scope and method

- **Started from** an audit of the code as found (Phase 0 in the progress log). Nine findings were
  verified in the code before any fix ("Verified findings" in the backlog).
- **Order of work:** P0 (deployment safety), P1 (fault injection), P2 (security), P3 (production
  verification), P4 (operations), P5 (advanced operations), P6 (scale) and P7 (release
  preparation).
- **Each item** was built, tested against real behaviour, checked with mutations where it guards
  something, documented, and pushed.
- **Constraints kept throughout:** one binary, SQLite, no mandatory infrastructure, older agents
  still work, and no weakened tests.

## 3. Architecture as built

- **Server:** one Go binary with SQLite (WAL mode). It has one writer connection and four
  read-only ones, and serves the dashboard and the API.
- **Agents:** Go on Linux, macOS, Windows and FreeBSD; Kotlin on Android. On the Go platforms a
  supervisor keeps a rollback slot for the agent itself.
- **Durable work** lives in the same database: the notification and webhook outboxes, and action
  leases.
- **Release trust** is TUF-like: offline root keys sign delegations, delegated keys sign
  manifests, and devices check them.
- **Decision records** ADR-1 to ADR-7 are in [architecture.md](architecture.md).
- **No new infrastructure was added.** Optional extras stay optional: S3 for backups, a SIEM,
  SSO, site caches and a central server.

## 4. What changed

- **Size of the work:** 82 commits since 2026-12-10, about 54,000 lines added and 7,000 removed
  across 360 files. The repository has 458 Go test functions in 31,700 lines.
- **Status by phase:**
  - P0 to P5 are done.
  - P6 is done for one server; multi-replica is design only.
  - P7 is done apart from the owner's decisions.
- **Itemised changes:** in [CHANGELOG.md](../CHANGELOG.md).

## 5. Deployment safety and recovery

- **Rollouts:**
  - Stages advance on evidence: verified successes, completion, and limits on failures,
    rollbacks and offline devices.
  - Deployments follow an explicit state machine.
  - Rollouts can be frozen fleet-wide or per scope, with concurrency limits.
- **The agent:**
  - Its state is written copy-on-write with fsync and keeps a known-good backup.
  - An install counts as successful only once that has been recorded durably.
  - A rollback runs even after the install was cancelled.
- **Self-updates** go through A/B slots under a supervisor that the update never replaces.
- **Remote actions** have leases, acknowledgements, expiry and a journal on the agent, so each runs
  once.
- **Structured deployments** (P5-6) replace install scripts with an atomic link switch, built-in
  health checks and automatic switch-back.
- **Evidence:** scenarios 2 to 10, and fault injection at every step (P1).

## 6. Security

- **Threat model:** 29 threats are listed in [threat-model.md](threat-model.md).
  - 18 are mitigated (✅).
  - 11 are partly mitigated (◐), each with the residual risk stated.
- **Key changes:**
  - release trust with anti-rollback;
  - pinned installers;
  - cookie sessions with CSRF protection and step-up confirmation;
  - granular permissions;
  - customer isolation enforced on every route;
  - a hash-chained activity log with signed checkpoints;
  - detection of copied device credentials;
  - bounded input on every route;
  - a hardened systemd profile;
  - safe unpacking;
  - signed offline bundles.
- **Partly covered:**
  - stolen enrollment tokens: they expire and have use limits, but aren't bound to a device by
    default;
  - device keys can be bound to a TPM or the Android Keystore (P2-7b), but that is opt-in on Linux and
    Windows, not possible on macOS, and not yet tried on physical hardware;
  - the agent runs as root by default. On Linux it can run as an ordinary user (`run_as`, P2-10b);
    macOS and Windows have no such split;
  - XSS is limited by a CSP, not ruled out;
  - SSRF: customer webhooks may only reach public HTTPS hosts, but staff-configured webhooks can
    reach internal hosts by design.

## 7. Reliability and fault tolerance

- **Server:**
  - Notifications and webhooks are durable, with backoff and dead letters.
  - The engine's ticks survive restarts.
  - Stale reports can't overwrite finished states.
- **Agent:**
  - Offline devices queue their results and resume interrupted downloads.
  - A hung health check is cut off.
  - Self-healing fixes are checked again after they run.
- **Evidence:** the P0 and P1 tests (scenarios 5 to 10).

## 8. Data integrity, backups and upgrades

- **Migrations** only append, and opening each older release's data is tested in CI.
- **Backups** are encrypted to an age recipient. They go to a folder or S3-compatible storage, the
  latter tested against a real S3 gateway in CI. Restore is rehearsed in tests.
- **Production profile:** `-profile production` refuses to start without encrypted backups.
- **Gaps:** backups include the server's signing key, and encryption is optional on the standard
  profile.

## 9. Performance and capacity

- **10,000 devices:**
  - 99% of check-ins answer within 15 ms;
  - 0 errors;
  - about half a core.
- **25,000 devices:**
  - after P6, 99% within 21 to 626 ms, where it had been 0.7 to 2.6 s;
  - memory 0.4 GB, where it had been up to 2.4 GB.
- **The cause of the stalls** was every check-in sizing a newly started rollout stage at the same
  time. It is now done once.
- **How it was measured:** on one 4-vCPU machine with the load generator alongside, so the numbers
  are pessimistic. Each build was run three times, alternating. Details are in
  [operations.md](operations.md#capacity).
- **Not measured:** 50,000 devices, separate load machines, or your hardware.

## 10. Platforms and compatibility

- **Linux amd64:** the reference platform, run on hosted VMs with the full and hardened profiles.
- **macOS, Windows and Linux arm64:** run on hosted VMs, covering install, service, self-update and
  supervisor rollback. Linux arm64 was added to the Platforms workflow in this audit.
- **Every Go test, natively:** the Platforms workflow now runs the whole suite on each machine.
  Every machine has now passed it: Windows, Linux amd64 and Linux arm64 from run 48842152245,
  and macOS in run 48847163530, the first macOS run with the webhook fix below. In that run,
  arm64 failed the push test. The cause was a precision bug in the test, now fixed (see section 13). Run 48849315424
  was the first with every machine green in the same run: all five jobs, and the whole suite on
  four.
- **Compiled only:** armv7, 386, riscv64, Windows arm64 and FreeBSD.
- **Android:** builds, its unit tests and lint pass. It checks signed manifests like
  the Go agent (added after this audit, 2026-12-22). The first emulator run, the same day, found
  that app updates failed on every version tried (see section 13); fixed, and green on five
  versions. It hasn't run on a physical device.
- **Older agents** keep working with this server; see the protocol section in
  [compatibility-matrix.md](compatibility-matrix.md).

## 11. Operations and observability

- **Metrics:** Prometheus metrics for the engine, the outboxes and backups.
- **Server:** a setup check warns about risky settings, and there is a runbook in
  [operations.md](operations.md).
- **Agent:** `armada-agent doctor` checks a device's setup.
- **Support and incidents:**
  - support bundles;
  - remote tunnels, refusable on the device;
  - incident and attention views;
  - health forecasts;
  - a vulnerability inventory from OSV data, imported offline or (opt-in) updated daily, with alerts
    for new serious ones, and (opt-in per device) installing the fixes.
- **Multi-server:** sites report to a central server, or are imported from snapshot files when
  air-gapped.

## 12. Product and user experience

- **The dashboard** covers the whole workflow, with a browser test in CI.
- **The CLI** covers the same API and adds `--json` to every command.
- **Declarative configuration:** `plan` and `apply`.
- **Lifecycle:** spares, repairs, replacement and restore.
- **Planned servicing** (added after the audit): plans, due dates, checklists, service history and
  warranties; see [servicing.md](servicing.md).
- **Pilot guide:** [pilot.md](pilot.md) lists what a pilot still has to verify on its own
  networks and devices.

## 13. Testing and verification

- **CI on every push:**
  - gofmt and vet;
  - race tests;
  - cross-builds;
  - govulncheck;
  - upgrades from older releases;
  - S3 against a real gateway;
  - the dashboard in a browser;
  - the Android build.
- **Platforms workflow:** run by hand on hosted Linux (amd64 and arm64), macOS and Windows, with
  the whole Go suite on each.
- **The first native runs found six product bugs,** all fixed with a test that fails on the old
  code:
  - `armadactl trust delegate --key` cut a Windows path at its drive letter;
  - a resumed agent download on Windows couldn't be cut back to size;
  - the network check named refused and unreachable connections in Linux wording only;
  - a WebSocket tunnel's close code was lost on Windows when data was still arriving;
  - a request the client gave up on was logged as an internal error;
  - events logged in the first moments after the server started could be skipped by webhooks.
- **The first emulator runs (2026-12-22) found two bugs that stopped every Android app update:**
  - on Android 11 and later the agent couldn't see the apps it installed, and reported each update
    as failed;
  - on Android 10 it couldn't read an APK's certificates, and refused it.
    Only a busy macOS runner showed it; on Linux the race was nearly always won.
  - One test was itself wrong: the push test compared the server's last-seen time, kept to the
    millisecond, with the nanosecond of the wake. On a quick machine the agent answered within
    that millisecond, and the answer read as older than the wake. The test now also checks that
    the agent sent a new heartbeat, and a mutation that answers the wake without waking the agent
    is caught.
  The runs also found Linux-only assumptions in about 25 tests. These were made portable, or
  skipped only where the feature doesn't exist (Unix file modes on Windows, systemd off Linux).
- **Mutation testing:**
  - Mutations were run against each safety and security check added in this programme.
  - A mutation that survived led to a new test, not a weaker one. There are examples in the
    progress log, such as five for offline bundles.
- **This audit's regression pass:**
  - the full suite and race tests passed;
  - it found two executables committed to the repository, now removed and refused by CI;
  - it found two table rows rendered wrongly in the docs, now fixed, with a test of every
    table's shape;
  - it found a stale note on S3 testing, now corrected.

## 14. Release engineering and supply chain

- **Actions** are pinned to commits.
- **Every release gets:**
  - an SPDX SBOM built from the binaries' build information;
  - SLSA provenance attestations for each file and for the image;
  - SECURITY.md, CONTRIBUTING.md and CHANGELOG.md alongside.
- **Rehearsal:** the Release workflow can now be run by hand. It builds everything, including both
  image architectures, without publishing anything. Its first run (48829436539) passed, with the
  publishing steps skipped.
- **Not yet exercised:** attesting and publishing run only on a version tag, and none has been
  pushed.

## 15. Production-readiness verdicts

See [production-readiness.md](production-readiness.md) for the full table.

- **Pilot-ready:**
  - the server on Linux;
  - agents on Linux, and on macOS and Windows (hosted VMs only);
  - staged rollouts, remote actions and alerts;
  - sign-in, customer isolation and release signing (after a key ceremony);
  - the activity log;
  - air-gapped sites;
  - capacity to 10,000 devices.
- **Experimental:**
  - Linux on 32-bit ARM;
  - Android;
  - BLE peripherals.
- **Not available:** PostgreSQL and HA.

## 16. Known limitations and risks

| Limitation or risk | Where it stands |
|---|---|
| No physical hardware validation | VMs and simulations only |
| Android | Emulators only: no physical device, hardware attestation or license run |
| High availability | One server only. A failed host is recovered from backup, so the RPO is the backup interval. |
| Agent privileges | Runs as root by default; the hardened profile is opt-in |
| Device keys | Hardware-bound on Android, and on Linux and Windows with `hardware_key` (opt-in). Otherwise a file: copies are detected, not prevented |
| Load beyond 25,000 devices | The single SQLite writer is the limit (see [scaling.md](scaling.md)) |
| Releases | None published yet; the attestation path is unexercised |

## 17. Decisions needed from the owner

1. **Licence.** Decided after this audit: AGPL 3.0, with Apache 2.0 for the parts built into other
   software. See [Licence](../README.md#licence).
2. **Versioning and deprecation policy.** A proposal is at the top of
   [CHANGELOG.md](../CHANGELOG.md).
3. **Root-key ceremony and production signing keys** before the first release; see the runbook in
   [operations.md](operations.md).
4. **Hardware for validation:** Android devices, a Raspberry Pi, and physical Windows and macOS
   machines.
5. **Whether to build multi-replica HA** (P6), and so take on optional PostgreSQL, or keep the
   single-server design with backups.

## 18. Recommended next steps

1. **Run a pilot** following [pilot.md](pilot.md), on real devices and networks.
2. **Watch the Platforms workflow:** since this audit it runs for every code change on `main` and
   weekly, not only by hand. A failure there matters as much as one in CI.
3. **Try `run_as` in the pilot** (P2-10b), then decide whether it becomes the default for new Linux
   devices.
4. **Try `hardware_key` on real devices with a TPM** (P2-7b), then turn it on for the fleet.
5. **Only if a fleet needs more than one server:** batch writes first, then the multi-replica
   design in [scaling.md](scaling.md).
6. **Tag a release candidate** to exercise attestation and publishing end to end.

---

[← Armada documentation](../README.md#documentation)
