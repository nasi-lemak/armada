# Compatibility and validation matrix

What has actually been validated, and how. Levels, weakest to strongest:

1. **Compiled** — cross-compiles in CI or `make agents`.
2. **Unit tested** — package tests run on that platform (or on Linux for portable code).
3. **Integration tested** — real agent ↔ real server in one process tree (`internal/agent/e2e_test.go`).
4. **Emulator tested** — Android emulator.
5. **VM tested** — real install, enroll, restart, update on a hosted VM (GitHub Actions
   `Platforms` workflow, `internal/platformtest`).
6. **Physically tested** — on real hardware by the maintainers.
7. **Production validated** — in a real fleet over time.

Nothing is listed above the level it reached. Last updated 2026-12-22.

## Agent platforms

| Platform | Build | Unit | Integration | VM (install, service, self-update) | Physical | Notes |
|---|---|---|---|---|---|---|
| Linux amd64 (systemd) | ✅ | ✅ | ✅ | ✅ ubuntu-latest (full and hardened profiles, each also with an agent that isn't root) | — | Reference platform. Hardened systemd profile (P2-10) VM-tested: install, self-update, rollback, sandbox containment (run 48672965286). `run_as` (P2-10b) VM-tested with both profiles: install, self-update, rollback, back to root (run 51674133006, Ubuntu 26.04, systemd 259). Supervisor + broken-release rollback and migration from a pre-supervisor agent verified with real binaries (platform test, direct mode) in development. |
| Linux arm64 | ✅ | ✅ native (every Go test) | ✅ | ✅ ubuntu-24.04-arm | — | Install, restart, self-update and supervisor rollback, and the whole Go suite on GitHub's arm64 runner (Platforms run 48842152245). Not run on a Raspberry Pi or other ARM board. |
| Linux armv7 (Raspberry Pi 32-bit) | ✅ | — | — | — | — | |
| Linux 386, riscv64 | ✅ | — | — | — | — | |
| macOS arm64 / amd64 (launchd) | ✅ | ✅ native (every Go test, run 48847163530) | ✅ | ✅ macos-latest (arm64) | — | Intel not run in CI. Supervisor rollback of a crashing release and migration from a pre-supervisor agent passed on the hosted VM (Platforms runs 48632075220, 48632080920). |
| Windows amd64 (SCM service) | ✅ | ✅ native (every Go test, run 48842152245) | ✅ | ✅ windows-latest (PowerShell 5.1 and 7 paths) | — | The supervisor runs inside the service and stops the agent by closing its input. Rollback of a crashing release and migration from a pre-supervisor agent passed on the hosted VM (same runs). Windows checks (BitLocker, Defender, event log, certificate store) reported by the LocalSystem service and a real exe installer's 3010 on Windows Server 2025 (Platforms run 48695894755). Not tested: Windows 10/11 desktop editions, domain-joined machines, an MSI from a real vendor. |
| Windows arm64 | ✅ | — | — | — | — | |
| FreeBSD | ✅ | — | — | — | — | Health subset only. |
| Android 10+ (Device Owner) | ✅ Gradle | ✅ JVM unit tests | ✅ emulator, real server | ✅ emulator, Android 10, 12, 13, 15 and 16 | — | Emulator tested (Platforms run 51010766101): the shrunk release build as device owner enrolls, installs and updates an app silently, refuses releases it must refuse, restarts, updates itself, and after a restart works before the first unlock. Not covered: scanning the QR code, hardware attestation and licenses, a physical device. Checks signed release manifests like the Go agent; the two run the same test vectors. |

## Release trust

| Agent | Signed manifests and anti-rollback |
|---|---|
| Linux / macOS / Windows agent from this release | Checked (integration tests with a real server: delegation, rollback, rotation, pinning, damaged trust file) |
| Older Go agents | Ignore manifests; keep checking the server's signature |
| Android agent from this release | Checked, and the setup QR code pins the root. Unit tests (the Go test vectors, real Ed25519 signatures, pinning, damaged files), and on an emulator with a real server and a pinned root. Not run on a physical device. |
| Older Android agents | Ignore manifests; keep checking the server's signature |

Pinned install (`ARMADA_AGENT_VERSION` and `ARMADA_AGENT_SHA256` as `armadactl installer` writes
them): VM tested on ubuntu, macOS and Windows (Platforms run 48660024350), for both `install.sh`
and `install.ps1`.

Copied-key detection needs agents from this release to number heartbeats; older agents and the
Android agent send no numbers, so only the machine ID and serial check applies to them.

## Hardware-bound device keys

| Device | Key held by | Validation |
|---|---|---|
| Linux amd64 and arm64 | TPM 2.0 (`/dev/tpmrm0`) | The installed service on GitHub's machines with a software TPM (swtpm) behind the kernel's TPM driver: binds, keeps its key through a restart, a self-update and a rollback, and a copy of its state is refused. Also with the hardened profile, with an agent that isn't root, and with both (Platforms run 51726888451). Not run with a physical TPM. |
| Windows | TPM 2.0 (TPM Base Services) | **Not run:** GitHub's Windows machine has no TPM. The rest of the code passes its tests there with a stand-in TPM. |
| Android | Keystore | On emulators, whose Keystore is software: binds, and keeps its key through updates and a restart that stays locked (same run). Not run on a phone's TEE or StrongBox. |
| macOS | — | Not available. |

## Server

| Mode | Validation | Notes |
|---|---|---|
| Linux, SQLite, single process | Unit + integration + upgrade-from-old-releases + browser tests | Reference deployment. |
| Docker image (`linux/amd64`, `linux/arm64`) | Built on release; both architectures built in the release rehearsal (run 48829436539) | No container-level test job. |
| macOS / Windows server | Compiled | Not a supported production target yet. |
| PostgreSQL | Not implemented | Backlog P6. |
| Multiple replicas / HA | Not implemented | Design in `docs/scaling.md`; backlog P6. |
| Air-gapped | Signed offline bundles (`armadactl bundle`, [sites.md](sites.md#releases-for-air-gapped-sites)): export, verify and import between two real servers, 20 kinds of tampering refused (`TestOfflineBundle*`, `TestBundleIndexChecksumIsAChecksum`) | Not tried on a real disconnected network; vulnerability data is imported separately ([vulnerabilities.md](vulnerabilities.md)). |
| S3-compatible backups | Unit tests against an in-process fake; upload, list, delete, a wrong key and a corrupted body against a real S3 gateway (VersityGW) in CI | Not yet run against AWS S3, MinIO, Wasabi or B2 themselves. |

## Structured deployments

| Agent | `deploy` |
|---|---|
| Linux agent from this release | Supported. Integration tests with a real server and agent (unpack, switch, rollback, cleanup) using `restart_command`; `systemctl restart` itself not run in CI. |
| macOS agent from this release | Same code; `launchctl kickstart` not run in CI. |
| Windows agent | Not supported (refused in the configuration). |
| Older Go agents | Refuse the configuration (unknown field `deploy`) and don't start: update the agent before adding `deploy`. |

## Remote support tunnels

| Agent | Tunnels |
|---|---|
| Linux / macOS / Windows agent from this release | Supported. Integration tests with a real server, agent and TCP service on Linux; the same tests and `armadactl tunnel` against a real server and agent on the hosted Windows Server 2025 VM (Platforms run 48698714123). On macOS, the Go tunnel tests with a real server and agent pass on the hosted VM (run 48847163530); `armadactl tunnel` was not run there by hand. |
| Older Go agents | Reject the `tunnel` action ("unsupported action type"); the tunnel closes with "the device refused: …" |
| Android agent | Not supported (refused by the server) |

Through reverse proxies: needs WebSocket upgrades passed through (nginx config in
[tunnels.md](tunnels.md#reverse-proxies)); not tested behind a proxy.

## Vulnerability inventory

| Agent / system | Package inventory |
|---|---|
| Linux agent from this release, dpkg (Debian, Ubuntu, Raspberry Pi OS) | Reported and matched. Tested live on Ubuntu 24.04 (CI runners and the dev container), and weekly in Debian 12, Debian 12.1, Ubuntu 22.04 and 24.04 images against the full osv.dev data. Raspberry Pi OS not run. |
| Linux agent, apk (Alpine) | Reported and matched. Tested weekly in Alpine 3.18.0 and 3.20 images against the full osv.dev data. |
| Linux agent, rpm (AlmaLinux, Rocky Linux) | Reported and matched. Tested weekly in AlmaLinux 9 and 9.2 and Rocky Linux 9.2 images against the full osv.dev data. |
| Other rpm/dpkg distributions (Fedora, RHEL, openSUSE, ...) | Reported; no OSV ecosystem mapping, so nothing is matched (shown as such). |
| Windows, macOS, Android agents; older agents | Nothing reported. |
| Older servers | Ignore the inventory; the agent notices and stops sending it. |

Installing the fixes (`allow_os_updates`):

| System | State |
|---|---|
| Debian, Ubuntu (apt) | Tested weekly in Debian 12.1 and Ubuntu 22.04 (April 2023) images, also with a package on hold and with the agent not as root. In containers, so without a kernel update or running services. Raspberry Pi OS not run. |
| Alpine (apk) | Tested weekly in an Alpine 3.18.0 image, also with the agent not as root. |
| AlmaLinux, Rocky Linux (dnf) | Tested weekly in 9.2 images. |
| Hardened systemd profile, image-based systems | Refused with the reason: the system is read-only. |
| Windows, macOS, Android; older agents | Not available. |

## Snapshots and restore

| Agent / system | Restore |
|---|---|
| Linux / macOS / Windows agent | Package versions and certificates restored. Tested with real agents on Linux; macOS and Windows not run, but they use the same deployment and certificate paths. |
| Android agent | Not tested. Packages go through the same deployments; Android has no managed certificates. |
| Peripherals | Not part of a snapshot. |

## Predicted failures

| Agent / system | Forecasts |
|---|---|
| Linux agent | Disk full (every filesystem), out of memory, storage wear (SMART on SSD/NVMe, eMMC), temperature. Fitted on simulated history through real check-ins in tests; not yet compared with real devices that went on to fail. |
| macOS, Windows, BSD agents | Disk full and SSD/NVMe wear (SMART through `smartctl`); memory from the heartbeat. No temperature. |
| Android agent | Disk full (`/data`) and out of memory. |
| Peripherals | None (no history of a level that runs out). |

## Site caches

| Agent / system | Site cache |
|---|---|
| Linux agent | Runs a cache and uses one. Tested with real agents and a real server (`TestSiteCacheEndToEnd`, `TestCachesCommand`). |
| macOS / Windows agent | Same code; not run as a cache or a client of one. |
| Android agent | Can't run or use a cache; downloads from the server. |
| Peripherals | Their gateway uses its caches for their firmware. |
| Older agents | Ignore `caches` and download from the server. |

## Peripherals

| Feature | Validation |
|---|---|
| BLE via BlueZ (Linux gateway) | Unit tests with fake D-Bus; no physical peripheral validation recorded. |
| Serial number / SMART | Unit tests; hosted-VM runs where available. |

## Agent ↔ server protocol

- Agents and servers exchange JSON over HTTPS with additive fields only; unknown fields are ignored.
- The upgrade test builds old server releases from history, fills them with data, and upgrades to
  the current server.
- Capability negotiation: new instructions introduced by the P0 work (action acknowledgements,
  supervisor activation) are only sent to agents that advertise support in their heartbeat; older
  agents keep the previous behaviour. See [implementation-progress.md](implementation-progress.md).
