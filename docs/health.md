# Health monitoring

Every agent reports health checks with its heartbeat, and checks in early when a status changes.
Each device gets an overall health of `ok`, `warning` or `critical`, shown in the dashboard. Every
status change is recorded in the activity log.

## Built-in hardware checks

These run on Linux. On macOS, Windows and the BSDs, the agent checks SSD/HDD SMART health (through
`smartctl --scan-open`) and disk space. Windows has its own checks too; they are listed
[below](#windows).


| Check | What it reads | Flags |
|---|---|---|
| SATA/SAS SSD & HDD | SMART via `smartctl` (install `smartmontools`) | failed self-assessment, reallocated/pending/uncorrectable sectors, SSD wear |
| NVMe | SMART/health log via `smartctl` | % of rated life used, spare capacity, media errors, critical warnings |
| eMMC | the chip's own wear estimate (`life_time`, `pre_eol_info`) | ≥80% of rated life used, reserve blocks running out |
| SD cards | no wear reporting exists on consumer cards, so it watches for failure signs | kernel I/O and filesystem errors, filesystems the kernel remounted read-only |
| Kernel log | I/O and filesystem errors per disk (`/dev/kmsg`) | any errors in the last 24h (≥20 is critical) |
| Agent storage (`agent-storage`, all systems) | writes a small file in the agent's `state_dir` | critical: the agent can't save its state, so it runs no updates and no actions |
| Clock (`clock`, all systems) | the device's time compared with the server's, at each check-in | warning from 1 minute off, critical from 5. While it is off, maintenance windows go by the server's time and the times in the device's reports are corrected |
| Read-only filesystems | mounts that should be writable (per `/etc/fstab`, or remounted by the kernel after errors) | critical |
| RAID | `/proc/mdstat` | degraded or rebuilding arrays |
| Disk space / inodes | every mounted filesystem | 85% / 95% (configurable) |
| Memory | available memory | below 10% / 5% |
| Temperature | thermal zones | 80°C / 90°C (configurable) |
| Power | Raspberry Pi firmware throttling flags | under-voltage now or since boot, throttling |
| Battery | power-supply class | battery health problems, low charge on battery power |

### Windows

Every 15 minutes the agent runs one read-only PowerShell script (Windows PowerShell 5.1, which every
supported Windows has):

| Check | What it reads | Flags |
|---|---|---|
| `bitlocker C:` (one per fixed drive) | `Get-BitLockerVolume` | warning: not encrypted, protection suspended, being decrypted. Encrypting is ok. Unknown on editions without BitLocker (Home). |
| `defender` | `Get-MpComputerStatus` | critical: antivirus off. Warning: real-time protection off, definitions over 7 days old, status unavailable. Passive mode (another antivirus is active) is ok. |
| `eventlog disk` | System log, last 24 hours: errors from `disk`, `Ntfs`, the storage drivers, `volmgr`, `partmgr` | warning; critical at 20 or more |
| `eventlog shutdown` | Kernel-Power 41 and EventLog 6008 (counted once per shutdown) | warning |
| `eventlog crash` | bug check 1001 (blue screen) | warning |
| `eventlog hardware` | WHEA-Logger | warning; critical for a fatal error |
| `certificates LocalMachine\My` | machine certificates that have a private key; for a renewed certificate, only the newest with that subject | warning within 30 days; critical within 7 days or expired |

Each check reports the event count, days left or encryption percentage as its value, so they appear
in the history charts. The latest event's source and first line are in the check's details. Other
System log errors aren't flagged, because most machines log some all the time (a driver that
doesn't load, a service that times out).

Settings go under `health.windows` in the agent config:

```json
{
  "health": {
    "windows": {
      "encryption_optional": true,
      "defender_optional": false,
      "certificate_warn_days": 45,
      "ignore_certificates": ["CN=old-test", "3A1F9C0E8B2D4F6A7C9E1B3D5F7A9C0E2B4D6F8A"]
    }
  }
}
```

- `encryption_optional`: for fleets that don't use BitLocker. Unencrypted drives are reported as
  ok.
- `defender_optional`: for machines whose other antivirus turns Defender off entirely. Most leave
  Defender in passive mode, which is ok anyway.
- `ignore_certificates`: matches a subject substring or a thumbprint.

These checks are tested against recorded PowerShell output on every build. The Platforms workflow
runs the real script on a hosted Windows Server VM, both on its own and from the installed service.
They have not been run on physical Windows machines.

Android agents report battery health, charge and temperature; device thermal status; storage space; and
memory. Android doesn't let apps read flash wear. Thresholds and exceptions go in the agent config's
`health` section; see [`deploy/gateway.example.json`](../deploy/gateway.example.json).

## Program checks (monitors)

Monitors are defined once on the server. Every device matching the monitor's labels runs them:

```bash
armadactl monitors create --name kiosk-web --type http --target http://127.0.0.1:8080/healthz --contains '"db":"up"' --label role=kiosk
```

```bash
armadactl monitors create --name app-service --type systemd --target myapp.service
```

```bash
armadactl monitors create --name queue --type command -- /usr/lib/nagios/plugins/check_procs -c 1:5 -C worker
```

The types are `http` (status code, body content, latency), `tcp`, `systemd`, `process` and `command`. A
command follows the Nagios plugin convention: exit 0 is ok, 1 is warning, 2 is critical, and the first
line of output is the message. That means existing Nagios and Icinga plugins work unchanged.

Command checks run as root, so they only run on devices whose agent config has `allow_exec: true`
(elsewhere they report "unknown"), and only admins can create or change them.

## History and charts

Every check's status and value is kept as history:
- **Device page:** a chart for each measured value (temperature, disk and storage wear, memory, load,
  response times, battery, signal…). Each chart has a crosshair tooltip, arrow-key navigation and a
  table view.
- **Status over time:** a timeline for every check, labelled with the share of time it was ok. An
  `online` row shows when the device was checking in, so gaps are downtime.
- **Overview:** the fleet's online devices and health problems over time.
- **Ranges:** 24 hours, 7, 30 or 90 days. Ranges longer than the raw retention show hourly averages,
  with the min–max range shaded.

**Comparing one check across devices:** on the overview, pick a check, optionally filtered by labels.
Armada charts the eight devices that need attention most: the highest values, or the least time ok. Use
**Download CSV** on any history view to export it. From the CLI:

```bash
armadactl history <device-id> --range 7d
```

```bash
armadactl history compare --check "temperature cpu-thermal" --label site=sg --csv > temps.csv
```

Storage stays small: one sample per check every 5 minutes is kept for 3 days, then hourly summaries
(min, average, max and worst status) for 90 days. A device with a dozen checks levels off at about
2 MB in total, because older data is dropped as it ages out (measured: ~33 bytes per raw sample and ~51
bytes per hourly summary). Tune it with `-history-resolution`, `-history-raw-retention` and `-history-retention`
(`-history-resolution 0` disables history).

## Trends

The same history is used to say what is going to fail, before it does. For each device, Armada fits
a line through recent readings and works out when it reaches a limit at that rate:

| Forecast | From | Limit | Shown when | Critical within |
|---|---|---|---|---|
| **disk full** | disk space (the fullest reading of every 6 hours, last 14 days) | 100% | within 30 days | 7 days |
| **out of memory** | memory in use (the lowest available memory of every 6 hours, last 14 days) | 100% | within 14 days | 3 days |
| **storage worn out** | SSD, NVMe and eMMC rated life used (daily, last 90 days) | 100% | within a year | 30 days |
| **too hot** | each temperature sensor (6-hour averages, last 14 days) | 90 °C, the agent's default critical temperature | within 30 days | 7 days |

They are deliberately cautious:
- the line is the median of the slopes between every pair of readings (Theil–Sen), so a temporary
  file or a busy hour doesn't move it;
- a forecast is only made when the rise over the period stands well clear of the scatter around the
  line (a log rotated every night, a daily temperature cycle are not trends);
- a fall of at least 5 points of disk space or 10 points of memory (a cleanup, a restart) starts the
  series again, so a forecast is about what the device does now;
- at least 2 days of history (3 for memory and temperature, 14 for wear) after any such fall.

Where they show up:
- the overview's **Predicted to fail** card, soonest first, and the device page;
- **What needs attention**, for anything predicted within its critical window;
- the `forecast` [alert condition](alerts.md), within 7 days by default;
- `armadactl forecasts [--device ID]` and `GET /api/v1/forecasts`.

The fleet-wide list is worked out at most every 30 minutes (the history it reads is summarised
hourly); a device's own list is worked out when you open it. A forecast says *if nothing changes*: a
disk that fills because of one large copy, or a seasonal rise in temperature, will be forecast too.
The `forecast` [runbook](../web/runbooks/forecast.md) says what to check.

## Self-healing

A self-healing rule fixes a failing check on the device itself, the moment it fails: restart a
service, or run a command. The agent then runs the check again. If it passes, the server only hears
that it was fixed (no alert fires); if not, the failure is reported as usual and the check's message
says what was tried.

```bash
armadactl self-healing create --name "restart kiosk" --check "service kiosk" --restart kiosk.service
armadactl self-healing create --name "free space" --check "disk /" --when warning --label site=hq \
  -- /usr/local/bin/cleanup --quick
```

Or **Monitoring → Health checks → Self-healing** in the dashboard.

- **Which check:** its name as the device page shows it (`service kiosk`, `disk /`,
  `monitor kiosk-web`); a trailing `*` matches a prefix (`service *`).
- **When:** critical (the default), or warning or worse.
- **Fixes:** `restart-service` restarts a systemd unit (Linux), a launchd job (macOS) or a Windows
  service. `command` runs a command as root, so it only runs on devices with `allow_exec: true`;
  elsewhere the attempt is reported as skipped.
- **Limits:** at most 3 attempts per device per 24 hours, at least 10 minutes apart (both
  adjustable), so a fix that doesn't help can't loop. While waiting, the check's message says so.
- **Recorded:** every attempt (fixed, didn't fix, skipped) is in the device's timeline under
  *Self-healing* and in the activity log (`self_healing.*` events, which event webhooks pass on).
- Self-healing rules are fleet-wide settings for operators; client accounts don't see them.

---

[← Armada documentation](../README.md#documentation)
