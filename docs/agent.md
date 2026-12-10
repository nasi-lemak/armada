# Agent configuration

`/etc/armada/agent.json` (see [`deploy/agent.example.json`](../deploy/agent.example.json)):

```json
{
  "server_url": "https://fleet.example.com",
  "enrollment_token": "et_...",
  "state_dir": "/var/lib/armada",
  "signing_public_key": "",
  "auto_update": true,
  "maintenance_window": "02:00-05:00",
  "allow_reboot": true,
  "allow_exec": false,
  "allow_logs": true,
  "log_files": { "myapp": "/var/log/myapp/app.log" },
  "packages": {
    "myapp": {
      "install_command":  ["/opt/myapp/hooks/install.sh"],
      "health_command":   ["/opt/myapp/hooks/health.sh"],
      "health_retries":   5,
      "health_interval":  "5s",
      "rollback_command": ["/opt/myapp/hooks/rollback.sh"],
      "version_command":  ["cat", "/opt/myapp/VERSION"]
    }
  }
}
```

| Key | Default | Meaning |
|---|---|---|
| `server_url` | required | Server URL (flag `--server`, env `ARMADA_SERVER_URL`) |
| `enrollment_token` | | Needed only for the first run (flag `--token`, env `ARMADA_ENROLLMENT_TOKEN`) |
| `state_dir` | `/var/lib/armada` | Device identity, downloads, kept artifacts |
| `signing_public_key` | key received at enrollment | Pins the release-signing key (get it from `GET /api/v1/signing-key`) |
| `ca_cert` | system roots | PEM bundle for a private CA |
| `auto_update` | `true` | When `false`, the agent only reports that updates are available |
| `maintenance_window` | any time | Local-time windows such as `02:00-05:00,13:00-14:00`; windows may cross midnight |
| `allow_reboot` / `allow_exec` | `true` / `false` | Which remote actions this device accepts |
| `allow_screenshots` | `false` | Accept remote screenshots (the server needs `-screenshots` too) |
| `screenshot_command` | auto | A command that writes a PNG of the screen to stdout, for setups the agent can't capture by itself |
| `allow_logs` | `true` | Whether the server may read the systemd journal and the files in `log_files` |
| `log_files` | none | Log files the server may ask for, by name: `{"myapp": "/var/log/myapp/app.log"}`. No other files can be read. |
| `disable_push` | `false` | Turn off the long-poll connection; actions then wait for the next heartbeat |
| `disable_delta` | `false` | Always download updates in full instead of reusing chunks of the installed version |
| `managed_config` | none | Directories configuration profiles may write files into, by name, each with an optional `reload_command` |
| `managed_certs` | none | Certificates the server may renew by CSR, by name: files, owner, `reload_command`, `verify_address` (see [Certificates on devices](certificates.md)) |
| `allow_remote_settings` | `true` | Whether `agent` profiles may override `maintenance_window` and `auto_update` |
| `reboot_command` | `["systemctl","reboot"]` | |
| `command_timeout` | `10m` | Applies to hooks and exec actions |

## Checking a device's setup

Run `armada-agent doctor` on the device (as the user the agent runs as, usually root; on Windows,
`"C:\Program Files\Armada\armada-agent.exe" -config C:\ProgramData\Armada\agent.json doctor`).
It is safe while the agent runs and changes nothing:

```
$ sudo armada-agent doctor
✓ Config file          Read /etc/armada/agent.json.
✓ Server URL           https://fleet.example.com.
✓ State directory      /var/lib/armada is writable and private.
✓ Enrollment           Enrolled as dev_3f2a….
✓ Server               Reached in 84 ms; its certificate (fleet.example.com) is trusted and good for 61 more days.
✗ Clock                This device's clock is about 9 minutes behind the server's. Certificates and signed downloads fail when clocks are this far apart.
                       → Turn on time sync (NTP): timedatectl set-ntp true, or your OS's equivalent.
✓ Device key           The server knows this device as till-04 (dev_3f2a…).
✓ Managed config kiosk /etc/kiosk is writable.
✓ Package myapp        Its commands are installed.
```

It checks:
- **the config:** the file, and its settings;
- **the state directory:** writable, and not readable by other users (it holds the device key);
- **enrollment:** enrolled, or there's a token to enroll with;
- **the server:** reachable through any `HTTPS_PROXY`, answering as Armada rather than a proxy or
  captive portal, with a certificate this device trusts. A certificate from a private CA needs
  `ca_cert`;
- **the clock:** within a minute of the server's (more than 5 minutes is a failure);
- **the device key:** the server still accepts it (it doesn't once the device is deleted there,
  or when a state directory is copied between devices);
- **what the config names:** `managed_config` folders are writable, and every package's commands
  are installed.

It exits non-zero while anything must be fixed, so an install script or image build can check it.

## Resource use

Measured on Linux (amd64) with the default settings: a 30-second check-in and push enabled.

| | |
|---|---|
| Binary | about 8 MB |
| Memory, idle | about 13 MB resident |
| Memory, installing a 300 MB update | peaks at about 12 MB (full download) and 16 MB (delta update): downloads stream to disk |
| CPU, idle | about 0.3 seconds an hour |
| Disk | the binary, a small state file, and update downloads while they install |
| Data, idle | about 140 KB an hour, roughly 100 MB a month, before TLS and TCP/IP overhead |

Most of the data is check-ins, which carry health results. The agent compresses them once the server
says it accepts compressed bodies (servers from this version on; older servers get them plain),
which halves the upload. To use less on metered links:

- **Check in less often:** `-heartbeat-interval` on the server (for example `2m` quarters the data).
  Actions still arrive at once over the push connection.
- **Delta updates** (on by default) download only the parts of a release that changed.

## The state file

`state_dir/state.json` holds the device identity and what the agent installed, applied and still
has to report. Every change is written to a temporary file, flushed to disk, renamed over
`state.json` and the directory flushed, so after a power cut the file is either the old or the new
version. A change counts only once it is on disk: an update whose success can't be recorded (a full
disk, say) is reported as failed, not succeeded.

- `state.json.bak` is a copy of the last good state. If `state.json` is damaged, the agent restores
  it from the copy and keeps the damaged file as `state.json.corrupt-<time>`.
- If both are damaged, the agent starts with a fresh state, keeping both files. It recovers the
  device identity from them if it can still be read; otherwise it enrolls again (it needs an
  enrollment token).
- Removing `state.json` makes the device enroll again; the copy is not used then.
- `armada-agent doctor` reports a damaged state file and whether the copy can restore it.
- `state_dir/actions/` journals remote actions so each runs once and its result survives a restart
  (see [action delivery](api.md#action-delivery)). Entries are removed a day after their result is
  delivered.

## Package hooks

Hooks are argv arrays run **without a shell**. They receive:

| Variable | Value |
|---|---|
| `ARMADA_PACKAGE` | package name |
| `ARMADA_VERSION` | version being installed |
| `ARMADA_ARTIFACT` | path to the verified artifact |
| `ARMADA_PREVIOUS_VERSION` | version installed before this update |
| `ARMADA_PREVIOUS_ARTIFACT` | path to the previous artifact (kept for rollback) |

The update flow is: download, verify the SHA-256 and signature, run `install_command`,
then run `health_command` (retried). If install or the health check fails, the agent runs
`rollback_command` and reports `rolled_back`, or `failed` if there was nothing to roll back
to. [`examples/myapp/`](../examples/myapp) has a complete set of hooks for a tarball deployed
by symlink switching.

**Whole-OS (A/B) image updates** with RAUC, SWUpdate or Mender use `reboot_required: true`. The agent
reboots after `install_command`. On the next start it checks which version booted, runs the health
check, then `confirm_command` (for example `rauc status mark-good`). If the bootloader fell back, or the
health check fails, the update is reported as rolled back. See [`examples/os-image/`](../examples/os-image).

`version_command` must print exactly the version string you upload (for example `2.1.0`).
Without it, the agent reports the last version it installed.

## Self-update safety

The agent stages the new binary and runs `-version` on it to check that it starts and is
the expected version. It then swaps the binary (keeping `armada-agent.prev`) and re-execs.
The new process confirms the update after its first successful heartbeat. If the new
binary starts three times without completing a heartbeat, the agent restores the previous
binary and reports `rolled_back`.

---

[← Armada documentation](../README.md#documentation)
