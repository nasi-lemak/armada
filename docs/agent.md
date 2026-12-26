# Agent configuration

`/etc/armada/agent.json` (see [`deploy/agent.example.json`](../deploy/agent.example.json)):

```json
{
  "server_url": "https://fleet.example.com",
  "enrollment_token": "et_...",
  "state_dir": "/var/lib/armada",
  "signing_public_key": "",
  "release_root": "",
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
| `release_root` | the server's first root | Pins the [release root](security.md#release-trust) (`sha256:…`, printed by `armadactl trust init`). Updates are refused until the server offers it |
| `ca_cert` | system roots | PEM bundle for a private CA |
| `auto_update` | `true` | When `false`, the agent only reports that updates are available |
| `maintenance_window` | any time | Local-time windows such as `02:00-05:00,13:00-14:00`; windows may cross midnight |
| `run_as` | *(empty: root)* | Linux: the user the agent runs as, while its supervisor stays root. See [An agent that isn't root](#an-agent-that-isnt-root) |
| `hardware_key` | `false` | Linux and Windows: bind the device to a key in its TPM 2.0, so a copy of its disk can't pass for it. See [Hardware-bound device keys](security.md#hardware-bound-device-keys) |
| `tpm_device` | the system's TPM | Another TPM: a device file, or the socket of a software TPM |
| `allow_reboot` / `allow_exec` | `true` / `false` | Which remote actions this device accepts |
| `allow_os_updates` | `false` | Linux: let the server have the package manager (apt, apk or dnf) [install security updates](vulnerabilities.md#installing-the-fixes). Needs `software_inventory` and, with systemd, the full profile |
| `allow_screenshots` | `false` | Accept remote screenshots (the server needs `-screenshots` too) |
| `screenshot_command` | auto | A command that writes a PNG of the screen to stdout, for setups the agent can't capture by itself |
| `allow_logs` | `true` | Whether the server may read the systemd journal and the files in `log_files` |
| `log_files` | none | Log files the server may ask for, by name: `{"myapp": "/var/log/myapp/app.log"}`. No other files can be read. |
| `tunnel_targets` | none | Addresses the server may open [remote support tunnels](tunnels.md) to, e.g. `["127.0.0.1:22"]`. Empty: tunnels are refused. |
| `software_inventory` | `true` | Report the OS packages installed (dpkg, apk or rpm) for [vulnerability matching](vulnerabilities.md). The list is sent only when it changes. |
| `disable_push` | `false` | Turn off the long-poll connection; actions then wait for the next heartbeat |
| `disable_delta` | `false` | Always download updates in full instead of reusing chunks of the installed version |
| `artifact_cache` | none | Run a [site cache](artifact-caches.md) for the devices near this one: `listen`, optional `dir`, `max_size_mb`, `tls_cert`, `tls_key` |
| `managed_config` | none | Directories configuration profiles may write files into, by name, each with an optional `reload_command` |
| `managed_certs` | none | Certificates the server may renew by CSR, by name: files, owner, `reload_command`, `verify_address` (see [Certificates on devices](certificates.md)) |
| `allow_remote_settings` | `true` | Whether `agent` profiles may override `maintenance_window` and `auto_update` |
| `reboot_command` | `["systemctl","reboot"]` | |
| `command_timeout` | `10m` | Applies to hooks and exec actions |
| `self_update_health_timeout` | `10m` | How long a self-updated agent has to complete a heartbeat before the [supervisor](#self-update-safety) goes back to the previous one |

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

## Interrupted work

- **Enrolment:** the agent saves a random attempt secret before it asks. If the answer is lost and
  it asks again, it gets the same device and key, and the token is spent once.
- **Downloads** go on from where they stopped, also after a restart or a power cut. A lost
  connection isn't reported as a failure.
- **Installs** cut short are done again. The installer's files are flushed to disk before success
  is reported (on Linux; elsewhere installers flush their own), and a `deploy` release is on disk
  before `current` points at it.
- **Reports and action results** are kept until Armada itself has answered. An error page from a
  proxy, a firewall or a sign-in page isn't an answer.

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
- `state_dir/agent/` holds the [supervisor's](#self-update-safety) slots and record.
- `state.json` also holds the check-in epoch, raised at each start, which lets the server notice
  [two copies](security.md#copied-keys) of the state. Don't put an enrolled agent's state into a
  disk image: remove `state.json` and `trust.json` first and enroll each machine on first boot.
- `state_dir/trust.json` holds the [release root](security.md#release-trust) the agent trusts, the
  newest delegations it has seen and the lowest security version it still accepts per package. It
  is kept apart from `state.json` so re-enrolling doesn't reset it. If it is damaged, updates are
  refused (`armada-agent doctor` shows a failed **Release trust** check) until you fix or remove it;
  removing it makes the agent trust the server's first root again, or the pinned `release_root`.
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
| `ARMADA_PREVIOUS_VERSION` | version to roll back to: the last one Armada installed, or what the device reports if it was changed outside Armada |
| `ARMADA_PREVIOUS_ARTIFACT` | path to that version's artifact (kept for rollback); empty if the package was changed outside Armada |

The update flow is: download, verify the SHA-256 and signature, run `install_command`,
then run `health_command` (retried). If install or the health check fails, the agent runs
`rollback_command` and reports `rolled_back`, or `failed` if there was nothing to roll back
to. [`examples/myapp/`](../examples/myapp) has a complete set of hooks for a tarball deployed
by symlink switching, and the [structured deployment](#structured-deployments-no-scripts) that
replaces them.

### Structured deployments (no scripts)

For an application shipped as a tarball, zip or single binary, `deploy` replaces the install,
health and rollback scripts. The agent does the steps itself:

```json
"packages": {
  "myapp": {
    "deploy": {
      "dir": "/opt/myapp",
      "service": "myapp",
      "health_url": "http://127.0.0.1:8000/healthz"
    }
  }
}
```

1. **Unpack** the verified artifact into `/opt/myapp/releases/VERSION`: into a temporary folder
   first, renamed into place when complete. `unpack` is `auto` (by the file's first bytes),
   `tar.gz`, `tar`, `zip` or `file` (a single file, saved as `file_name`, default the package name,
   with `file_mode`, default `0755`).
2. **Switch** `/opt/myapp/current` to the new folder in one atomic rename. Point your service at
   `/opt/myapp/current` (for example `ExecStart=/opt/myapp/current/bin/myapp`).
3. **Restart** the service: `systemctl restart` on Linux, `launchctl kickstart -k system/LABEL` on
   macOS, or your own `restart_command`. It gets the hook variables plus `ARMADA_RELEASE_VERSION`
   and `ARMADA_RELEASE_DIR`, the release being started (on a rollback, the previous one).
4. **Check** health, `health_retries` times `health_interval` apart: the service is active,
   `health_url` answers 2xx (redirects count as failures), `health_tcp` (host:port) accepts a
   connection, and `health_command` exits 0. Each one that is set must pass.
5. **Clean up**: `keep` release folders stay (default 3): the current one, the one before it, and
   the newest others.

If the restart or the health check fails, the agent switches `current` back to the previous
release, restarts it and reports `rolled_back`, naming the step and why ("install failed at
restart: …", "health check failed after 3 attempts: GET …: HTTP 503"). If unpacking fails (a
damaged archive, too big, an unsafe entry), nothing has changed and the update is reported
`failed`: "nothing was changed: 1.0.0 still runs". The device's version is the folder `current`
points at, so a switch made by hand shows on the dashboard.

Archives are unpacked with guards, as release files come from your build system: entries must
stay inside the release folder (no `..`, no absolute paths, links only to relative places inside
it, nothing written through a link), only files, folders and links are unpacked, and
`max_unpacked_mb` (default 4096) and 200,000 entries are the limits. A `current` that is a real
folder (a manual install) is never deleted: move it into `releases/` and make `current` a link.

`deploy` can't be combined with `install_command`, `installer`, `rollback_command` or
`reboot_required`, and isn't available on Windows. `armada-agent doctor` checks the restart
command exists, `current` is a link and the folder is writable (also inside the hardened
service sandbox).

**Whole-OS (A/B) image updates** with RAUC, SWUpdate or Mender use `reboot_required: true`. The agent
reboots after `install_command`. On the next start it checks which version booted, runs the health
check, then `confirm_command` (for example `rauc status mark-good`). If the bootloader fell back, or the
health check fails, the update is reported as rolled back. See [`examples/os-image/`](../examples/os-image).

**Windows installers** don't need an install script. Set `installer` to `msi` or `exe`:

```json
"packages": {
  "kiosk-app": {
    "installer": "msi",
    "installer_args": ["ALLUSERS=1"],
    "version_command": ["powershell.exe", "-NoProfile", "-Command",
      "(Get-Package -Name 'Kiosk App').Version"]
  },
  "scanner-driver": {
    "installer": "exe",
    "installer_args": ["/VERYSILENT", "/NORESTART"]
  }
}
```

- `msi` runs `msiexec.exe /i <artifact> /qn /norestart /l*v <artifact>.log` followed by
  `installer_args` (MSI properties). A failure names msiexec's reason (for example 1618: another
  installation is in progress) and the log file.
- `exe` runs the artifact itself with `installer_args`. These must make it silent (`/S`,
  `/VERYSILENT`, `/quiet` or `/s`, depending on the installer), because a window on the service's
  desktop waits for a click that never comes.
- The artifact is kept with a `.msi` or `.exe` name, which Windows requires.
- Exit codes 3010 and 1641 mean the install worked but needs a restart. The update is reported as
  succeeded with "a restart is needed to finish". Add `reboot_required: true` to have the agent
  restart the device.
- `restart_exit_codes` replaces that list, and `success_exit_codes` adds other exit codes that
  mean success. Both also work with any `install_command`.
- Downgrading an MSI is usually blocked by the package itself, so a `rollback_command` has to
  uninstall first. It gets the previous artifact's path in `ARMADA_PREVIOUS_ARTIFACT`. Without
  one, a failed install is reported as failed.

`version_command` must print exactly the version string you upload (for example `2.1.0`).
Without it, the agent reports the last version it installed.

## Service profiles

On Linux the agent runs as a systemd service as root, because it runs the commands its config
names (package install, rollback and health commands, reload commands, `exec` actions) and those
usually need root. Two profiles:

| | **full** (default) | **hardened** |
|---|---|---|
| Install | `install.sh`, the `.deb` | `ARMADA_AGENT_PROFILE=hardened` with `install.sh`, or copy [`deploy/armada-agent-hardened.conf`](../deploy/armada-agent-hardened.conf) (in the `.deb`: `/usr/share/doc/armada-agent/hardened.conf`) to `/etc/systemd/system/armada-agent.service.d/` |
| Writes | anywhere | the state directory and folders you add with `ReadWritePaths` |
| `systemd-analyze security` | 9.4 (unsafe) | 3.4 (OK) |
| Enrollment, check-ins, self-update with rollback, restart, reboot, logs, health and network checks, BLE | ✅ | ✅ |
| `managed_config`, `managed_certs` | ✅ | ✅ for folders in `ReadWritePaths` |
| Package hooks | ✅ | only if they write inside `ReadWritePaths`; **not** a package manager (apt, dnf, snap) |
| `exec` actions | ✅ | run inside the sandbox; `sudo` refuses to run (`NoNewPrivileges`) |
| Screenshots | ✅ | ✗ (`PrivateTmp` hides the display's socket) |
| `hardware_key` (TPM) | ✅ | ✅ (`/dev/tpmrm0`; allow another `tpm_device` with `DeviceAllow`). A drop-in from an older release doesn't allow it: install again |
| SMART on NVMe | ✅ | may need `CAP_SYS_ADMIN` (not granted) |

The hardened profile also turns on `NoNewPrivileges`, a private `/tmp`, read-only home folders,
protected kernel settings, modules, logs and clock, a system call filter and a reduced set of
capabilities (reading root's files, `chown` for certificates, `ping`, raw disk access for SMART).

Add the folders the config manages in a second drop-in, so installing again doesn't overwrite it:

```ini
# /etc/systemd/system/armada-agent.service.d/paths.conf
[Service]
ReadWritePaths=/etc/kiosk /etc/mosquitto/certs
```

then `systemctl daemon-reload && systemctl restart armada-agent`. A folder in `ReadWritePaths` must
exist when the service starts (prefix it with `-` to skip missing ones).

`armada-agent doctor` runs outside the sandbox, so it reads the service's settings and lists every
`managed_config`, `managed_certs` or state folder the sandbox blocks, with the line to add. It also
warns about `sudo` in hooks and screenshots under the hardened profile. A write the sandbox blocks
fails with "read-only for the agent … add it to ReadWritePaths" in the device's config status.

The hardened profile is tested on a real systemd machine in the Platforms workflow (install,
enroll, restart, self-update, rollback of a crashing release, and that the agent can't write
`/usr/local/bin`, `/etc` or `/root`). macOS and Windows have only the full profile.

## An agent that isn't root

On Linux the agent can run as an ordinary user. Its [supervisor](#self-update-safety) stays root
and does the jobs that need it. A bug in the part that talks to the network then gives an attacker
that user, not root. It is off by default, and works with both service profiles.

**Turn it on for a new device:** set `ARMADA_AGENT_USER=armada-agent` for `install.sh` or the
`.deb`. The user is created if there is none.

**For a device that is already enrolled:**

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin armada-agent
```

add `"run_as": "armada-agent"` to `/etc/armada/agent.json`, then

```bash
sudo systemctl restart armada-agent
```

The device keeps its identity, artifacts and history. With the hardened profile, install the agent
again first, with `ARMADA_AGENT_PROFILE=hardened`: older units and drop-ins don't allow it, and
`armada-agent doctor` says so. If you write your own unit, don't set `User=` (not even `root`):
together with a system call filter it stops the supervisor from changing user.

**Turn it off:** remove `run_as` and restart the service. The supervisor puts its files back. What
the agent could have changed as its own user is dropped or checked first, and an action that hadn't
finished is reported as `unknown` rather than run as root.

### Who does what

| The agent, as its own user | The supervisor, as root |
|---|---|
| Talks to the server, downloads, decides when to update | Verifies the signature and contents of every release again, on its own copy, before it is installed |
| Network, memory, temperature and other health checks; tunnels; BLE; peripherals and their drivers' commands | Package commands, `deploy`, managed files and certificates and their reload commands, `exec` and self-healing commands, monitors' commands, service restarts, logs, screenshots, reboot, and the storage, disk space, mounts, kernel and power checks |
| Owns `/var/lib/armada` | Owns `/var/lib/armada-helper` (`state_dir` with `-helper` added): verified artifacts, agent slots, release trust, certificate requests |
| Gets the config from the supervisor | Reads the config file, which stays readable only by root |

The supervisor doesn't trust the agent. A request names a package, managed folder or log in the
device's config, never a path, and the supervisor checks the same `allow_*` settings. Only the
newest release it verified can be installed, and older ones only rolled back to.

What someone who takes over the agent can still do:

- anything the config allows a server to do: run commands if `allow_exec` is on, update
  installed OS packages if `allow_os_updates` is on, write any contents into `managed_config`
  folders and `managed_certs` paths (don't manage a folder like `/etc/cron.d`), restart services,
  read logs, reboot;
- roll a package back to the version before, and stop reporting;
- without a pinned `release_root`, and before the device's first check-in with the server, choose
  the release root the supervisor will trust. Pin it.

### Good to know

- **Peripherals:** the agent's user needs the groups that own the devices, for example `dialout`
  for serial ports, `lp` for printers or `bluetooth`:
  `sudo usermod -aG dialout armada-agent`, then restart the service.
- **It never falls back to root.** If the user is missing or the folder above `state_dir` can be
  changed by others, the agent doesn't start and the service log says why.
- **Site artifact cache:** the agent's user must be able to read `tls_cert` and `tls_key`.
- **Upgrades:** a self-update replaces the agent, not the supervisor. If a newer agent needs a root
  job that the installed supervisor doesn't know, that job fails with "install the agent again" and
  `armada-agent doctor` lists it. Everything else keeps working.
- **`-once` and `-no-supervisor`** are refused with `run_as`: there would be no supervisor.
- **`sudo armada-agent doctor`** checks the user, the folders and their owners.

## Self-update safety

(With [`run_as`](#an-agent-that-isnt-root) the slots are in `/var/lib/armada-helper/agent` instead.)

The binary the service manager starts (`/usr/local/bin/armada-agent`, or
`C:\Program Files\Armada\armada-agent.exe`) is a small **supervisor**: it runs the agent as a
child process and is itself never replaced by a self-update. The agent runs from one of two slots
in the state directory, or from the installed binary until the first self-update:

```
state_dir/agent/slots/a/armada-agent
state_dir/agent/slots/b/armada-agent
state_dir/agent/slots.json     which slot is active, any update being tried, how the last one ended
```

A self-update:

1. writes the new binary into the slot not in use, flushed to disk, and runs `-version` on it to
   check it starts and is the expected version;
2. records the pending update in `state.json`, then writes an activation request for the
   supervisor (both flushed to disk), and exits;
3. the supervisor counts the boot in `slots.json` **before** starting the new binary, so even a
   binary that takes the machine down uses up an attempt;
4. the new agent confirms to the supervisor after its first successful heartbeat, and only then
   reports `succeeded` and becomes the active slot.

If the new binary exits three times without confirming, or hasn't confirmed within
`self_update_health_timeout` (default 10 minutes) of its first start, the supervisor stops it and
goes back to the slot that was running before. That agent reports `rolled_back` with the reason
("exited 3 times without reporting healthy", "did not report healthy within 10m0s"). This works
when the new binary crashes immediately, hangs, or can't reach the server.

- **Installing again wins.** If the installed binary changes (a package upgrade, running the
  installer again), the supervisor runs it instead of the self-updated slot.
- **`armada-agent -version`** prints the installed (supervisor) binary's version. The running
  agent's version is what the dashboard shows; `armada-agent doctor` says which slot runs and how
  the last self-update went.
- **Restarts** (the `restart-agent` action, a self-update) are done by the supervisor, so the
  service manager sees one long-running process.
- **Stopping:** the supervisor closes the agent's input and waits 30 seconds before killing it.
- **Older agents** (before the supervisor) update themselves the old way, by replacing the
  installed binary; the new binary then starts as the supervisor. No re-enrollment is needed.
- **`-no-supervisor`** (or `ARMADA_NO_SUPERVISOR=1`) runs the agent in one process, as before:
  for containers whose image is replaced instead of self-updated, or debugging. Self-updates then
  swap the binary in place (keeping `armada-agent.prev`) and roll back after three starts without
  a heartbeat, which can't help a binary that crashes before it gets that far.

---

[← Armada documentation](../README.md#documentation)
