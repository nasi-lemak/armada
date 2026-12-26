# Configuration profiles

A profile is configuration the server keeps applied on every matching device (by labels and/or
channel). Change it once and devices pick it up within seconds. Connected devices are woken, and the
rest pick it up at their next heartbeat. Each device reports what it applied, so the **Config** page
shows how many devices have applied each profile, are still pending, or failed.

| Kind | Devices | What it does |
|---|---|---|
| `files` | Linux and other agents | Writes files into a directory the agent's `managed_config` names, then runs that entry's reload command |
| `agent` | Linux and other agents | Overrides `maintenance_window` and/or `auto_update` |
| `android_app` | Android | An app's managed configuration (see [App settings](android.md#app-settings-and-os-updates)) |
| `android_system_update` | Android | OS update policy: automatic, windowed or postpone |

**Files** are safe by construction:

- The agent only writes into directories listed in its own config. The server can't name a path:

  ```json
  "managed_config": {
    "kiosk": { "dir": "/etc/kiosk", "reload_command": ["systemctl", "reload", "kiosk"] }
  }
  ```

- Files are written atomically, and never through a link: if a file in the directory is a symbolic
  link, a folder or anything else that isn't a plain file, the agent leaves it alone and reports an
  error. Someone who can write to the directory therefore can't use the agent (which runs as root)
  to change a file elsewhere.
- If the reload command fails, the previous files are put back and
  reloaded, and the device reports the error.
- Files a profile no longer lists, or whose profile is deleted, are removed.
- Content can be a template filled in per device: `{{.Device.Name}}`, `{{.Device.ID}}`,
  `{{.Device.Channel}}`, `{{index .Device.Labels "site"}}`, `{{.Device.Info.Hostname}}`.

  A profile with a field that doesn't exist isn't saved. If the content can't be filled in for one
  device (`slice` of a label it doesn't have, say), that device keeps what it has and shows the error.

**Before saving**, the dashboard shows a review: how many devices get, change or lose configuration,
where another profile wins, and what changes in the profile. Disabling, deleting and restoring say
the same first.

**Trying a change on a few devices first.** The review offers to start with 1 to 20 devices; the
dashboard suggests it when a change reaches five or more. Armada picks devices that are online, well
and not in maintenance, from different customers where it can. The others keep the version before.

- When all of them have applied it and stayed well for the time you set (15 minutes by default),
  every device gets it.
- If one can't apply it, goes silent or gets a critical health problem, or doesn't apply it within
  half an hour, it stops there. The overview says so, with the reason. **Go back** undoes it on the
  trial devices; **Give it to everyone now** continues; or correct the profile and try again.
- Saving without a trial, disabling, deleting and restoring a version are for every device at once.
- A change that cuts a device off the network can't be undone from Armada on that device. The trial
  is there so that it is one device, not all.

From the command line: `config apply -f profiles.json --try 3 --for 30m`, then `config go-on` or
`config go-back`.

**Which profile applies.** When several enabled profiles of the same kind and target match a device,
the highest `priority` wins (then the most recently changed). Profiles are not merged, so give a
site- or customer-specific profile a higher priority than the fleet-wide one.

Manage them in the dashboard, or keep them in version control and apply them with the CLI:

```json
[
  { "name": "Kiosk settings", "kind": "files", "target": "kiosk",
    "selector": { "labels": { "customer": "acme" } },
    "files": [
      { "name": "kiosk.ini", "content_file": "kiosk.ini", "template": true },
      { "name": "secrets.env", "content_file": "acme.env", "mode": "0600" }
    ] },
  { "name": "Night installs", "kind": "agent", "agent": { "maintenance_window": "01:00-04:00" } },
  { "name": "Kiosk app", "kind": "android_app", "target": "com.example.kiosk",
    "values": { "server_url": "https://api.example.com", "kiosk_mode": true } },
  { "name": "OS updates at night", "kind": "android_system_update",
    "system_update": { "type": "windowed", "window_start": "02:00", "window_end": "04:00" } }
]
```

```bash
armadactl config apply -f profiles.json --dry-run   # which devices would change, and how
armadactl config apply -f profiles.json   # creates or updates by name
armadactl config list
```

Profile contents are stored in the server database in plain text (and in backups). Don't put secrets
there that the server's administrators shouldn't see.

---

[← Armada documentation](../README.md#documentation)

## History

Every save of a profile is kept as a version (the last 50 per profile):
who saved it, when, and what changed ("priority 0 → 5; kiosk.conf
changed"). Under **Config**, **History** on a profile lists them; **Show
changes** gives a line-by-line comparison with the version before, and
**Restore** makes an earlier version current again. Devices apply it within
seconds. A restore is saved as a new version, so it can be undone the same way.

Deleting a profile keeps its history, so a profile deleted by mistake can be
brought back by its ID:

```bash
armadactl config history kiosk           # versions, newest first
armadactl config diff kiosk              # what the latest save changed
armadactl config diff kiosk 5 2          # version 5 against version 2
armadactl config restore kiosk 4
armadactl config restore cfg_… 7         # a deleted profile
```

Profiles saved before history was kept get their first version the next time
they change (their state just before that change), so that change can be
undone too.

## Drift

Configuration *drifts* when a device stops matching its profile after it
was applied: someone edits a managed file over SSH, a package upgrade
replaces it, a clean-up script deletes it.

The Linux agent remembers the SHA-256 of every file it writes and compares
the files on disk with it every five minutes. A changed, replaced or
deleted file marks that configuration **drifted**, naming the files, and
the device reports it at its next check-in. What happens next is the
profile's choice (`on_drift`):

- `restore` (the default): the server sends the profile's files again and
  the agent writes them back and runs the reload command, as for any change.
- `report`: the files are left alone and the drift is only shown, for
  example while someone on site is troubleshooting. Put the files back by
  hand, or switch the profile to `restore`, and it clears.

Each drift is recorded in the activity log (`config.drifted`, at most once an
hour for the same change on the same device), so event webhooks can pass it
on. To be notified, add an alert rule with the
[`config` condition](alerts.md): it fires for configuration that stays failed or
drifted (10 minutes by default), not for drift that is put straight back.

**Config → Drift** lists, fleet-wide, every device whose configuration
doesn't match its profiles: changed on the device, failed to apply, not
applied yet (often an offline device), or no longer wanted but still being
removed. The same report is available as

```bash
armadactl config drift                         # summary and table
armadactl config drift --state drifted,failed --group grp_… --csv > drift.csv
```

and as `GET /api/v1/config/drift` (filters: `state`, `group`, `label`,
`profile`).

Agents from before drift checks recorded no file hashes. After upgrading,
the agent asks for each profile's content once and compares it with the
files on disk without rewriting them or running the reload command; if
the files were changed while the old agent ran, that is drift and is
handled as above. Android app settings and agent settings aren't files
on disk and aren't checked for drift.
