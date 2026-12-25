# Vulnerability inventory

Linux agents report the OS packages installed on each device. The server matches them against
published vulnerability records, and shows which devices have which known vulnerabilities, how
bad they are and which package version fixes them. An [alert rule](#alerts) can tell you about new
serious ones.

The records come from [osv.dev](https://osv.dev). There are two ways to get them:
- **[Automatic updates](#automatic-updates):** the server downloads them and keeps them current.
  Off by default.
- **[By hand](#importing-by-hand):** you download files and import them. By default the server
  fetches nothing from the internet, so this works on an air-gapped network.

## What is covered

| Distribution | Package database read | Records (OSV ecosystem) |
|---|---|---|
| Debian, Raspberry Pi OS | `/var/lib/dpkg/status` | `Debian` |
| Ubuntu | `/var/lib/dpkg/status` | `Ubuntu` |
| Alpine | `/lib/apk/db/installed` | `Alpine` |
| AlmaLinux | `rpm -qa` | `AlmaLinux` |
| Rocky Linux | `rpm -qa` | `Rocky Linux` |

- The agent names the release from `/etc/os-release`: `Debian:12`, `Ubuntu:24.04`,
  `Alpine:v3.19`, `AlmaLinux:9`, `Rocky Linux:9`. Raspberry Pi OS is matched as the Debian
  release it follows.
- Other distributions (Fedora, RHEL, openSUSE, Arch, ...) report their packages if they use
  dpkg, apk or rpm, but there is nothing to match them against yet. The report says so.
- Windows, macOS and Android devices report no packages.
- Application dependencies (npm, PyPI, Go modules, container images) are not covered. This is
  about the operating system's packages.

## Agent

On by default. The agent reads the package database at start-up and again whenever the database
changes, or every 6 hours. Each check-in sends a short hash of the list. The full list is sent
only when the server doesn't already hold that exact list: after an install or upgrade, or
the first time. Devices built from the same image share one stored copy.

To turn it off on a device, put this in its config:

```json
{ "software_inventory": false }
```

To see what a device sends, run `armada-agent inventory` on it.

The list holds package names, versions, architectures and source package names. It holds no file
contents or configuration. Up to 20,000 packages are sent. A server older than this release
ignores the list, and the agent stops sending it.

## Automatic updates

```bash
armada-server ... -vuln-updates
```

| Flag | Environment | Default |
|---|---|---|
| `-vuln-updates` | `ARMADA_VULN_UPDATES` | off |
| `-vuln-updates-every` | `ARMADA_VULN_UPDATES_EVERY` | `24h` (at least `1h`) |
| `-vuln-updates-url` | `ARMADA_VULN_UPDATES_URL` | `https://osv-vulnerabilities.storage.googleapis.com` |

- **What is downloaded:** only data for the distributions your devices run. When a device with
  another one enrolls, its data is fetched within a minute or two.
- **How much:** the first time, the distribution's complete export (956 MB for Ubuntu in December 2026, and growing; the others are
  much smaller). It needs that much free disk in the data directory while it is imported, and about
  1.5 GB more for the database if you use all five. After that, only the list of changes and the records that
  changed. If more than 2,000 changed, the complete export is downloaded again.
- **Failures:** tried again every hour. What was missed is taken in when it works again. The first failure is in
  the activity log (`vulns.update_failed`), and the [setup check](operations.md) warns once a
  distribution has missed two updates. An interrupted download starts over.
- **What osv.dev learns:** your server's IP address and which distributions you use. No device,
  package or customer names are sent.
- **Network:** outgoing HTTPS to that one host. A proxy is taken from `HTTPS_PROXY`.
- **Mirror:** `-vuln-updates-url` can point to a copy with the same layout: `<distribution>/all.zip`,
  `<distribution>/modified_id.csv` and `<distribution>/<record ID>.json`. It must be HTTPS, as the
  records aren't signed.
- **To check now:** `armadactl vulns update`, or **Check for updates now** on the Vulnerabilities
  page (admin). `armadactl vulns status` shows how each distribution stands.

Importing by hand still works with this on.

## Importing by hand

The records are in the [OSV](https://osv.dev) format. osv.dev publishes one zip per ecosystem:

```bash
curl -fLO https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip
```

```bash
armadactl vulns import all.zip
```

Rename the zips per ecosystem if you import several (`Debian.zip`, `Ubuntu.zip`); the file
name is what the import history shows. For Rocky Linux the folder name has a space:
`Rocky%20Linux/all.zip`.

- Importing needs an admin, and a recent sign-in or confirmation from a dashboard session.
  Each import is recorded in the activity log (`vulns.imported`).
- An import adds new records and replaces older copies. Records marked withdrawn are removed.
  Importing the same file twice changes nothing. Records for ecosystems Armada doesn't match
  (npm, PyPI, ...) are counted and skipped, so a full `all.zip` of every ecosystem also works.
  It is just bigger.
- An upload can be up to 4 GB. Records over 8 MB are refused. Behind a reverse proxy, raise its
  body limit for this path (nginx: `client_max_body_size`).
- You can also import a JSON array of records, or a single record.
- Import fresh data regularly. The [setup check](operations.md) warns when devices report packages
  but no data is imported, or the last import is more than 30 days old.

```bash
armadactl vulns status
```

`vulns status` lists the records held per release and the recent imports.

## Alerts

An [alert rule](alerts.md) with the condition `vulnerability` fires when devices have packages with
known **critical** vulnerabilities that an update fixes. With `min_severity` set to `warning`
("high" in the dashboard), high ones count too.

```bash
armadactl rules create --name "Critical CVEs" --condition vulnerability --channel CHANNEL_ID
```

- **One alert for what was found at the same time.** A day's new vulnerabilities notify once, whatever
  the number of devices. The next day's notify again, also while the first aren't fixed. The first
  alert after you add a rule covers everything that is already there.
- **What counts as new:** a vulnerability none of your devices had before, one that gets a fix, or
  one whose rating is raised to the level the rule watches.
- **It clears** when the last device it covers has the fixed packages, looked at every five minutes.
- Vulnerabilities without a fix don't fire: there is nothing to install. They stay on the
  Vulnerabilities page.
- Maintenance windows don't hold it. Devices that are spare, in repair or retired don't count.
- Clients can have their own rules, for their own devices.

Alerts work with either way of getting the data, but are only as timely as the data is.

## Reading the results

```bash
armadactl vulns                          # across the fleet: worst and most widespread first
armadactl vulns --severity high --fixable
armadactl vulns --device dev_abc123      # one device
armadactl vulns packages dev_abc123      # the packages it reported
```

In the dashboard:
- **Vulnerabilities** in the menu shows the fleet view.
- Each Linux device's page has a **Vulnerabilities** card.

Client accounts see their own devices only.

- **Severity** is the record's CVSS v3 base score when it has one, otherwise the distribution's
  own rating (Ubuntu's priority; Debian, Alpine and AlmaLinux ratings where the record gives one).
  It is mapped to critical, high, medium or low. `unknown` means the record gives neither.
- **Fixed in** is the first version of the package that fixes it. Installing updates
  (`apt upgrade`, `apk upgrade`, `dnf upgrade`) moves the device past it, and the next inventory
  drops the finding. "No fix yet" means the distribution hasn't published one.
- **Package** is the name the record uses. For Debian and Ubuntu that is the source package
  (`openssl`), which can cover several installed packages (`libssl3`, `openssl`).

## Installing the fixes

Armada can have a Linux device install the updates that fix what was found. Each device has to
allow it, in its agent config:

```json
{ "allow_os_updates": true }
```

Then restart the agent, and check with `armada-agent doctor`.

**One device:** choose **Install fixes** on its Vulnerabilities card, or

```bash
armadactl vulns fix dev_abc123 --severity high
```

which waits and prints what changed. `--severity high` means high or worse; without it, everything
that has a fix is updated. `--package NAME` (repeatable) limits it to those installed packages.

**Several devices:** try a few first. Without `--yes` this only shows what would happen:

```bash
armadactl bulk os-update --label ring=canary --severity high
```

**Every week:** a [scheduled action](bulk-operations.md#scheduled-actions).

```bash
armadactl schedules create --name "Patch night" --op os-update --severity high --label site=lab --at 02:10 --days sun --tz Europe/Berlin
```

**What happens:**

1. The server lists the installed packages with a known vulnerability that has a published fix. The
   action names them, so the activity on the device page shows exactly what was asked for.
2. The device's own package manager updates those packages, and what they need, from the
   repositories the device already uses. Nothing is removed, other packages are left alone, and
   configuration files changed on the device are kept.
3. The result lists each package with its old and new version, and what couldn't be updated. The new
   package list follows by itself, and the findings go.

| Package manager | What runs |
|---|---|
| apt | `dpkg --configure -a`, `apt-get update`, `apt-get install --only-upgrade --no-remove`; packages on hold are left alone and reported |
| apk | `apk update`, `apk upgrade PACKAGE…` |
| dnf | `dnf --refresh upgrade PACKAGE…` |

**Good to know:**

- **It doesn't restart the device.** The result says when the distribution asks for a restart.
  Package scripts may restart their own services. Other programs keep the old library until they
  are restarted.
- **There is no way back.** Armada keeps no copy of the old packages. Start with a few devices.
- **It waits its turn.** An Armada update being installed goes first, and none starts meanwhile. While
  packages are being updated the agent refuses to restart itself or the device.
- **A [rollout freeze](server.md#rollout-freezes-and-concurrency-limits) that covers the device
  stops new ones.** One that is already queued still runs.
- **Interrupted** (power, or the agent's service stopped)? The result is `unknown`. The next one
  finishes what dpkg had started; on other systems look at the package manager's own log.
- **No newer version?** The result says so if the device's repositories don't have the fix: a mirror
  that is behind, or a release that no longer gets updates.
- **The hardened systemd profile rules it out:** the system is read-only for the agent there.
  Image-based systems (OSTree and the like) are refused too.
- Time limits: an hour, or `command_timeout` if that is longer.

## Limits and known gaps

- **What is installed is not what is running.** Each finding is about an installed package. A
  library upgraded on disk is still loaded in old form by processes that haven't restarted. An
  installed kernel isn't the running kernel until a reboot.
- **Distribution backports are only as good as the records.** Matching relies on the
  distribution's own records, which account for its backported fixes. Records from upstream
  projects (CVE ranges in upstream versions) are not used.
- **Ubuntu Pro (ESM) and FIPS records are skipped.** A device on Ubuntu Pro with an ESM-only fix
  installed may still show the finding, as "no fix yet".
- **A record's ranges are taken as published.** A record with an error in it gives a wrong answer
  here too.
- **Testing.** Matching was tested against hand-written records in the OSV format, including
  the shapes the Debian, Ubuntu, Alpine and AlmaLinux records take. The version comparison
  was tested against dpkg's, rpm's and apk's own rules. The [Vulnerability data](../.github/workflows/vulndata.yml)
  workflow imports the complete osv.dev exports for AlmaLinux, Alpine, Debian, Rocky Linux and
  Ubuntu every week. It then matches the real package databases of nine container images:
  current and older releases of each, read by `armada-agent inventory`. It checks that known
  vulnerable packages are found and that an up-to-date image shows few findings. A server
  with `-vuln-updates` updates itself from osv.dev. Agents in older Debian, Ubuntu, Alpine, AlmaLinux
  and Rocky Linux images then install the fixes from the distributions' own repositories. Automatic updates are also tested against a
  stand-in for osv.dev: failures, withdrawn and broken records, and wrong contents.
- **Size and speed** (measured in that workflow, December 2026):
  - **Records:** 171,673 records naming 57 releases.
  - **Database:** about 1.5 GB of the database file.
  - **Imports:** the Ubuntu export (920 to 956 MB) took 3.5 to 6 minutes; the others take 4 to 30
    seconds.
  - **Automatic updates:** the first for Alpine and Rocky Linux together took 11 s, and fetching 50
    changed records after that 0.7 s.
  - **Memory:** the server's peak memory during the imports was 850 MB. Records stay in the
    database, looked up per package, so a server holds about 2 MB for them afterwards.
  - **Matching:** a device's report takes 6–44 ms.
  - **Looking for alerts:** 19 s for 25,000 devices whose package lists all differ (400 packages
    each, 2,000 records), after new data. It runs in the background; the alert engine then takes about
    0.1 s per pass. Devices built from one image cost almost nothing extra.
- **Records osv.dev deletes** without marking them withdrawn stay in the database.
- **AlmaLinux records carry their rating in the title** ("Important: openssl security
  update") rather than in a field. Armada reads it from there when a record has no other rating.

## API

| Endpoint | |
|---|---|
| `GET /api/v1/vulnerabilities` | Across the devices you can see (`?severity=high`, `?fixable=1`, `?limit=`) |
| `GET /api/v1/devices/{id}/vulnerabilities` | One device |
| `GET /api/v1/devices/{id}/software` | The packages a device reported |
| `POST /api/v1/devices/{id}/actions` | Install the fixes: `{"type":"os-update","args":["severity=high"]}`. `args` may also hold `package=NAME`, repeated. 409 with the reason if there is nothing to do or the device doesn't allow it |
| `GET /api/v1/vulnerabilities/status` | Records held per release, automatic updates, recent imports |
| `POST /api/v1/vulnerabilities/update` | Check for new data now, in the background (with `-vuln-updates`); admin |
| `POST /api/v1/vulnerabilities/import` | The file as the request body (`?file=` names it); admin |
