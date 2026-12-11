# Vulnerability inventory

Linux agents report the OS packages installed on each device. The server matches them against
vulnerability records that you import, and shows which devices have which known
vulnerabilities, how bad they are and which package version fixes them.

Nothing is fetched from the internet: you download the records yourself and import them. This
works the same on an air-gapped network.

## What is covered

| Distribution | Package database read | Records to import (OSV ecosystem) |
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

## Importing vulnerability data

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
- An upload can be up to 1 GB. Records over 8 MB are refused. Behind a reverse proxy, raise its
  body limit for this path (nginx: `client_max_body_size`).
- You can also import a JSON array of records, or a single record.
- Import fresh data regularly. The [setup check](operations.md) warns when devices report packages
  but no data is imported, or the last import is more than 30 days old.

```bash
armadactl vulns status
```

`vulns status` lists the records held per release and the recent imports.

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
  vulnerable packages are found and that an up-to-date image shows few findings.
- **Size and speed** (measured in that workflow, December 2026):
  - **Records:** 171,673 records naming 57 releases.
  - **Database:** about 1.5 GB of the database file.
  - **Imports:** the 920 MB Ubuntu export took 3.5 minutes; the others take seconds.
  - **Memory:** the server's peak memory during the imports was 850 MB. Records stay in the
    database, looked up per package, so a server holds about 2 MB for them afterwards.
  - **Matching:** a device's report takes 6–44 ms.
- **AlmaLinux records carry their rating in the title** ("Important: openssl security
  update") rather than in a field. Armada reads it from there when a record has no other rating.

## API

| Endpoint | |
|---|---|
| `GET /api/v1/vulnerabilities` | Across the devices you can see (`?severity=high`, `?fixable=1`, `?limit=`) |
| `GET /api/v1/devices/{id}/vulnerabilities` | One device |
| `GET /api/v1/devices/{id}/software` | The packages a device reported |
| `GET /api/v1/vulnerabilities/status` | Records held per release, recent imports |
| `POST /api/v1/vulnerabilities/import` | The file as the request body (`?file=` names it); admin |
