# Customers and projects

Label devices with their customer and project (`customer=acme`, `project=kiosk-rollout`).
Enrollment tokens can add the labels, or use an import or bulk labels.

## Which customer owns a device

The `customer` label says which customer owns a device, and client accounts are usually limited by
it. Changing it moves the device, and what's recorded about it, from one customer's view to another's,
so it is protected:

- **Editing labels can't change it.** Setting, removing or replacing the `customer` label by hand, in
  a bulk operation or an import answers `409` and points to a transfer. Other labels are everyday
  edits.
- **A first customer** (for a device enrolled without one) can be given by fleet-wide operators,
  not by client accounts.
- **A transfer moves a device between customers.** On the device page, admins with the `access`
  permission choose **Move to another customer…**, name the new customer (or none) and give a reason;
  or `armadactl devices transfer <id> --customer globex --reason "sold to Globex"`. It needs a recent
  sign-in ([Confirm it's you](users.md)). In one step:
  - the label changes;
  - actions not yet handed to the device are cancelled (an action the old customer queued doesn't
    run for the new one);
  - the activity log records who moved it, from and to which customer, and why (`device.transferred`).
- **The new customer sees only what happens from then on.** Client accounts don't see the device's
  earlier actions and their output, screenshots, activity, alerts, timeline, outages and history
  charts, or support-bundle contents. The same applies when a device without a customer gets one,
  or a spare takes over a customer's device by an [RMA swap](lifecycle.md): a spare may be a
  returned unit with another customer's past. Fleet-wide staff still see the whole history.
- **The old customer loses it.** Their accounts no longer see the device or its history. Export
  what they need first (the device's support bundle, or [offboarding](#offboarding-a-customer)).
- **Another label key:** if your client accounts use another key (`client=acme`), start the server
  with `-customer-label client`. `-customer-label ""` turns the protection off.

What a transfer doesn't do: actions already handed to the device still finish, and their results
are only shown to fleet-wide staff; customer reports and fleet charts that add devices up don't
split a device's numbers at the transfer.

## The device list

- **Group rows by** customer, project, site or platform: each group says how many of its devices are
  offline or unhealthy, the worst first, and can be folded or selected as a whole.
- **Display** chooses the columns, compact rows, and keeps filters you use often as saved views.
  These are remembered in your browser; filters and grouping are also in the address, to share.
- A device that isn't online shows the health it had when it was last heard from as *was ok*: nobody
  knows how it is now.
- Large fleets load 100 rows at a time. On a phone each device is a card.

## The picker

The bar under the top menu lists the customers and projects your devices have, with their device
counts.

- **Choosing one filters every page** to those devices:
  - the overview tiles and the *Upkeep* section;
  - the device list, search and bulk actions;
  - the rollouts list (rollouts that target any of those devices);
  - the activity log, alerts, certificates and reports.
- **It stays in the address** (`/?customer=acme&project=tills#/devices`), so a view can be bookmarked
  or sent to a colleague.
- **What it doesn't filter:**
  - a device opened by its link still opens;
  - the fleet history charts always show the whole fleet, and say so.
- **It narrows what you see, not what you may do:**
  - client accounts are still limited to their own devices, whatever they pick;
  - the API takes the same filter as the header `X-Armada-View: customer=acme;project=tills`.
- **Other label keys:** to offer different keys, start the server with `-group-labels client,site`
  (default `customer,project`).

## What needs attention

The first section of the overview answers four questions: what is broken, which customers it touches,
what waits for approval and what to do next. Each line has a severity written out (critical,
warning, info), a count, the customers it touches (most affected first) and a **Next:** step with a
link to the page where you take it. Critical lines come first:

| Line | Severity | When |
|---|---|---|
| Identity in question | critical | two copies of a device seem to be checking in, or its hardware changed |
| An incident | critical / warning | firing alerts, as [incidents](alerts.md#incidents): what it is, when it started, its devices, who is on it, and its runbook. The five most important of each severity, then how many more. Alerts about certificates, forecasts, servicing or a paused rollout aren't repeated: they have their own line |
| Critical health, with no alert for it | critical | a device's health check fails and no alert tells anyone |
| Devices offline | warning (devices no alert covers); critical when every device of a customer is offline | an outage at one site reads as one problem, not one per device |
| Certificates | critical (expired, renewal failed) / warning (expiring within 30 days, waiting for the client) | |
| Rollout paused / can't advance | warning | with the reason, e.g. the safety check that isn't met |
| Waiting for approval | warning | says whether you can approve it or must ask someone else |
| Servicing overdue | warning | [planned servicing](servicing.md) past its date, with the plans and devices |
| Deployment freeze | info | which devices and why |
| Alert notifications given up on or stuck | warning | people may not have been told |
| Backups | warning / critical (admins) | shown in its own banner with **Back up now** |

Under the list, **Affected customers** counts, per customer, active devices, offline devices,
critical health, firing alerts and devices whose identity is in question.

Client accounts see only their own devices' lines: nothing about other customers, rollouts, freezes or
notification delivery. Pick a customer or project above to narrow it. `armadactl attention` prints the
same list and exits non-zero when anything is critical (`--strict`: when anything is listed), so it can
feed a monitoring check. The API is `GET /api/v1/attention`.

**On a device's page**, the same kind of list sits at the top: what needs doing on that device, most
urgent first, each with its next step. It gathers what the cards further down show: firing alerts
(and whether they're acknowledged), critical and warning health checks, how long it has been offline
(critical after a day; expected in maintenance), failed or rolled-back updates (the latest per
package, linking to the rollout), configuration that failed or was changed on the device,
certificates expired or expiring within 30 days, overdue [servicing](servicing.md), a warranty that
is ending, actions waiting over an hour, maintenance, being out of service, and a pending key
rotation. When nothing is listed, it says so. The API returns it as
`attention` in `GET /api/v1/devices/{id}`.

## Upkeep

Further down, the overview shows, for the devices in view:

- **Software not on the latest version:**
  - per package, how many devices run the newest release for their channel and platform;
  - which don't, with installed → latest versions and any update already in progress;
  - **Update these** (fleet-wide operators) starts a staged rollout of the newest release to just
    those devices, one rollout per release, with the usual stages and safety checks.
- **Certificates to renew:**
  - expired;
  - expiring within 30 days;
  - waiting for the client to sign a CSR;
  - renewal failed.
- **Disconnections** over the last 24 hours, 7 days or 30 days:
  - how many, on how many devices, and how long they were offline in all;
  - the devices that drop out most;
  - which devices are offline right now.

## How disconnections are tracked

When a device checks in again after losing contact, the server records an outage: when it started
and ended, and why.

- **Network:** the device stayed up but couldn't reach the server. Its uptime spans the gap.
- **Restart:** the device rebooted or lost power during the gap. Its uptime is shorter.
- **Error detail:** the agents (Linux, macOS, Windows and Android) note their failed attempts. The
  next check-in reports when the trouble started and the last error, e.g. `lookup fleet.example.com:
  no such host` or `i/o timeout`.
- **Short drops count too:** drops shorter than the offline threshold are recorded as long as the
  agent noticed them.
- **Where outages show:**
  - on the device's timeline (*Connectivity*);
  - at `GET /api/v1/devices/{id}/outages`;
  - in the overview.
- **Retention:** outages are kept as long as health history (90 days by default).
- **When an outage starts:** with the agent's report, it starts at the agent's first failed attempt,
  which is the next heartbeat after the connection went. Without one, it starts at the last check-in.

## Health data during outages

While an agent can't reach the server, it keeps one reading every 5 minutes: its check results,
load, memory and disk.
- **Where readings are kept:** they're saved on the device, so a restart doesn't lose them. The
  Linux/macOS/Windows agents keep up to a week of readings; Android keeps a day.
- **When the server is back:** the agent uploads them, 100 per heartbeat, and the server stores them
  at their original times. The device's charts then show what happened during the outage, at full
  resolution and in the hourly roll-ups.
- **What isn't filled in:** the `online` series. Availability still shows the device as unreachable,
  because it was.

## Remote screenshots

Take a screenshot of a kiosk or signage screen from its device page (**Screenshot**). It's useful when
a customer says "the screen looks wrong".

**Privacy controls.** Every one of these must allow it:
- **The server:** it's started with `-screenshots` (off by default).
- **The device:** its agent config has `allow_screenshots: true` (off by default), so whoever runs
  the device has agreed to it.
- **The person asking:** taking or viewing one needs the operator role on that device. The activity
  log records each request and who made it.
- **Retention:** images are deleted after `-screenshot-retention` (7 days by default). They aren't
  included in backups.

**How the agent captures the screen:**
- **Linux:** `grim` (Wayland), ImageMagick `import` or `scrot` (X11, `DISPLAY=:0` by default), or
  `gnome-screenshot`.
- **macOS:** `screencapture`. The agent needs the Screen Recording permission.
- **Windows:** PowerShell. A service running in session 0 can't see the desktop, so run the agent in
  the user's session, or use `screenshot_command`.
- **Kiosks that run as another user:** set `screenshot_command`, e.g.
  `["sudo","-u","kiosk","env","DISPLAY=:0","import","-window","root","png:-"]`.
- **Android:** not supported. It only allows screen capture after someone accepts a prompt on the
  device.

The image appears under the device's **Actions**: choose **Show screenshot**, and click the image to
download it.

## Network check

**Network check** on a device's page tests the route from the device to the server, step by step. It's
also available for many devices from the device list, as a scheduled action, or with
`armadactl devices netcheck <id>`, which waits and prints the report.

- **What it checks:**
  - interfaces and default gateway (pinged on Linux);
  - proxy;
  - DNS;
  - TCP to the server or proxy;
  - the TLS handshake, with the certificate, its expiry and whether the device trusts it;
  - three HTTPS round trips to `/healthz`.
- **Android** also reports the network type (Wi-Fi, mobile, ethernet) and whether Android sees
  internet access there.
- **The result:** a readable report under **Actions**. It stops at the first step that fails and says
  what that usually means, e.g. *the device doesn't trust the server's certificate; with a private
  CA, set `ca_cert`*.
- **Who can run it:** client operators too, since it changes nothing on the device.

```
Server      https://fleet.example.com
Interfaces  eth0 192.168.1.20/24
Gateway     192.168.1.1 · ping: 3 packets transmitted, 3 received, 0% packet loss
Proxy       none: connecting directly
DNS         fleet.example.com → 203.0.113.10 (12 ms)
TCP         server fleet.example.com:443 connected in 35 ms
TLS         handshake 80 ms · TLS 1.3 · fleet.example.com · expires 2027-01-01 (47 days) · trusted
HTTPS       /healthz 200 in 95 ms (3 of 3 tries: 88 ms, 95 ms, 102 ms)

Result: OK. The server is reachable.
```


## Offboarding a customer

When a customer leaves, **Users → Customer offboarding** (or `armadactl offboard`) exports what
Armada holds about them and then removes it in one step. A customer is its labels, e.g.
`customer=acme`; anything whose scope includes all of them belongs to the customer.

1. **Preview** (`armadactl offboard plan --label customer=acme`) lists what would go:
   - devices with those labels;
   - accounts limited to that customer (deleted), and accounts that also have access to other
     customers (they lose only this one);
   - group mappings, enrollment tokens, alert rules, notification channels, event webhooks,
     pre-registrations, scheduled actions, maintenance windows, report schedules, certificate
     policies and service plans made for the customer.
2. **Export** (`armadactl offboard export --label customer=acme`) downloads a zip:
   - `devices/`: one file per device with its inventory, updates, alerts, disconnections,
     certificates, service records and hourly health history (as far back as history is kept);
   - `activity.csv`: activity about the customer's devices or by its accounts, with each event's
     hash;
   - `accounts.json`, `settings.json` and `manifest.json`.

   Passwords, device keys, tokens and webhook secrets are never included.
3. **Offboard** (`armadactl offboard run --label customer=acme --confirm customer=acme`): you type
   the labels to confirm. Devices are deleted, or kept as retired records with `--retire` (the
   checkbox). Either way their keys stop working.

Only fleet admins can do this. The export and the offboarding are recorded in the activity log
(`customer.exported`, `customer.offboarded`, and each device removed).

---

[← Armada documentation](../README.md#documentation)
