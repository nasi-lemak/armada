# Alerts

Alerts tie a **rule** to one or more **channels**. You can set them up on the dashboard's **Monitoring**
page or with the CLI.

| Condition | Fires when | Resolves when |
|---|---|---|
| `health` | a matching device has a check at `warning` or `critical`. You can limit it to some kinds of check, such as `storage` or `power`. | the checks recover |
| `device_offline` | a device hasn't checked in for N minutes | it checks in |
| `flaky_connectivity` | a device lost its connection at least N times (default 5) within H hours (default 24). The alert says how many were network drops or restarts, and gives the last error. | the drops age out of the window |
| `site_silent` | (central servers) a site server hasn't reported for M minutes (default 30) | it reports again |
| `site_outage` | at least N devices (default 3) **and** P% (default 50) of the devices sharing a label value (`group_by`, default `site`) have been offline for M minutes (default 5). One alert per site: usually its internet, power or proxy is down. | enough of them are back |
| `update_failed` | an update fails or rolls back. All failures in one rollout fold into one alert. | after an hour |
| `deployment_paused` | a rollout auto-paused (or was paused) | it is resumed or aborted |
| `forecast` | at the current rate, a device's [disk fills, memory runs out, storage wears out or a sensor reaches 90 °C](health.md#trends) within `within_days` (default 7). `check_kinds` limits it to some of `disk_space`, `memory`, `storage`, `temperature`. Critical when it is close (disk and heat 7 days, memory 3, wear 30). | the trend stops (space freed, a program restarted) or the date moves out of the window |
| `service_due` | [planned servicing](servicing.md) is overdue, or due within `within_days` (default 0: only what is overdue). One alert per plan and customer, however many devices. Maintenance doesn't hold it, as the work is often done in one | the work is recorded, or postponed, on every device it names |
| `vulnerability` | devices have packages with known critical [vulnerabilities](vulnerabilities.md#alerts) that an update fixes; with `min_severity` `warning`, high ones too. One alert for what was found at the same time, however many devices, so new ones always notify. Not held by maintenance. | the last device it covers has the fixed packages |
| `cert_expiry` | a managed certificate on a device is within N days of expiring (default 30; critical within 7) | it's renewed |
| `server_cert_expiry` | the server's own TLS certificate is within N days of expiring (default 21; critical within 7), or devices may not trust it | it's renewed |
| `device_identity` | a device's identity is [in question](security.md#copied-keys): two machines seem to use its key, it reports different hardware, or its key was used without the [hardware key](security.md#hardware-bound-device-keys) it is bound to (then for 24 hours after the last try). Not held by maintenance. Not for client rules. | an admin clears it |
| `config` | a device's configuration has failed to apply, or was [changed on the device](configuration.md#drift), for at least `for_minutes` (default 10). Drift the server puts straight back doesn't fire; drift on a report-only profile, or that keeps coming back, does. Not for client rules. | it is applied again |

Alerts notify when they fire and when their severity escalates. They can repeat every N minutes, and
notify again when they resolve. Delivery is durable and retried; see [Delivery](#delivery).

**Channels:**
- **Webhook:** any URL, with custom headers. Set a secret and every request carries
  `X-Armada-Signature: sha256=<HMAC of "timestamp.body">` and `X-Armada-Timestamp`. Without a body
  template, the body is Armada's JSON notification. With one, it's a Go template, so you can fit
  PagerDuty, Opsgenie, Microsoft Teams, Discord, Telegram or your own API. For example, PagerDuty Events v2:

  ```
  {"routing_key":"<key>","event_action":"{{if eq .Status "resolved"}}resolve{{else}}trigger{{end}}",
   "dedup_key":"{{.AlertID}}","payload":{"summary":{{json .Summary}},"severity":"{{.Severity}}","source":"{{.DeviceName}}"}}
  ```

  Template fields: `.Status`, `.Severity`, `.Rule`, `.Condition`, `.Summary`, `.DeviceID`, `.DeviceName`,
  `.DeviceLabels`, `.DeploymentID`, `.URL`, `.StartedAt`, `.ResolvedAt`, `.Count`, `.AlertID`.
  Helper functions: `json`, `upper`, `lower`.
- **Slack:** an incoming webhook URL.
- **Email:** SMTP with STARTTLS on 587 or implicit TLS on 465. Either name a server per channel, or
  leave the server out to use the server's relay (`-smtp-host`, `-smtp-port`, `-smtp-username`,
  `-smtp-from`, and `ARMADA_SMTP_PASSWORD` in the environment).

```bash
armadactl channels create --name oncall --type webhook --url https://events.pagerduty.com/v2/enqueue --template "$(cat pd.tmpl)"
```

```bash
armadactl rules create --name "Storage failing" --condition health --min-severity warning --kind storage --channel <id>
```

Set `-public-url` on the server so notifications link to the device page. Secrets aren't returned by
the API.

## Delivery

Every notification is written to the database (the *outbox*) before anything is sent, so a
restart, crash or full queue doesn't lose it. From there:

- **Each channel gets its notifications in order**, one at a time, so "resolved" never arrives
  before "firing". **Channels don't wait for each other:** a slow mail server holds up only its
  own channel. Up to `-notify-workers` (default 8) channels send at once.
- **Failed sends are retried** with exponential backoff (10 seconds, doubling, at most 30 minutes
  apart, with ±20% jitter). Each attempt is kept with its time, duration and error.
- **Given up on** after `-notify-max-attempts` (default 20) attempts or `-notify-max-age` (default
  24h), whichever comes first. That is recorded in the activity log as `alert.delivery_failed`,
  and the setup check warns. Given-up notifications are kept 30 days, delivered ones 7.
- **Retry by hand** from **Monitoring → Notifications**, or
  `armadactl notifications retry <id>`, once the channel is fixed. Someone who may edit the
  channel can retry it; the retry is logged as `alert.delivery_retry`.
- **The same notification isn't queued twice** while an identical one is still waiting.
- **At least once:** a send cut short by a crash is repeated after the restart. Webhooks carry
  `X-Armada-Delivery: <id>`, the same on every attempt at one notification, so a receiver can drop
  repeats (PagerDuty does that by itself with `dedup_key`).

```bash
armadactl notifications list --status dead      # given up on
armadactl notifications show 42                 # one notification and every attempt
armadactl notifications retry 42
```

`armada_notification_queue_length`, `armada_notification_oldest_pending_seconds`,
`armada_notification_dead_letters` and `armada_notification_attempts_total{result}` on `/metrics`
show how delivery is doing. Test notifications (**Send test**) are sent straight away, not queued,
so you see the error at once.

## Acknowledging alerts

Acknowledge a firing alert to say someone is on it, from the **Monitoring** page or with
`armadactl alerts ack <id> --note "replacing the disk"`.

- **Repeat notifications stop** until the alert resolves.
- **Getting worse still notifies.** If the severity escalates (warning to critical), the alert
  notifies as usual and the acknowledgement is cleared.
- `armadactl alerts unack <id>` brings repeats back.
- **Who can acknowledge:** anyone with the support role or above on the alert's device. A client's
  support staff can acknowledge their own devices' alerts. Rollout alerts (`update_failed`,
  `deployment_paused`) need the support role fleet-wide.
- The activity log records who acknowledged an alert and their note.

## Incidents

When a site loses its internet, every device there goes offline at once. Armada pages for that
**once**, as the site:

- A `device_offline` alert whose device is one of a firing `site_outage`'s offline devices is
  **grouped under it**. It is recorded (and shown, marked *grouped*), but not notified, repeated or
  escalated on its own.
- It is grouped only when that costs nobody a notification: the site rule belongs to the same client
  (or both are vendor rules) and reaches every channel the device rule does, escalation steps
  included. Otherwise both notify, as before.
- When the site recovers, any of its devices **still** offline is notified then, on its own: that is
  now its own problem. Devices that came back with the site resolve quietly: nobody was told about
  them, so there is no "resolved" either.

The Monitoring page (and `GET /api/v1/incidents`,
`armadactl incidents`) groups firing alerts that are probably one problem:

- a site outage with the device alerts grouped under it;
- alerts from one rule with the same reason, started within 30 minutes of each other (the same disk
  filling up on a batch of kiosks after a release). Reasons are compared with numbers, addresses
  and IDs taken out, as for a rollout's failures (*Why devices failed* in [the server guide](server.md)).

Each incident shows its severity, how many alerts and devices it has, which devices, and when it
started. **Acknowledge all** acknowledges every alert in it at once (`armadactl incidents --ack KEY
--note …`, or `POST /api/v1/alerts/ack` with the alert IDs); alerts you may not acknowledge are
skipped with the reason.

### An incident's page

Open an incident from the overview, Monitoring, a device's timeline or a notification
(`#/incidents/<alert ID>`, `GET /api/v1/incidents/{alert}`). Any of its alerts leads there, and the
address keeps working after devices recover, for as long as the alerts are kept. It shows:

- **whether it is over:** how long it lasted, and how many of its devices have recovered;
- **what they have in common:** labels (site, customer…), platform, model, channel and software
  versions that at least 80% of the affected devices have and at most half of the others do, with
  the counts. It is where to look first, not proof of a cause;
- **what changed in the day before** on those devices (updates, configuration, actions, lifecycle)
  and, for staff, fleet-wide (freezes, maintenance, self-healing rules, rollouts that reached them).
  "Nothing Armada knows of" means that: changes made outside Armada aren't seen;
- **what happened since:** who acknowledged it, escalations, recoveries;
- **notes** by anyone with the support role or above: what you found, tried or agreed. Notes by
  fleet-wide staff are internal unless you tick *Show it to the customer too*; notes by a customer's
  account can always be read by staff and by that customer. They are kept as long as the alerts.

A failed update is one alert per rollout. Its page lists every device that failed. A customer's
account sees its own failed devices, and never the names or number of anyone else's.

If at least 80% of the fleet (and ten devices or more) goes silent within ten minutes, *What needs
attention* first suggests checking the Armada server's own internet connection, DNS name,
certificate and proxy.

## Maintenance

Maintenance marks devices as expected to be down or noisy, for example while you replace a screen,
move a store, or reboot a site every Sunday night. While a maintenance covers a device:

- **Alerts are held.** No new alerts fire for it. Alerts already firing neither repeat nor resolve, so
  nobody gets a "resolved" in the middle of the work.
- **When it ends, alerting resumes.** A problem still present then (the device is still offline, the
  disk still full) fires right away, and alerts that cleared during the work resolve.
- **Updates are paused.** Rollouts don't offer it new updates, and the held updates go out when the
  maintenance ends. An install already under way finishes.
- You can turn either effect off (`suppress_alerts: false` or `pause_updates: false`, or
  `--updates-only` and `--alerts-only` in the CLI).
- The device shows a **maintenance** badge, with the end time, in the device list and on its page.
  Alerts held this way are marked on the Monitoring page.

A maintenance targets devices by ID, labels or channel. It is either:

- **One-off:** a start (default now) and an end, at most 30 days apart. On a device's page,
  **Start maintenance** covers just that device for a chosen time.
- **Recurring:** daily windows on chosen days in a time zone, for example `02:00-04:00` on Sundays in
  `Asia/Singapore`. It applies only inside the windows, optionally until an end date.

```bash
armadactl maintenance start --device <id> --for 2h --note "replacing the screen"
```

```bash
armadactl maintenance schedule --label site=orchard --start "2026-12-01 01:00" --end "2026-12-01 05:00" --tz Asia/Singapore
```

```bash
armadactl maintenance schedule --label customer=acme --windows 02:00-04:00 --days sun --tz Asia/Singapore
```

```bash
armadactl maintenance list
```

```bash
armadactl maintenance end <id>
```

**Who can plan maintenance:**
- **Fleet-wide operators and admins:** any devices.
- **Client operators:** their own client's devices only. A client's maintenance only ever covers that
  client's devices, whatever its labels say.
- **Visibility:** clients see their own maintenance, but not vendor maintenance in the list. Their
  devices still show the badge.
- **Activity log:** creating, ending and deleting maintenance are recorded.
- **Retention:** ended maintenance stays listed for a day (`?all=1` or `--all` for longer), and is
  removed after 100 days. Customer reports use it to leave planned downtime out of availability, so
  end a maintenance rather than deleting it.

This is different from the agent's `maintenance_window`, which only limits when a device installs
updates.

## Alerts for client accounts

Client operators set up their own alerts on the **Monitoring** page, or with
`armadactl rules create … --client customer=acme`. For example, they can email their on-call team
when a kiosk goes offline. Your admins manage vendor-wide alerts and can see and change every
client's.

- **A client's rule only ever sees that client's devices.** It matches devices in the client's scope
  (narrowed further by its own labels), however it was written.
- **A client's alerts only go to that client's channels**, and vendor alerts only to vendor channels.
  No notification about one customer's devices can reach another customer.
- Client rules can watch `device_offline`, `health`, `cert_expiry`, `flaky_connectivity`,
  `site_outage`, `forecast`, `service_due` and `vulnerability` on their own devices. `update_failed` and `deployment_paused` summarise rollouts
  across customers, and `server_cert_expiry` is about the vendor's server, so those stay
  vendor-only.
- Everyone with access to a client sees its rules and channels. Its operators can change them, and
  its viewers can only look. Someone covering several clients chooses which one each rule is for.
- **The server sends client notifications for them, so they are limited:**
  - **Webhooks and Slack:** public `https://` addresses only. The address is checked at connect time
    on the resolved IP, so a DNS name pointing inside your network is refused too, and redirects are
    checked the same way. Client requests never use the server's proxy.
  - **Body templates:** client webhooks send the standard JSON notification; custom body templates
    are vendor-only.
  - **Email:** goes through your SMTP relay. Clients choose recipients only, not a mail server. Without
    `-smtp-host`, clients can't create email channels.


## Escalation

An alert rule can escalate when nobody acknowledges an alert: each step notifies more channels once
its delay (from when the alert started) has passed. For example, the help desk's channel at once,
L2 engineers after 15 minutes, the L3 on-call after an hour:

```bash
armadactl rules create --name "Kiosk offline" --condition device_offline --channel chn_helpdesk \
  --escalate 15:chn_l2:L2 --escalate 60:chn_l3:L3
```

In the dashboard, the rule form has two optional steps.

- **Acknowledging stops it.** Steps not yet reached never fire.
- Each step notifies once. The notification says *Escalated to L2* (the step's name, or
  `escalation` in webhook payloads), and the alert shows **escalated** on Monitoring.
- Channels an alert escalated to also get its repeats and its *resolved* notification.
- Alerts held by a maintenance window don't escalate while held.
- `alert.escalated` events record each step in the activity log.

## On-call rotations and quiet hours

**Rotations.** A channel of type *rotation* forwards to whichever member channel is on shift: the
members take turns, each for `shift_days` (7 by default), handing over at `handover_at` (09:00) in
the rotation's time zone, starting with the first member on `start`. Point alert rules and
escalation steps at the rotation, not at people. **Monitoring → Notifications** shows who
is on call now and until when; *Send test* reaches them.

```bash
armadactl channels create --name "L2 on-call" --type rotation --member chn_ann --member chn_bob \
  --start 2026-12-07 --handover 09:00 --tz Asia/Singapore
```

**Quiet hours.** Any channel (rotations too) can have active hours, days and a time zone. Outside
them its notifications wait and are delivered when its hours begin:

- an alert still firing then arrives as usual (its latest state);
- alerts that fired and resolved on their own meanwhile arrive as one *summary*
  (`status: "summary"` in webhook payloads);
- with *Send critical alerts at any hour* (`critical_anytime`), critical alerts go out at once.

```bash
armadactl channels create --name "Help desk" --type slack --url https://hooks.slack.com/... \
  --active-hours 08:00-18:00 --active-days mon,tue,wed,thu,fri --tz Asia/Singapore --critical-anytime
```

A channel shows **quiet** on Monitoring while it's in its quiet hours. Held notifications are kept
in the database, so a restart doesn't lose them.

## Runbooks

Every kind of alert has a runbook: what it means, what Armada already did about it (L0), first checks
for support staff (L1, the `support` role), fixes for operators (L2), when to bring in engineering
(L3) and outside parties (L4). They ship inside the server, so they work on sites without internet
access:

- **Monitoring → Runbooks** in the dashboard, and a **What to do** link on each alert;
- in notifications: a *What to do* link in Slack and email, and `runbook_url` in webhook payloads
  (needs `-public-url`);
- the source is [`web/runbooks/`](../web/runbooks/), one file per alert condition.

To use your own page instead (a wiki, a ticket template), set **Runbook link** on the alert rule
(`runbook_url` in the API). Notifications from that rule link there.

---

[← Armada documentation](../README.md#documentation)
