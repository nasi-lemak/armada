# Planned servicing

Some work on devices is done by people, on a schedule: cleaning fans, replacing filters or
batteries, yearly inspections. Armada keeps the schedule, says what is due where, and keeps a record
of what was done.

This is different from [maintenance](alerts.md#maintenance), which holds a device's alerts and
updates while you work on it, and from [forecasts](health.md#trends), which predict failures from
the device's own readings.

## Service plans

A plan says **which devices** need **what**, and **how often**. Make one under **Servicing →
Service plans**, with `armadactl`, or in a [configuration file](declarative.md):

```bash
armadactl service plan-create --name "Clean the fans" --every 6months --label role=kiosk --first-due 2027-02-01 --check "Fans clean" --check "Vents clear"
```

| Setting | |
|---|---|
| Devices | labels, a channel, a [device group](inventory.md#device-groups) or named devices; nothing means every device. The dashboard's form sets labels; use `armadactl` or the API for the others |
| Every | a number of days, weeks, months or years (at most 10 years) |
| First due | when devices already in the fleet by that day are first due. Without it, the interval counts from the day the plan was made |
| Due soon | how many days ahead a device is listed as due soon (default 14) |
| Checklist | up to 50 things to check or do. Every service must record a result for each |
| Instructions | what the work involves, for whoever does it |
| Time zone | decides when a day starts (default UTC; the dashboard fills in yours) |

**When a device is due** is worked out from its records each time, so it can't get out of step with
them:

- one interval after it was last serviced under the plan, whether that was early or late;
- never serviced: on the first due date. A device enrolled after that date is due one interval after
  it was enrolled;
- on the new date, if the service was postponed.

Months are calendar months: a month after 31 January is the last day of February. A device is
overdue from the day after its date. Only devices in service are due: a spare, a device in repair or
a retired one isn't. A [replacement](lifecycle.md) has its own schedule, not the old device's.

Disabling a plan stops its due dates and keeps everything else. Deleting it keeps the records.

## Recording work

On the **Servicing** page, tick the devices of one service and choose **Record as done**, or use
**Record** on a device's own page. Give the day it was done (it can be in the past), who did it, a
result for each checklist item (OK, problem or skipped, with a note), and a note.

```bash
armadactl service done <device-id> --plan "Clean the fans" --all-ok --problem "Vents clear: blocked by a poster" --by "Lim"
```

Up to 500 devices can be recorded at once with the same results: all of them, or none if one is
refused.

**Other work**, such as a repair that isn't in a plan, goes in the same history: **Record other
work** on the device's page, or `--title` instead of `--plan`. It changes no due date.

**Postpone** a service that can't be done yet: it needs a later date (at most 2 years ahead) and a
reason. Only the next date moves; once the device is serviced, the usual interval applies again. A
device serviced today can be postponed from tomorrow.

Records can't be edited. Delete one entered by mistake and enter it again; the activity log keeps
that it was deleted, by whom.

## Where it shows

- **Servicing:** what is overdue or due soon, by plan, and warranties ending.
- **The device's page:** its services, their dates and its history. **Needs attention** at the top
  lists overdue services, and the [timeline](inventory.md) shows what was done, with problems found.
- **[What needs attention](customers.md):** overdue services, one line for all of them.
- **Alerts:** a rule with the condition [`service_due`](alerts.md) tells you when servicing is
  overdue, or a number of days ahead. One alert per plan and customer, not per device. The
  [runbook](../web/runbooks/service_due.md) says what to do.
- **[Customer reports](reports.md):** what was done in the period, problems found, and how many
  services are overdue.

## Purchase date and warranty

A device's inventory has a **purchase date** and a **warranty end**. Set them on its page, with
`armadactl devices set <id> --purchased-on 2026-03-01 --warranty-until 2029-02-28`, or in the
[CSV import](inventory.md#pre-registration-and-bulk-import) (`purchased_on`, `warranty_until`).

Warranties ending within 60 days, or ended in the last 30, are listed on the Servicing page and on
the device's page. They aren't copied to a replacement device: it has its own.

## Who can do what

| | |
|---|---|
| See what is due, and the history | everyone who can see the device |
| Record work | the support role on the device |
| Postpone | the operator role on the device, and the right to change the plan |
| Delete a record | the operator role on the device. A client can't delete the vendor's records |
| Make, change and delete plans | fleet operators; a client's operators, for that client |

- **A client's plan only covers that client's devices**, whatever devices it names.
- **Clients see the vendor's servicing** of their devices: the plan's name, instructions, checklist
  and dates, and the records. They don't see who made the plan or which other devices it is for.
- **After a device moves to another customer**, the new one doesn't see the earlier records. The
  schedule goes on, so its next date still counts from the last service.

Plans, records, postponements and deletions are in the activity log.

---

[← Armada documentation](../README.md#documentation)
