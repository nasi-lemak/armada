# Servicing due

## What it means

Devices are past the date of planned servicing (cleaning, an inspection, a part replaced on
schedule), or within the days ahead the rule asks for. The alert names the service plan and the
devices; there is one alert per plan and customer, however many devices are due.

Nothing is wrong with the devices themselves yet. What the plan prevents becomes more likely the
longer it is left.

## Already done automatically (L0)

- Due dates follow the service records: recording the work clears the alert once no device of the
  plan is late.
- Devices that are spare, in repair or retired aren't due.

## First checks (L1, support)

1. Open **Servicing** and filter by the plan: it lists the devices, where they are and when each was
   last done.
2. Ask on site whether the work was done but not recorded. If so, record it with the date it was
   done and who did it.
3. The device's page shows the instructions, the checklist and what earlier visits found.

## Fixes (L2, operator)

- Plan the visit, and put the devices in maintenance while it lasts if the work takes them offline.
- Record the work with a result for each checklist item. Several devices can be recorded at once.
- If it can't be done yet (a closed site, a part on order), postpone it with the reason. The date
  moves; the plan doesn't change.

## Escalate (L3, engineering) when

- The same checklist item finds a problem on many devices: the interval may be too long, or the
  hardware unsuitable for where it is.

## Outside help (L4)

- The site's own staff or a service contractor, for the visit.
- The hardware vendor, for a problem found while the warranty lasts (its end date is on the device's
  page if it was recorded).
