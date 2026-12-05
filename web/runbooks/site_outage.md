# Site outage

## What it means

Many devices at one site (grouped by the rule's label, for example `site`) went offline together.
That's almost always the site's network or power, not the devices.

## Already done automatically (L0)

- Armada raised one alert for the site instead of one per device.
- The devices keep their health readings and send them when the site is back.

## First checks (L1, support)

1. Confirm the scope: which devices at the site are still online, if any (the customer picker or a
   search for the site's label).
2. Call the site: is there power, is the internet up, was there maintenance?
3. Record what you learn in the acknowledgement.

## Fixes (L2, operator)

- Nothing to do in Armada while the site is down. When it's back, check that every device returned;
  any that didn't need **Device offline**.
- If the outage was planned, next time put the site in a **maintenance window** first.

## Escalate (L3, engineering) when

- Several sites go down at the same time: suspect the server, its network or its certificate.

## Outside help (L4)

- The site's internet provider or the customer's facilities team.
