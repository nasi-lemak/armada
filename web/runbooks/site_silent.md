# Site not reporting

## What it means

On a central Armada server: a site (another Armada server, for example on-premises) has stopped
sending its reports. Its devices may be fine; the central view just can't see them.

## Already done automatically (L0)

- The site keeps managing its devices on its own; reports resume by themselves when the link is back.
- Sites without internet access can export their report to a file instead.

## First checks (L1, support)

1. Open **Sites**: when did it last report, and was the last report healthy?
2. Ask the site's team whether their server is up and can reach the internet.

## Fixes (L2, operator)

- On the site's server: `armadactl site status` shows how its reports to the central server are doing
  and the last error.
- Without internet: `armadactl site export -o report.json` on the site, then **Import snapshot** on the
  central server's **Sites** page.
- Token rejected: the site's token was rotated or the site deleted; add the site again and give the site server
  the new token (`ARMADA_CENTRAL_TOKEN`).

## Escalate (L3, engineering) when

- The site reports errors you can't explain, or its reports are refused as invalid.

## Outside help (L4)

- The site's network team, for its link to the central server.
