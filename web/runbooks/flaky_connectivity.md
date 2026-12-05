# Flaky connectivity

## What it means

The device lost its connection to the server more often than the rule allows within its time window,
even though it keeps coming back. Users usually feel this as slowness or "it sometimes doesn't work".

## Already done automatically (L0)

- Every disconnection is recorded with its cause: network (the device stayed up) or restart (it
  rebooted).
- Health readings taken while cut off are sent when it reconnects, so history has no gaps.

## First checks (L1, support)

1. Open the device's **Timeline → Connectivity**: how many disconnections, how long, and the cause.
2. Mostly **restart**: the device is rebooting by itself; follow **Health check failing** (power,
   temperature, memory).
3. Mostly **network**: run a **Network check** and keep the result; compare with other devices at the
   same site. One device suggests its cable, Wi-Fi signal or SIM; all of them suggests the site's
   link.

## Fixes (L2, operator)

- Wi-Fi: check signal strength in the network check; move the device or the access point.
- Cellular: check the SIM's data plan and signal; the agent compresses its check-ins, and a longer
  check-in interval lowers data use further.
- Wired: replace the cable or switch port.

## Escalate (L3, engineering) when

- Disconnections line up with something Armada or your application does (an update, a scheduled
  action).

## Outside help (L4)

- The site's internet or mobile network provider, with the dates and times from the timeline.
