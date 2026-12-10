# Device offline

## What it means

The device hasn't checked in for longer than the rule allows. Either the device is off or stuck, the
agent stopped, or the device can't reach the server (its network, the site's internet, a firewall,
or the server's address or certificate).

## Already done automatically (L0)

- The alert waited the rule's offline time before firing, so short blips don't page anyone.
- Devices in a maintenance window don't alert. If the whole site went quiet, a **site outage** alert
  may have fired instead of one per device.
- The agent keeps retrying with backoff and stores health readings while cut off; they arrive when it
  reconnects.

## First checks (L1, support)

1. Open the device's page: **Last seen** and the **Timeline** show when it stopped and what happened
   just before (a reboot, an update, a failed health check).
2. Look at other devices at the same site (the customer picker, or search the site's label). If they
   are all offline, it's the site: follow **Site outage**.
3. Check the server itself is reachable from outside: open the dashboard from a phone on mobile data.
4. Ask someone on site: is the device powered, are its network lights on, does its screen show
   anything? Note what they see in the alert's acknowledgement.
5. When it comes back, run a **Network check** from the device's page and keep the result.

## Fixes (L2, operator)

- On site, a power cycle is often enough. Afterwards check **Timeline → Connectivity** for the cause
  Armada recorded (network or restart).
- If the device is reachable another way (SSH, a console), check the agent:
  `systemctl status armada-agent` and `journalctl -u armada-agent -n 100`. Look for certificate
  errors, DNS failures or "server does not recognise this device".
- "Server does not recognise this device" means the device was deleted or its key replaced: enroll it
  again with a new token.
- If it's out of service for a while, put it **in repair** (device page → Lifecycle) so it stops
  alerting.

## Escalate (L3, engineering) when

- Many devices across different sites went offline at the same time: suspect the server, its
  certificate, DNS or a bad agent release. Check **Monitoring → Alerts** for a server certificate
  alert and **Deployments** for a rollout of `armada-agent`.
- A device goes offline right after every update.

## Outside help (L4)

- The site's internet provider or the customer's IT for network and firewall problems.
- The hardware vendor for devices that don't power on or keep rebooting.
