# Health check failing

## What it means

A health check on the device reports warning or critical: disk space, memory, temperature, battery,
SMART disk health, a service that isn't running, or one of your own program checks (monitors). The
alert names the check.

## Already done automatically (L0)

- The agent reports health changes straight away, not at the next check-in.
- If the device has **self-healing** set up for this check, the agent has already tried its fix (see
  the device's timeline); this alert means the fix didn't help.
- History keeps every reading, so you can see whether it's sudden or a slow trend.

## First checks (L1, support)

1. Open the device and find the failing check under **Health**. Open **History** for that check over
   7 days: a sudden jump and a slow climb have different causes.
2. Compare with similar devices (**Fleet history** on the overview): if many show the same, it's a fleet problem
   (a release, a config change), not this device.
3. For a service check: try **Restart agent** only if the agent itself is the service; otherwise
   **Logs** for that unit show why it stopped.
4. For disk space: **Logs** often shows what is filling it.
5. Acknowledge the alert with what you found, so the next person doesn't start over.

## Fixes (L2, operator)

- Disk space: clean up with an `exec` action (if the device allows it) or a configuration profile that
  sets log rotation; check for a package that keeps old versions.
- Memory: find the process with an `exec` of `ps`; restart the service through its install hook or a
  reboot in a quiet hour (a **scheduled action** can do this nightly).
- Temperature: check the enclosure and fan; reduce load; schedule a site visit.
- SMART or failing storage: plan a replacement now (**Lifecycle → Replace**), before it fails.
- Program checks: read the check's output on the device page; fix the application or the check.

## Escalate (L3, engineering) when

- The same check fails on many devices after a release: pause or roll back the deployment.
- A check is noisy (flapping) and needs a better threshold or retry settings.

## Outside help (L4)

- The hardware vendor for disks, batteries, fans and thermal problems under warranty.
