# Configuration not applied

## What it means

A configuration profile's settings or files aren't in force on a device, and haven't been for a
while (10 minutes unless the rule says otherwise). Either:

- **failed**: the device couldn't apply them: the reload command failed, the agent has no
  `managed_config` entry with that name, or the profile doesn't render for this device; or
- **drifted**: they were applied, then changed on the device: a file edited, replaced or deleted
  there. The summary names the files.

## Already done automatically (L0)

- A failed reload puts the previous files back and reloads them, so the application keeps its
  last working configuration.
- Failed configuration is sent again every 10 minutes.
- Drifted files are written back at the next check-in when the profile's **on drift** is
  *restore* (the default). A drift alert on such a profile means the device hasn't confirmed the
  fix: it may be offline, or something keeps changing the file.

## First checks (L1, support)

1. Open the alert's device: the **Configuration** card shows the state and the agent's message.
2. Open **Config → Drift**: does the same profile fail or drift on other devices? One device
   suggests a device problem; many suggests a profile problem.
3. Is the device online? If not, follow **Device offline** first.
4. For drift, ask the site whether someone is working on the device (an engineer editing the file
   by hand is the usual cause).

## Fixes (L2, operator)

- "no managed_config entry named …": the device's agent config lacks that target. Add it to the
  agent config, or narrow the profile's devices.
- Reload command errors: read the message; fix the profile's file (compare with the profile's
  history) or the device's service, then wait for the retry.
- Template errors ("doesn't render"): a label the template uses is missing on the device. Add the
  label, or fix the template.
- Drift that keeps coming back: find what rewrites the file (a package upgrade, a cron job, the
  application itself saving its settings). Change that, or move the setting the application owns
  out of the managed file. While investigating, set the profile's on drift to *report*.
- Intended local change: make it in the profile instead, so every device gets it and it survives.

## Escalate (L3, engineering) when

- A profile fails on many devices: the profile or the application's config format is wrong.
  Disable the profile or restore an earlier version, and hand over the message.
- Files drift on many devices at once: something fleet-wide (an image or package) is rewriting them.

## Outside help (L4)

- The application's vendor, when its reload rejects a configuration their documentation says is
  valid.
