# Device identity in question

## What it means

Something says two machines are using one device's identity (its key). The summary says which:

- **check-ins went back in sequence**: the agent numbers its check-ins and the numbers only go up.
  Lower numbers arrived again and again, so another copy of the agent's state is checking in: a
  cloned disk image or virtual machine, or a `state_dir` copied to another machine. A state
  restored from an old backup looks the same.
- **a different machine ID or serial**: the device's key is now used on other hardware, or the
  operating system was reinstalled with the old agent state put back.

- **its device key was used without the hardware key it is bound to**, or **with another hardware
  key**: a copy of the device's key was tried on another machine, and refused.
- **the agent can't use the hardware key it is bound to**: either a complete copy of the agent's
  state on another machine, or this device after its board was replaced or its TPM cleared.

A device bound to a hardware key is not affected by a copy: the server refused it. Otherwise,
whoever has the copy can read what the server sends that device and report in its name.

## Already done automatically (L0)

- Refused uses of a hardware-bound key end the alert by themselves 24 hours after the last one; the
  activity log has `device.hardware_key_refused`, with the address.
- Any other identity alert stays until someone clears it; the activity log has `device.identity_suspect` with the
  first reason.
- With `-device-clone-action block` the server refuses every copy of the device until an admin
  clears the alert. With the default (`alert`) the device keeps working.

## First checks (L1, support)

1. Open the alert's device. The **Identity** banner shows the reason and since when.
2. Ask the site: was a machine re-imaged, cloned, replaced or restored from a backup around that
   time? A new machine built from a disk image of this one is the usual cause.
3. Compare the device's hostname and IP addresses in its recent check-ins (device page, activity)
   for two different machines answering in turn.

## Fixes (L2, operator)

Clearing the alert needs an admin.

- **A clone was made by mistake** (image taken from an enrolled machine): power off or wipe the
  copy's agent state (`/var/lib/armada`, `C:\ProgramData\Armada\state`) so it enrolls as a new
  device with a token. Then an admin clears the alert on the device page; that gives the device a
  new key at its next check-in, and the copy that doesn't get it is locked out.
- **The disk moved to new hardware, or the OS was reinstalled with the old state**: nothing is
  wrong if this was planned. Clear the alert (keep the key rotation).
- **Restored from a backup**: clear the alert; the device's numbering starts again.
- **The device was refused and is offline itself** (board replaced, TPM cleared or turned off in
  the firmware settings): run `armada-agent doctor` on it. If its TPM is really a new or cleared one,
  an admin unbinds the hardware key on the device page; the agent then makes a new one.
- **A hardware-bound device checks in as usual but someone tried its key**: the copy is worth
  nothing, but find out how it was taken, and rotate the device's key.
- To stop images carrying an identity, remove `state.json`, `hardware-key.json` and `trust.json` from the state directory
  before taking the image, and enroll each machine with a token on first boot.

## Escalate (L3, engineering) when

- Nobody on site knows of a copy, or the copy is somewhere it shouldn't be. Treat the key as
  stolen: clear the alert with a key rotation only after the genuine machine is identified, block
  the device (`-device-clone-action block`) while you investigate, and check the activity log for
  what the device did since the alert.
- Many devices at once: an image with an enrolled agent is being deployed. Find the image.

## Outside help (L4)

- Your security team or incident response provider, for a key taken from a device on purpose.
