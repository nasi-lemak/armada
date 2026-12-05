# Certificate on a device expiring

## What it means

A certificate an application on the device uses (listed in the agent's `managed_certs`) expires
within the rule's number of days. When it expires, that application's TLS connections fail.

## Already done automatically (L0)

- If **automatic renewal** covers this certificate, Armada starts the renewal on its own: the device
  makes a new key and request, and you only need to have the request signed (or it's signed
  automatically, depending on the policy).
- **Needs attention** on the overview lists every certificate due soon.

## First checks (L1, support)

1. Open **Certificates**: find the device and certificate, and its renewal status.
2. If a renewal is in progress, note which step it's waiting on (request made, waiting for the signed
   certificate, installing).

## Fixes (L2, operator)

- No renewal yet: select it on **Certificates** and **Request CSRs**. The device makes a new key and
  request; **Download CSRs** (or **Email CSRs…**), have your certificate authority sign them, and
  **Upload and install** the signed certificates. Armada matches each to its device, installs it,
  reloads the service, and puts the old one back if anything fails.
- Many due at once: **Set up automatic renewal** on the same page so this happens by itself from now
  on.
- Installation failed: the update's output says why (often the application's reload command).

## Escalate (L3, engineering) when

- The application doesn't pick up the new certificate after installing (its reload hook needs fixing).

## Outside help (L4)

- The certificate authority, for signing.
