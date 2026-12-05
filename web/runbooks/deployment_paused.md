# Deployment paused

## What it means

A rollout stopped itself because too many devices failed to update (more than its failure limit),
or it is waiting for someone other than its creator to approve the next stage.

## Already done automatically (L0)

- Armada stopped the rollout before it reached more devices. Devices that failed rolled back.
- Devices already updated stay updated; the rest stay on the previous version.

## First checks (L1, support)

1. Open the deployment: the failed devices and their error messages are listed.
2. Note whether the failures share one message and one kind of device (model, OS version, site).

## Fixes (L2, operator)

- If the failures have a device-side cause you can fix (disk space, a stuck service), fix them, then
  **Retry failed** and **Resume**.
- If the release is at fault, **Abort** the deployment. Nothing is rolled back on devices that updated
  successfully; deploy a fixed version or the previous one to bring them in line.
- Waiting for approval: someone other than the rollout's creator approves it on the deployment page.

## Escalate (L3, engineering) when

- The failures point at the release itself (the same error everywhere, a crash after install).
  Include the deployment ID and two or three failed device IDs.

## Outside help (L4)

- None usually.
