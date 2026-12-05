# Update failed

## What it means

A device couldn't install a release: the download, the signature check, the install hook, or the
health check after installing failed. The device is back on its previous version unless the summary
says otherwise.

## Already done automatically (L0)

- The agent verified the release's signature before installing and rolled back when the install or
  health check failed.
- The rollout counts failures; above the deployment's limit it pauses itself (see **Deployment
  paused**), so a bad release doesn't reach the whole fleet.
- Failed updates are retried at a later check-in, inside the device's maintenance window.

## First checks (L1, support)

1. Open the alert's device: **Updates** shows the error message from the agent, and the timeline the
   steps before it.
2. Open the deployment: are other devices failing with the same message? One device suggests a
   device problem; many suggests a release problem.
3. Check **Health**: a full disk is the most common cause of failed installs.

## Fixes (L2, operator)

- Disk full: free space (see **Health check failing**), then **Retry failed** on the deployment.
- Hook errors: read the install hook's output under the update; fix the device's state (a stuck
  lock file, a service that won't stop) and retry.
- Signature errors: the device may have pinned a different signing key, or the artifact was
  modified. Don't retry: escalate.
- Download errors: run a **Network check**; large releases over weak links benefit from delta updates.

## Escalate (L3, engineering) when

- The same error on several devices: the release or its hook is wrong. Pause the deployment and hand
  over the error text and a device ID.
- Any signature or checksum error.

## Outside help (L4)

- Rarely: a third-party package's vendor, if their installer is what fails.
