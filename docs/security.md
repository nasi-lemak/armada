# Security model

**Production checklist.**

1. Set `-public-url https://fleet.example.com`. Single sign-on and passkeys stay off without it, and
   links are never built from request headers.
2. Behind a reverse proxy or load balancer, set `-trusted-proxies` to its addresses. Otherwise every
   user shares the proxy's address for sign-in throttling (the server logs a warning when it sees
   this).
3. Add admin users (ideally with SSO, passkeys or 2FA), then start with `-disable-admin-token`.
4. Keep `-rollout-approval second-person` (the default), so one stolen operator account can't push
   code to the whole fleet.

How it works:

- Admin, session, personal and device credentials are random 256-bit secrets. The server stores
  only their SHA-256 hashes. Deleting a device revokes its key immediately. User passwords are
  bcrypt hashes. Authenticator secrets are encrypted (AES-GCM) with `secrets.key`; recovery codes
  are stored as hashes. Passkeys store only public keys.
- Roles and client scopes are enforced by the server on every request. The dashboard only hides
  what a user can't use.
- Enrollment tokens can expire, have a use limit, and be revoked.
- A device can download only the artifacts it has been offered. The only public download
  is the newest `armada-agent` binary, which `install.sh` uses.
- Releases are signed with a server-held ed25519 key over
  `(package, version, sha256)`. An artifact therefore can't be replayed under another
  name or version.
- **Rollout approval.** A release is code that runs as root on devices. With `-rollout-approval
  second-person` (the default), every rollout stops after its first stage until someone other than
  the person who started it approves it: **Approve** on the deployment page, or `armadactl
  deployments approve <id>`.
  - Before approval, a rollout runs only its first stage, and only if that stage is at most
    `-unapproved-max-percent` (10%). Rollouts that start bigger (for example a single 100% stage)
    wait in `awaiting_approval` and offer nothing.
  - Uploads with `--auto-deploy` still canary automatically and then wait.
  - The admin token counts as one person, so it can't approve its own rollouts.
  - Use `-rollout-approval off` for a one-person team.
- **Client alert channels can't reach your network.** Client webhooks go only to public HTTPS
  addresses, checked when connecting, and client email only through your relay (see
  [Alerts for client accounts](alerts.md#alerts-for-client-accounts)).
- **Code execution on devices is opt-in on the device and limited to fleet-wide staff.**
  - `exec` actions and **command** health checks both need `allow_exec: true` in the agent config.
    Without it, command checks report "unknown" and never run.
  - Only admins can create or change command checks.
  - `exec` and Android `wipe` need the operator role on the whole fleet. Per-client operators can
    reboot, restart the agent, lock, fetch logs and ask for a check-in on their devices.
- `logs` actions read only the systemd journal and the files a device lists in `log_files`. Set
  `allow_logs: false` to refuse them. Client operators can read logs from their own devices.
- **Sign-in throttling** counts failures per email *and* address (5 in 15 minutes), per address (20),
  and per email from anywhere (50). A stranger therefore can't lock a known user out with a few bad
  guesses, and spreading a guessing attack over many addresses still hits a limit.
  `X-Forwarded-For`, `-Proto` and `-Host` are only believed from `-trusted-proxies`.
- **Admin token.** It bypasses SSO, 2FA and SCIM rules, so:
  - each new address using it is recorded in the activity log (`auth.admin_token`);
  - `-disable-admin-token` turns it off once an enabled admin user exists (the server refuses to start
    otherwise, so you can't lock yourself out);
  - `-rotate-admin-token` replaces the generated token.
- Dashboard sessions are an `HttpOnly`, `SameSite=Strict` cookie (`armada_session`, `Secure` over
  HTTPS or behind a proxy that sends `X-Forwarded-Proto: https`), so script in the page can't read
  them. Requests that change something and are signed in by the cookie must also send the
  session's CSRF token (`X-CSRF-Token`), which the dashboard gets when it signs in and from
  `GET /api/v1/me`. Bearer tokens (`armadactl`, scripts, the admin token) are not sent by the browser
  on its own and need no CSRF token. A token pasted into "Sign in with a token" is kept for that
  browser tab only (`sessionStorage`). Each sign-in is a new session; **My account → Signed-in
  sessions** lists them and signs any (or all others) out.
- **Permissions.** Grants can be limited to some permissions (`exec`, `wipe`, `approve`, `access`
  and others; see [users](users.md)), checked by the server on top of the role, so least privilege
  doesn't need a new role. A grant without a list keeps everything its role allows.
- **Customer isolation.** Every API route is checked by one test that tries each customer's IDs
  as another customer and each role below the route's own. The label saying which customer owns a
  device (`-customer-label`) changes only by an admin's transfer with a reason, which cancels the
  device's waiting actions; the new customer's accounts see only what happens after it. See
  [customers](customers.md#which-customer-owns-a-device).
- **Confirm it's you (step-up).** A dashboard session alone isn't enough for operations that do
  lasting or fleet-wide harm. The person must have signed in or confirmed who they are within
  `-step-up-window` (10 minutes); otherwise the server answers `403` with `step_up_required` and the
  dashboard asks for a password, authenticator code, passkey or a fresh single sign-on, then
  retries. This covers Android wipes, `exec` commands (instant, bulk and scheduled), bulk operations
  on more than `-step-up-bulk-devices` (25) devices, creating API or provisioning tokens, adding or
  removing passkeys, adding, changing or deleting users, group mappings, sites and customer
  offboarding. A stolen session cookie therefore can't turn into a wipe, a fleet-wide command or a
  new way in. Personal API tokens and the admin token are exempt: they are made for scripts and
  are only created after a confirmation (personal tokens) or held outside the browser.
- The dashboard sends a strict Content-Security-Policy and renders all device-supplied
  text as text.


## Device keys

Each device authenticates with a key it got when it enrolled (only its hash is stored on the
server). To replace one, for example if a device's disk was cloned or a backup of it leaked, use
**Rotate key** on the device's page (or `armadactl devices rotate-key <id>`). It happens in two
steps, so a device can't lock itself out:

1. At its next check-in (at once, if it holds a live connection) the device is sent a new key. Its
   old key keeps working until then; if the answer is lost, the next check-in gets another.
2. The agent saves the new key and checks in with it. From that moment the old key no longer works
   (`device.key_rotated` in the activity log).

`-device-key-max-age` (e.g. `2160h`, 90 days) rotates keys older than that automatically.
Agents older than this feature ignore the new key, and the rotation stays pending until they are
updated. If someone may be using a copied key right now, rotation isn't enough on its own (they
could take the new key at the next check-in): retire the device or delete it and enroll it again.

## Activity log integrity

The activity log is a hash chain. Each event's hash covers its contents and the hash of the event
before it, so changing, adding or removing an event outside Armada breaks the chain from that point
on. Armada can't prevent edits to its own database file by someone with access to the server, but
this makes them visible.

- **Checked** when the server starts, once a day, and on request. Admins see the result at the top
  of the **Activity** page, with a **Check now** button. Run `armadactl events verify`,
  `POST /api/v1/events/integrity`, or watch `armada_activity_log_intact` in Prometheus.
- **A broken chain** is logged as an error and recorded as an `activity_log.broken` event, which
  event webhooks pass on. The check names the first event that doesn't match.
- **Retention** removes the oldest events and moves the chain's start past them, so it isn't a
  break. Events recorded before upgrading to a version with the chain come before its start.
- **Every event carries its hash** (`hash` in the API, CSV export and event webhooks), so a SIEM
  that receives events as they happen can follow the chain itself.
- **Restoring or checking a backup** (`-restore`, `-verify-backup`) reports whether its chain is
  intact.

**What it can't catch on its own:** someone who removes the newest events, or who recomputes the
whole chain after editing it. Against that, keep the newest event's hash somewhere the server can't
change: `armadactl events verify` prints it, so a daily job can append it to a log on another
system or a ticket. If a later chain doesn't contain a hash recorded earlier, events were removed or
rewritten. Sending events off the server as they happen (event webhooks to a SIEM) protects the
record itself.

---

[← Armada documentation](../README.md#documentation)
