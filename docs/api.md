# API

Admin endpoints need `Authorization: Bearer <token>`: the admin token, a dashboard session from
`POST /api/v1/auth/login`, or a personal API token. Each endpoint requires a minimum role, and
client accounts get `403` on fleet-wide endpoints and `404` for devices outside their scope. Agent
endpoints use the per-device key issued at enrollment. The dashboard instead signs in with `X-Armada-Session: cookie`
and is authenticated by an `HttpOnly` session cookie; requests it makes that change something carry
`X-CSRF-Token` (see [security](security.md)). Bearer requests need no CSRF token.

**API reference:** the server generates an OpenAPI 3.1 document from its own route table, so it
always matches the running version.
- **Getting it:** `GET /api/v1/openapi.json`, `armadactl openapi`, or **My account → API reference** in
  the dashboard (searchable, with a download button).
- **What it lists:** every admin endpoint with the least role it needs (`x-armada-min-role`) and
  whether client accounts may use it (`x-armada-client-accounts`).
- **Bodies:** request and response bodies are the JSON forms of the types in
  [`internal/api`](../internal/api/) (one file per domain).

- **Edits:** `PUT` replaces the whole object. Send the `updated_at` you read as the header
  `Armada-Updated-At`, and the edit is refused with `409` if someone else has saved the object since.
  Without the header the last one to save wins.
- **Storage problems:** `507` means the server can't write (full or read-only disk); nothing was
  changed.

## Event webhooks

Event webhooks send activity-log events to another system as they happen: a SIEM, a ticketing tool,
or your own service. Set them up on the **Event webhooks** page (`#/webhooks`, linked from Activity), or with `armadactl webhooks`.

- **Which events:** all of them, or chosen types (`device.enrolled`), or prefixes (`alert.*`).
- **The delivery:** a JSON `POST`:
  ```json
  {"version":"1","id":1234,"time":"2026-11-14T09:00:00Z","type":"device.enrolled","message":"till-7 enrolled (linux/arm64, agent 1.4.2)",
   "actor":"","device":{"id":"dev_…","name":"till-7","channel":"stable","labels":{"customer":"acme"}},"hook":"SIEM"}
  ```
- **Signing:**
  - each delivery carries `X-Armada-Event`, `X-Armada-Delivery`, `X-Armada-Timestamp` and
    `X-Armada-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>`;
  - the secret is shown once, when the webhook is created or its secret rotated, and is stored
    encrypted;
  - check the signature, and reject old timestamps.
- **Delivery and retries:**
  - deliveries are queued in the database (the webhook outbox) when the event is recorded, so they
    survive restarts and crashes;
  - each webhook gets its events in order, one at a time; a slow or failing webhook doesn't hold up
    the others;
  - a failed delivery is retried with growing delays (10 s doubling to 30 min, with jitter) until
    `-notify-max-attempts` (20) or `-notify-max-age` (a day), then given up on: logged as
    `hook.delivery_failed` and kept 30 days for a retry (delivered ones are kept 3 days);
  - delivery is at least once: `X-Armada-Delivery` is the same on every attempt and `id` is unique per
    event, so drop duplicates;
  - after 20 deliveries in a row are given up on the webhook turns itself off, and the activity log
    says why. While it is off, new events aren't queued for it and waiting ones are held; turning it
    back on resets the count and gives up on (doesn't send) those that waited past their deadline;
  - look at a webhook's deliveries and retry them under **Deliveries** on the webhooks page or with
    `armadactl webhooks deliveries` and `armadactl webhooks retry`.
- **Client accounts:**
  - their operators can add webhooks of their own;
  - those get only events about that client's devices (the same as their activity log), without
    rollout IDs;
  - they must use `https://` to a public address. The address is checked at connect time, so DNS
    tricks and redirects don't reach internal hosts.
- **What's not sent:** a webhook's own events (`hook.*`), so a failing endpoint can't cause a loop.

```bash
armadactl webhooks create --name SIEM --url https://siem.example.com/armada --types "device.*,alert.*"
```

```bash
armadactl webhooks test <id>
```

```bash
armadactl webhooks list
```

```bash
armadactl webhooks deliveries <id> --status dead
```

```bash
armadactl webhooks retry <id>
```

| Method & path | Purpose |
|---|---|
| `GET /api/v1/summary` | Fleet counts and version distribution |
| `GET /api/v1/devices` (`?channel=&label=k=v&status=&lifecycle=`) | List devices (retired ones only with `lifecycle=retired` or `all`) |
| `GET/PATCH/DELETE /api/v1/devices/{id}` | Device detail (with updates, actions, events, and `attention`: what needs doing on it, most urgent first), edit name/channel/labels/inventory, remove |
| `GET /api/v1/devices/{id}/support-bundle` | A zip for support: the device record, events, alerts, updates, configuration, outages, health history, certificates and recent action output, with recognisable passwords, tokens and private keys removed (support role; recorded in the activity log) |
| `GET/POST /api/v1/devices/{id}/actions` | List or queue `reboot`, `restart-agent`, `netcheck`, `screenshot`, `exec`, `logs`, [`os-update`](vulnerabilities.md#installing-the-fixes); on Android `lock`, `wipe`. Optional `expires_in_seconds`. See [action delivery](#action-delivery) |
| `POST /api/v1/devices/{id}/tunnels` | Open a [remote support tunnel](tunnels.md): `{"target":"127.0.0.1:22","reason":"…","ttl_seconds":3600}` (server `-tunnels`; fleet operators with `tunnels`) |
| `GET /api/v1/tunnels`, `GET/DELETE /api/v1/tunnels/{id}` | List (`?device_id=`), get or close tunnels |
| `GET /api/v1/tunnels/{id}/connect` | WebSocket carrying one TCP connection through the tunnel (API token of the tunnel's opener only) |
| `GET /api/v1/vulnerabilities` | [Known vulnerabilities](vulnerabilities.md) across the devices you can see (`?severity=high`, `?fixable=1`, `?limit=`) |
| `GET /api/v1/devices/{id}/vulnerabilities`, `GET /api/v1/devices/{id}/software` | One device's vulnerabilities; the OS packages it reported |
| `GET /api/v1/vulnerabilities/status` | The vulnerability data held: records per release, automatic updates, recent imports |
| `POST /api/v1/vulnerabilities/update` | Check osv.dev for new data now, in the background (admin; needs [`-vuln-updates`](vulnerabilities.md#automatic-updates)) |
| `POST /api/v1/vulnerabilities/import` | Import OSV records (a zip from osv.dev, a JSON array or one record) as the body; `?file=` names it (admin, step-up) |
| `GET /api/v1/actions/{id}/attachment` | A screenshot action's image (operators on the device) |
| `POST /api/v1/devices/{id}/wake` | Ask a device to check in now |
| `POST /api/v1/bulk` (`operation`, `selector` or `all`, `dry_run`, `expect`, `request_id`) | Bulk operation: preview, then apply with the previewed count |
| `GET /api/v1/bulk`, `GET /api/v1/bulk/{id}` | Recent bulk operations; per-device progress |
| `POST /api/v1/devices/{id}/lifecycle` (`{"state": "spare\|repair\|active\|retired", "note": …}`) | Change a device's lifecycle state (retiring is final) |
| `POST /api/v1/devices/{id}/replace` (`{"replacement_id": …, "old_state": "repair"}`) | Replace a device (RMA): the replacement takes over name, channel and labels (`409` if it belongs to another customer). Saves a snapshot of the old device first; `lifecycle_info.snapshot` names it on both devices |
| `GET /api/v1/devices/{id}/snapshots`, `GET /api/v1/devices/{id}/snapshots/{sid}` | A device's snapshots (newest first, the last 20), one in full |
| `POST /api/v1/devices/{id}/snapshots` (`{"note": …}`), `DELETE /api/v1/devices/{id}/snapshots/{sid}` | Take or delete a snapshot (operator) |
| `POST /api/v1/devices/{id}/restore` (`{"snapshot_id": …, "packages": true, "certificates": true, "inventory": true, "allow_downgrade": false, "dry_run": true}`) | Restore a snapshot (of this device or the one it replaced) onto this device; returns the plan, with each step taken unless `dry_run`. Fleet-wide operator; `409` across customers ([lifecycle.md](lifecycle.md#snapshots-and-restoring-onto-a-replacement)) |
| `POST /api/v1/devices/{id}/hardware-key/reset` (`{"reason": "board replaced"}`) | Admin, `access` permission, recent sign-in: unbind a device from its [hardware key](security.md#hardware-bound-device-keys); the next one it offers is taken. `409` if it isn't bound. Devices show theirs as `hardware_key` (`kind`, `detail`, `public_key`, `attested`, `bound_at`, `proved_at`, `refused`) |
| `POST /api/v1/devices/{id}/identity/clear` (`{"reason": "copy wiped", "rotate_key": true}`) | Admin, `access` permission, recent sign-in: clear an [identity alert](security.md#copied-keys); `rotate_key` (default true) gives the device a new key at its next check-in. `409` if there is none. `GET /api/v1/devices/{id}` shows the alert as `identity` (`reason`, `since`); heartbeats carry `number` (`epoch`, `seq`) |
| `POST /api/v1/devices/{id}/transfer` (`{"customer": "globex", "reason": "sold to Globex"}`) | Admin, `access` permission, recent sign-in: move a device to another customer (`""`: none). Returns `{"device": …, "cancelled_actions": N}`. Label edits that would change the customer answer `409`. Devices carry `customer_since` once they've changed customer |
| `GET/POST /api/v1/config-profiles`, `GET/PUT/DELETE /api/v1/config-profiles/{id}` | Configuration profiles (with compliance counts) |
| `POST /api/v1/config-profiles/preview` | What saving a profile would do (`{"profile": {…}}`; with its `id`, over the saved one; with `"delete": true`, deleting it): which devices get, change or lose configuration, where another profile wins, where it can't be filled in, and the diff. Changes nothing |
| `POST /api/v1/config-profiles/{id}/trial/finish`, `POST …/trial/undo` | End a [trial](configuration.md): give the change to every device, or go back to the version before (a new profile is disabled). Start one by saving with `"trial": {"devices": 3, "minutes": 30}` or `device_ids`; the preview names the devices |
| `GET /api/v1/config-profiles/{id}/versions`, `GET …/versions/{n}`, `GET …/versions/{n}/diff?against=m`, `POST …/versions/{n}/restore` | [Profile history](configuration.md#history): saved versions, a unified diff between two, restoring one (also brings back a deleted profile) |
| `GET /api/v1/config/drift` | [Configuration drift](configuration.md#drift): devices whose configuration doesn't match their profiles. Filters: `state` (drifted, failed, pending, removing; repeatable), `group`, `label`, `profile` |
| `GET/POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}` | Enrollment tokens (`"lifecycle": "spare"` enrolls devices as spares) |
| `GET /api/v1/artifact-caches` | [Site caches](artifact-caches.md) with the devices each serves, whether it is online and its last report (fleet-wide users) |
| `POST /api/v1/artifact-caches` (`{"name": …, "device_id": …, "url": "http://10.9.0.2:8089", "serves": {"site": "hq"}}`), `DELETE /api/v1/artifact-caches/{id}` | Register or remove a site cache (admin, `releases` permission). `409` if the device is retired, an Android device or a peripheral, already a cache, or would serve another customer's devices |
| `GET/POST /api/v1/releases`, `GET/DELETE /api/v1/releases/{id}`, `GET …/artifact` | Releases (upload is `multipart/form-data`; optional fields `security_version` and `manifest`, a signed manifest that must match the file; releases show `signed_by`) |
| `GET/POST /api/v1/deployments`, `GET /api/v1/deployments/{id}` | Deployments; one deployment includes its devices, the stage evidence (`progression`), failures grouped by reason (`failures`), names (`device_names`) and the devices of the stage not offered it yet (`waiting`) |
| `POST /api/v1/deployments/preview` | What a deployment (same body as creating one) would do: each matching device updates, gets it later (offline, maintenance) or is skipped, and why; `checks` worth a look first (earlier failures of this version, disk room, freezes, critical health, no smaller first stage), and devices per customer. Creates nothing. Send its `matched` as `expect` when creating the deployment: `409` if other devices match by then |
| `GET /api/v1/freezes` | Rollout freezes (active first) and the [concurrency limits](server.md#rollout-freezes-and-concurrency-limits) with the number of devices updating now |
| `POST /api/v1/freezes` | Freeze rollouts (operator): `{"reason": "...", "selector": {...}, "ends_at": "..."}`; an empty selector freezes every rollout |
| `POST /api/v1/freezes/{id}/lift` | Lift a freeze (operator); lifting one that is over returns it unchanged |
| `POST /api/v1/deployments/{id}/{approve,pause,resume,advance,retry,complete,abort}` | Control a rollout (`approve`: someone other than its creator; `advance` returns `409` with the unmet [gates](server.md#rollout-progression) unless an admin sends `{"override": true, "reason": "..."}`). Repeating an operation that is already done returns `200` unchanged; see [deployment states](server.md#deployment-states) |
| `GET /api/v1/events` | Activity log. Filters: `type` (comma list; `prefix.*`), `actor` (`system` for none), `q`, `since`/`until` (date or RFC 3339; dates use `tz`), `device_id`, `deployment_id`. Paging: `limit` (up to 1000), `before_id`. `format=csv` exports up to 50,000 entries |
| `GET /api/v1/events/types` | Event types recorded, for filter menus |
| `GET /api/v1/events/integrity`, `POST` to check now | The activity log's hash chain: intact or where it breaks, the newest event's hash, and how it compares with the stored [checkpoints](security.md#checkpoints) (`problems`, `warnings`, `last_checkpoint`) (admin, `audit`) |
| `GET /api/v1/events/checkpoints` (`?after=SEQ&limit=`) | Signed checkpoints, oldest first, with the audit key (`public_key`, `key_id`) (admin, `audit`) |
| `POST /api/v1/events/checkpoints` | Sign a checkpoint now: `201` with it, `200` with the last one if nothing happened since, `409` if the chain is broken (admin, `audit`) |
| `GET /api/v1/events/chain` (`?after=ID&limit=`, up to 5000) | The log as the chain hashes it, oldest first, with where it starts (`starts_after_id`, `start_hash`), for checking elsewhere (admin, `audit`) |
| `GET/POST /api/v1/event-hooks`, `PUT/DELETE /api/v1/event-hooks/{id}`, `POST /api/v1/event-hooks/{id}/test` | Event webhooks |
| `GET /api/v1/event-hooks/{id}/deliveries` (`?status=pending\|delivered\|dead&limit=`), `GET …/deliveries/{delivery}` | A webhook's outbox: what is waiting, retrying, sent or given up on, with attempts (and the payload, for one) |
| `POST /api/v1/event-hooks/{id}/deliveries/{delivery}/retry`, `POST /api/v1/event-hooks/{id}/deliveries/retry` | Send one delivery, or every one given up on, again now (`{"retried": n}`) |
| `GET /api/v1/backup`, `GET /api/v1/backup/status`, `POST /api/v1/backup/run` | Download a backup; automatic backups' status; make one now (admins) |
| `GET /api/v1/setup-check` | The setup check: what the server is missing before it runs a real fleet, with fixes (admins) |
| `GET/POST /api/v1/sites`, `DELETE /api/v1/sites/{id}`, `POST /api/v1/sites/{id}/token`, `POST /api/v1/sites/{id}/import` | Sites reporting to this central server (admins) |
| `POST /api/v1/sites/report` | A site server's report (site token) |
| `GET /api/v1/site/snapshot`, `GET /api/v1/site/central` | This server's snapshot (for export), and how its reports to the central one are doing |
| `GET /api/v1/groupings` | Customers and projects (the `-group-labels` keys) among your devices, for the picker |
| `GET /api/v1/attention` | What needs someone now, most urgent first: each item's severity, count, start, customers it touches, runbook and next step (alerts as incidents); customers most affected (only what the caller may see) |
| `GET /api/v1/forecasts`, `GET /api/v1/devices/{id}/forecasts` | [Predicted to fail](health.md#trends): disk full, out of memory, storage worn out, too hot, with the level now, the rate, the days left and the history it is based on; soonest first (only devices the caller may see). The fleet list is worked out at most every 30 minutes |
| `GET /api/v1/servicing?state=due\|overdue\|all&plan=&limit=` | [Planned servicing](servicing.md): what is due, soonest first, with the plans' instructions and checklists, and warranties ending |
| `GET /api/v1/devices/{id}/servicing` | A device's services, their dates and its service records |
| `GET/POST /api/v1/service-plans`, `PUT/DELETE …/{id}` | Service plans (`client_scope` for a client's) |
| `POST /api/v1/service-records`, `DELETE …/{id}` | Record work done or a postponement on up to 500 devices, all or none; remove one entered by mistake |
| `GET /api/v1/insights?range=7d` | What needs attention among the devices in view: software behind, certificates, disconnections |
| `GET /api/v1/devices/{id}/outages` | A device's outages, with cause (network or restart) and the agent's last error |
| `GET /api/v1/openapi.json` | OpenAPI 3.1 document of the admin API |
| `GET /api/v1/labels?ids=dev_a,dev_b` | Asset label data: name, serial, asset tag, device URL and its QR code as an SVG path |
| `GET/POST /api/v1/groups`, `PUT/DELETE /api/v1/groups/{id}` | [Device groups](inventory.md#device-groups); the list has each group's device count. Use a group in any selector as `"group": "grp_…"`, and filter devices with `GET /api/v1/devices?group=` |
| `GET/POST /api/v1/scheduled-actions`, `PUT/DELETE /api/v1/scheduled-actions/{id}`, `POST /api/v1/scheduled-actions/{id}/run` | Scheduled actions |
| `GET /api/v1/registrations`, `POST /api/v1/registrations/import` (CSV body; `dry_run=1`), `DELETE /api/v1/registrations/{serial}` | Pre-registration and bulk import |
| `GET /api/v1/devices/{id}/timeline` | A device's timeline. `kinds` (alert, update, action, lifecycle, cert, health, config, maintenance, service, other), `limit` (up to 200), `cursor` (the previous page's `next`) |
| `GET /api/v1/signing-key` | Release-signing public key |
| `GET /api/v1/trust` | Release trust: root, delegated keys, expiry, warnings (no client accounts) |
| `PUT /api/v1/trust/root` | A signed root (version 1 first, then each next version signed by the old and new root); step-up |
| `PUT /api/v1/trust/delegations` | Signed delegations with a higher version than the current one; 409 without a root; step-up |
| `GET /api/v1/agent/trust` | Agent: the root chain and current delegations |
| `GET /api/v1/agent/session`, `PUT /api/v1/agent/hardware-key`, `POST /api/v1/agent/session` | Hardware-bound device keys: a challenge (and the key the device is bound to), bind a key, sign in. A bound device sends the session as `X-Armada-Session` with every other request; without a current one the answer is `401` with `X-Armada-Proof: required`. `403` with `X-Armada-Proof: bind`: the server wants the device bound first |
| `POST /api/v1/agent/enroll`, `/heartbeat`, `/updates`, `/actions/ack`, `/actions/{id}/result`, `GET /api/v1/agent/releases/{id}/artifact`, `GET /api/v1/agent/wait`, `GET /api/v1/agent/releases/{id}/chunks`, `GET /api/v1/agent/cache/artifacts/{sha256}` | Agent protocol (`wait` is the push long-poll; `chunks` the delta-update index; `cache/artifacts` gives a registered site cache a file offered to a device it serves). Update instructions list the device's site caches in `caches`; a cache's heartbeat carries its `cache` report |
| `GET /install.sh`, `GET /install.ps1`, `GET /api/v1/agent/download?os=&arch=&package=&version=` | Public bootstrap (agent binaries and APK only). `version` picks that release whatever its channel; without it, the newest in `channel` (default `stable`) |
| `GET/PUT/DELETE /api/v1/apps[/{package}]` | Android apps: signing certificates and licensing |
| `POST /api/v1/android/provisioning` | Android setup QR code for an enrollment token |
| `POST /api/v1/agent/challenge`, `POST /api/v1/agent/license` | Attestation and license protocol |
| `GET /api/v1/license/jwks` | Public keys for verifying licenses |
| `GET/POST /api/v1/monitors`, `PUT/DELETE /api/v1/monitors/{id}` | Program health checks |
| `GET/POST /api/v1/channels`, `PUT/DELETE /api/v1/channels/{id}`, `POST …/{id}/test` | Notification channels (`client_scope` for a client's) |
| `GET /api/v1/notifications?status=pending\|delivered\|dead&channel=ID&limit=N`, `GET …/{id}` | The alert notification outbox, newest first, with each attempt (only channels you can see) |
| `POST /api/v1/notifications/{id}/retry` | Send a given-up or retrying notification again now, with fresh attempts (operators of the channel; 409 if delivered or an identical one is waiting) |
| `GET/POST /api/v1/alert-rules`, `PUT/DELETE /api/v1/alert-rules/{id}` | Alert rules (`client_scope` for a client's) |
| `GET /api/v1/alerts[?status=firing]` | Firing and recent alerts |
| `GET /api/v1/certificates` (`?expiring_within=30&renewal=csr_ready&label=`) | Managed certificates on devices, with renewals |
| `POST /api/v1/certificates/renew` | New key and CSR on the devices (`selector`, `targets`, optional subject/names/key type) |
| `GET /api/v1/certificates/csrs`, `POST /api/v1/certificates/email` | Waiting CSRs as a zip, or emailed |
| `POST /api/v1/certificates/upload` (`{"pem": …}`) | Signed certificates: matched by key, checked, installed |
| `POST /api/v1/certificates/{device}/{target}/cancel` | Cancel a waiting renewal |
| `GET/POST /api/v1/cert-policies`, `PUT/DELETE …/{id}`, `POST …/{id}/run` | Automatic renewal policies |
| `GET /api/v1/reports?label=k=v&period=last-month\|this-month\|last-week\|last-7d\|last-30d` (or `from=&to=`, `tz=`, `format=json\|csv\|html`) | Customer report |
| `GET/POST /api/v1/report-schedules`, `DELETE …/{id}`, `POST …/{id}/send` | Scheduled report emails |
| `POST /api/v1/alerts/{id}/ack` (`{"note": …}`), `POST …/{id}/unack` | Acknowledge a firing alert, or undo it |
| `POST /api/v1/alerts/ack` (`{"ids": […], "note": …}`) | Acknowledge several firing alerts (up to 1,000), e.g. an incident's. Returns `acked` and `skipped` (with each reason: not found, not firing, already acknowledged, or not allowed) |
| `GET /api/v1/incidents/{alert}` | The incident an alert belongs to, resolved alerts included: `affected` devices, `firing`, `resolved_at`, `common` (what sets them apart, with counts), `before` (changes in the 24 hours before), `notes`, `alert_list` ([details](alerts.md#an-incidents-page)) |
| `POST /api/v1/incidents/{alert}/notes` | Add an investigation note: `{"text": "…", "shared": true}`; `shared` lets the customer read it (support role) |
| `GET /api/v1/incidents` | Firing alerts grouped by probable cause: a site outage with the device alerts grouped under it, or one rule's alerts with the same reason that started within 30 minutes of each other. Each with severity, counts, devices (`device_ids`, `device_names`: the first 20), customers, who acknowledged it, its runbook, start and alert IDs (see [Incidents](alerts.md#incidents)) |
| `GET/POST /api/v1/maintenance`, `POST …/{id}/end`, `DELETE …/{id}` | Maintenance (`?all=1` includes long-ended ones) |
| `GET /api/v1/devices/{id}/history?range=24h\|7d\|30d\|90d` | A device's check and metric history (raw or hourly) |
| `GET /api/v1/history/fleet?range=…` | Devices online, health problems and firing alerts over time |
| `GET /api/v1/history/checks`, `GET /api/v1/history/compare?check=…&label=…` | One check across devices (worst eight) |
| `GET /api/v1/backup` | Full backup (`.tar.gz`: database snapshot, keys, artifacts; `.tar.gz.age`, encrypted, with `-backup-encrypt-to`) |
| `POST /api/v1/auth/login`, `POST /api/v1/auth/logout` | Email and password sign-in; returns a session token, or a two-factor challenge |
| `POST /api/v1/auth/2fa` | Second step: challenge and authenticator or recovery code |
| `GET /api/v1/auth/config` | Which sign-in methods are on (public) |
| `GET /api/v1/auth/sso/login`, `GET …/callback`, `POST …/exchange` | Single sign-on (browser flow) |
| `POST /api/v1/me/2fa/{setup,enable,disable,recovery-codes}` | Manage your own two-factor sign-in (dashboard sessions only) |
| `POST /api/v1/auth/passkey/{begin,finish}` | Passwordless passkey sign-in (WebAuthn) |
| `POST /api/v1/auth/2fa/passkey/{begin,finish}` | Passkey as the second step after a password |
| `POST /api/v1/auth/step-up` | Confirm it's you: `{"password"}` or `{"code"}` (6-digit authenticator code); returns `verified_until` |
| `POST /api/v1/auth/step-up/passkey/{begin,finish}` | Confirm it's you with a passkey |
| `GET /api/v1/auth/sso/login?reauth=1` | Confirm it's you with single sign-on (the provider must sign the user in again) |
| `GET /api/v1/me/passkeys`, `POST …/register/{begin,finish}`, `DELETE …/{id}` | Manage your passkeys |
| `GET /api/v1/me`, `POST /api/v1/me/password` | Who is signed in (role, scope); change password |
| `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{id}` | Your dashboard sessions; `{id}` = `others` signs out all but the current one |
| `GET/POST /api/v1/me/tokens`, `DELETE /api/v1/me/tokens/{id}` | Personal API tokens |
| `GET/POST /api/v1/users`, `PATCH/DELETE /api/v1/users/{id}` | Users (admin); `grants` sets per-client roles |
| `GET/POST /api/v1/scim/tokens`, `DELETE …/{id}` | SCIM tokens (admin) |
| `GET/POST /api/v1/group-mappings`, `PUT/DELETE …/{id}` | Group mappings: group → role and devices (admin) |
| `/scim/v2/Users`, `/scim/v2/Groups`, `/scim/v2/ServiceProviderConfig`, `…/ResourceTypes`, `…/Schemas` | SCIM 2.0 for your identity provider (SCIM token) |

## Action delivery

An action moves through `queued` → `sent` (in a check-in response) → `running` (the agent confirmed
it has it) → `succeeded`, `failed` or `rejected`. It can also end as:

- `expired`: the device didn't check in to receive it before it expired (`-action-ttl`, default
  7 days, or the request's `expires_in_seconds`);
- `unknown`: the device may have received or run it, but no result came back in time
  (`-action-result-timeout`), or the agent was interrupted while running it and won't risk running
  it twice. A result that arrives later still replaces `unknown`.

Agents from this version announce the `action-ack` capability in their check-in and keep a journal
of actions (`state_dir/actions/`). If a check-in response is lost, the server hands the action out
again after two minutes; the journal makes sure it runs once. If the agent restarts mid-action,
`logs`, `netcheck` and `screenshot` run again; anything else (`exec`, `reboot`, certificate
actions…) is reported `unknown`. Results that can't be delivered are sent again at later
check-ins. Older agents (and the Android agent today) get each action once, as before; one sent to
them with no result becomes `unknown` after `-action-result-timeout`.

---

[← Armada documentation](../README.md#documentation)

## Confirming it's you

Sensitive operations made with a dashboard session (cookie or session token) answer `403` when the
session was signed in or confirmed longer ago than `-step-up-window`:

```json
{"error": "confirm it's you to create an API token (you last signed in or confirmed more than 10 minutes ago)",
 "step_up_required": true, "reauth_required": true,
 "methods": ["password", "totp", "passkey"], "action": "create an API token"}
```

`methods` lists what this user can use. Confirm with `POST /api/v1/auth/step-up`, the passkey
endpoints, or `/api/v1/auth/sso/login?reauth=1`, then repeat the request. Personal API tokens and
the admin token are never asked. See [users](users.md) ("Confirm it's you") for the list of
operations.

## Permissions

A user's grants may list `permissions` (see [users](users.md)). A route that needs one is marked
`x-armada-permission` in `/api/v1/openapi.json`; without it the answer is `403` ("your access doesn't
include the … permission"). `GET /api/v1/me` returns the user's `permissions`.
