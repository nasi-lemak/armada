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
5. Once the **Setup check** page is clear, start with `-profile production`. The server then refuses
   to start, listing every problem, when:
   - `-public-url` is missing, plain HTTP or this machine only;
   - it serves plain HTTP without `-trusted-proxies` (put a TLS proxy in front, or use `-tls-cert`);
   - `-rollout-approval` is off;
   - automatic backups are off, or not encrypted (`-backup-encrypt-to`): they hold the server's keys;
   - activity log checkpoints are off;
   - the admin token is on although an admin user exists (until the first one, it stays on so you
     can set up a new server).

   The setup check is stricter too: password-only users, backups only on the same machine, no copy
   of the activity log off the server and HTTPS warnings fail instead of warning.

How it works:

- Admin, session, personal and device credentials are random 256-bit secrets. The server stores
  only their SHA-256 hashes. Deleting a device revokes its key immediately. User passwords are
  bcrypt hashes. Authenticator secrets are encrypted (AES-GCM) with `secrets.key`; recovery codes
  are stored as hashes. Passkeys store only public keys.
- Roles and client scopes are enforced by the server on every request. The dashboard only hides
  what a user can't use.
- Enrollment tokens can expire, have a use limit, and be revoked.
- A device can download only the artifacts it has been offered. The only public downloads are
  `armada-agent` binaries (newest, or a version asked for), which the installers use. See
  [installing devices](#installing-devices) for installing without trusting the server.
- Releases are signed with a server-held ed25519 key over
  `(package, version, sha256)`. An artifact therefore can't be replayed under another
  name or version. Once you set up [release trust](#release-trust), agents also need a
  manifest signed by a key that offline root keys delegated, so the server alone can no
  longer make devices install something.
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
- **OS updates are opt-in on the device** (`allow_os_updates`). The server can only name packages
  that are installed; the device's own package manager updates them from the repositories the device
  already uses, and removes nothing. Per-client operators can do this on their devices.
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
  removing passkeys, adding, changing or deleting users, group mappings, sites, downloading a
  backup (it holds the server's keys), customer offboarding and opening a
  [remote support tunnel](tunnels.md). A stolen session cookie therefore
  can't turn into a wipe, a fleet-wide command, a copy of the server's keys or a new way in.
  Personal API tokens and the admin token are exempt: they are made for scripts and are only
  created after a confirmation (personal tokens) or held outside the browser.
- The dashboard sends a strict Content-Security-Policy and renders all device-supplied
  text as text.
- **Size limits.** Every request body is read through a limit (one test sends every write route an
  endless body, a multipart upload and a gzip bomb, and checks how much the server read), and an ID
  that doesn't exist is a 404, never a server error. The agent reads at most 32 MB of any API
  answer and never more of a download than its declared size; the revocation list is capped too.
- **Redirects never leave TLS.** The agent, `armadactl` and the server's own requests (webhooks,
  alert channels, site reports, S3 backups, the revocation list) refuse a redirect from HTTPS to
  plain HTTP, so a credential or backup is never sent in the clear. The agent's API calls also
  refuse a redirect to another server.
- **The agent doesn't follow links.** Managed config files and certificates are written through
  the folder (a temporary file created exclusively, owner and mode set before it appears, then
  renamed over the target), and a link, folder or device file where the agent expects a plain file
  is refused. A user who can write to an application's config folder can't make the agent, running
  as root, overwrite another file.


## Release trust

Without it, the server's own signing key decides what devices install, so whoever controls the
server controls the fleet. Release trust moves that decision to keys you keep offline.

There are three kinds of signed documents:

- **Root.** Lists the root keys and how many of them must sign (the threshold). You create it once
  with `armadactl trust init` on a machine that isn't the server. Each new root version must be
  signed by enough keys of both the old and the new root, so a stolen server can't swap the root.
- **Delegations.** Signed by the root. Names the keys allowed to sign releases, optionally only for
  some packages, and expires (180 days by default). Each version has a higher number than the last,
  and agents refuse older ones, so an old list can't be replayed after a key is removed.
- **Release manifest.** Signed by a delegated key. Binds package, version, sha256, size, OS,
  architecture, security version and Android version code. The agent checks every one of these
  against what it downloads.

Signatures cover a fixed prefix, the document type and the canonical JSON of the document, so a
signature for one kind of document can't be reused as another, and reformatting a document doesn't
break it.

**Devices.** An agent takes the first root the server offers (trust on first use) unless its
config pins `release_root` to the root's hash, which `armadactl trust init` prints. After that it
only accepts roots that chain from the one it has, and refuses any release without a valid
manifest. Trust is kept in `trust.json` in the state directory, apart from the device state, so
re-enrolling or losing `state.json` doesn't fall back to the old check. If `trust.json` is damaged
the agent refuses updates until you fix or remove it.

The Android agent follows the same rules. The setup QR code pins the server's current root, so a new
device never has to trust the first one it is offered; a device set up before there was a root takes
the server's first. Nobody can edit files on a locked-down device, so it keeps two copies of its
trust, and if both are damaged it must be set up again.

**Anti-rollback.** A release has a security version (0 by default). Once a device has accepted
security version N of a package, it refuses manifests for that package with a lower one. The floor
is raised when the manifest is accepted, before the install, so a failed install can't be used to
roll back.

**The server's key.** If you delegate the server's key (`armadactl trust delegate --server`,
optionally `--server-packages`), the server signs manifests for uploads in those packages itself,
which keeps dashboard uploads working. If you don't, every release needs a manifest signed
offline (`armadactl releases upload --signing-key` or `--manifest`), and taking over the server
isn't enough to ship code.

**What it doesn't cover yet:**

- On Windows, a key file `armadactl trust keygen` writes has no Unix mode to restrict it: it gets
  the folder's permissions. Write keys to a folder only you can read, ideally on removable media.
- Agents older than this release ignore manifests.
- Trust on first use trusts whatever the server offers the first time; pin `release_root` in the
  config you install with to avoid that.
- If you lose enough root keys to reach the threshold, you can't rotate. Each device then needs its
  `trust.json` removed (and `release_root` changed) by hand; an Android device has to be wiped and
  set up again.
- Expiry depends on the device's clock.

See [Operations: release signing keys](operations.md#release-signing-keys) for the key ceremony,
renewals and rotation.

### Armada's own releases

Each release on GitHub carries, next to the binaries and packages:

- `SHA256SUMS`, covering every file;
- `armada-<version>.spdx.json`, an SPDX 2.3 software bill of materials: each binary with its
  sha256, the Go version and every Go module compiled in, with package URLs (purls) a vulnerability
  scanner can match;
- a signed build provenance attestation for every file and for the server's Docker image
  (SLSA provenance, signed with GitHub's Sigstore instance, no long-lived key). It says which
  workflow, commit and runner built the file.

Check a download before installing it:

```bash
gh attestation verify armada-server_1.4.0_linux_amd64 --repo nasi-lemak/armada
```

```bash
gh attestation verify oci://ghcr.io/nasi-lemak/armada-server:1.4.0 --repo nasi-lemak/armada
```

The workflows pin every third-party action to a commit, so a moved tag can't change what builds a
release. Provenance says *where* a file was built, not that the source was reviewed: it guards
against a file swapped after the build, not against a compromised repository. Release trust
(above) is what decides what devices install; the provenance is for whoever installs the server
and the agent packages.

### Installing devices

`curl …/install.sh | sh` runs a script from the server and checks the agent against a checksum from
the same server, so a compromised server could install anything on a new device. To avoid that:

- **Pinned installer.** `armadactl installer --release-root sha256:…` (or `--windows`) checks the
  agent's signed manifests for each platform against your root, then writes an install script with
  the version, checksums and root pinned. The script comes from `armadactl` itself, not from the
  server. Hand it to devices another way (your config management, an image, a USB stick) and run it
  as root with `ARMADA_ENROLLMENT_TOKEN` set. If the server sends anything else, it stops with
  `checksum mismatch` and installs nothing. The device's config gets `release_root`, so the agent
  doesn't take the server's word for the root either.
- **The stock script with pins.** `ARMADA_AGENT_VERSION`, `ARMADA_AGENT_SHA256` and
  `ARMADA_RELEASE_ROOT` do the same with the server's `install.sh` (and `install.ps1`). The script is
  still the server's, so it only helps when you trust it (for example, you checked it once).
- **Packages.** The `.deb` packages and `SHA256SUMS` on the GitHub release don't come from your
  server. The `.deb` postinst writes `release_root` from `ARMADA_RELEASE_ROOT` too. The GitHub
  release itself isn't signed yet.
- **HTTPS.** Both installers refuse an `http://` server URL, except to `localhost` or when
  `ARMADA_ALLOW_HTTP=1` is set (test networks). The shell installer also refuses redirects away
  from HTTPS.
- **Checking a build.** `ARMADA_DOWNLOAD_ONLY=FILE` downloads and verifies the agent, saves it, and
  installs nothing.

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

### Copied keys

The server notices when two machines use one device's key, for example a disk image taken from an
enrolled machine, or a state directory copied to another:

- **Check-in numbers.** The agent numbers its heartbeats: an epoch it raises and saves before its
  first check-in after each start, and a counter. One copy only ever counts up. When check-ins
  arrive numbered below earlier ones twice within a day, another copy is checking in. (Once alone
  happens innocently: a slow heartbeat overtaken by the next.)
- **Hardware.** A device that reports a different machine ID or serial than before.

Either puts the device's identity **in question**: an activity log entry
(`device.identity_suspect`), a banner on the device page, and the `device_identity` alert
condition. With `-device-clone-action block` the server also refuses every copy until an admin
clears it. An admin clears it on the device page (or `armadactl devices clear-identity <id>
--reason …`), with a reason; by default that also gives the device a new key, so the copy that
doesn't get it is locked out. Turn the unwanted copy off first. See the
[runbook](../web/runbooks/device_identity.md).

It can't tell which copy is the genuine one, and a copy started while the original is off for good
is only caught by the hardware check. A state restored from an old backup looks like a copy too.
Agents older than this release don't number their check-ins; the Android agent doesn't either
(it is [bound to its hardware](#hardware-bound-device-keys) instead).

### Hardware-bound device keys

A device can be bound to a key held by its own hardware. Its device key then works only together
with that hardware key, so a copy of the agent's files, a disk image or a backup is refused by the
server.

| Device | Where the key is | How to turn it on |
|---|---|---|
| Linux, Windows | TPM 2.0 (a chip, firmware such as Intel PTT or AMD fTPM, or a virtual TPM) | `"hardware_key": true` in the agent's config, or `ARMADA_HARDWARE_KEY=1` when installing |
| Android | Keystore (StrongBox or TEE) | nothing to do, once the agent is from this release |
| macOS, or no TPM | not available | the [copied-key detection](#copied-keys) still applies |

Devices that are already enrolled bind themselves at their next check-in. The device page shows it
under **Device key**, and `armada-agent doctor` checks the TPM. If there is no TPM the agent logs
that and goes on as before.

**When someone tries a copy**, the server refuses it, and the device's identity goes
[in question](#copied-keys): `device.hardware_key_refused` in the activity log, a banner and the
`device_identity` alert, with the address it came from. The real device keeps working. The alert
ends 24 hours after the last attempt, or when an admin clears it.

**When the board is replaced or the TPM is cleared**, the device itself is locked out and raises
the same alert. An admin unbinds it on the device page (**Unbind hardware key**), or with
`armadactl devices reset-hardware-key <id> --reason …`; this needs a recent sign-in and is logged.
The agent then makes a new key by itself. Until it has, the device key alone is enough again, so
find out first why the device can't use its key. Setting `hardware_key` back to `false` doesn't
unbind a device; unbind it as well.

**Before going back to an older agent** that doesn't know hardware keys, unbind the device: the older
agent would be refused. (A self-update that fails its trial goes back by itself without this problem.)

**To insist on it**, start the server with `-device-hardware-keys required`. Devices that aren't
bound can then only enroll and bind; everything else is refused. Bind the fleet first.

What it doesn't protect against:

- **Someone who controls the running device** can use its TPM, or take the current session from the
  agent's memory; elsewhere that session works for up to an hour.
- **Someone who takes a device key before the device is bound** can bind it first. The real device
  is then refused, which raises the alert.
- **A dishonest device.** The server can't check that a "TPM" key really is in a TPM; it takes the
  device's word. Only Android keys proved by attestation at enrollment are shown as `attested`.
- **A virtual machine copied with its virtual TPM.** The copy has the same key. Check-in numbers
  still catch it.

It has been tested with software TPMs on Linux and with Android emulators, **not yet with a physical
TPM or phone, and not at all with a TPM on Windows** ([details](compatibility-matrix.md#hardware-bound-device-keys)).
Try one device of each model first.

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

**What the chain can't catch on its own:** someone who removes the newest events, or who
recomputes the whole chain after editing it. Checkpoints, and copies of them kept elsewhere, are
for that.

### Checkpoints

Every hour (`-audit-checkpoint-every`), if anything happened, the server checks the events since
the last checkpoint and signs a **checkpoint**: the newest event's ID and hash, where the chain
starts (after retention), how many events it holds, and the previous checkpoint's hash, so
checkpoints form a chain of their own. It also signs one right after retention removes old events,
so the chain's new start is attested. It never signs over a broken chain.

- **The audit key** signs them. It is derived from the server's signing key, so it needs no file of
  its own and a restored backup keeps it; it signs nothing else. `armadactl audit key` prints it.
  Note it somewhere the server can't change, and pass it as `--key` (or `ARMADA_AUDIT_KEY`) when
  checking.
- **Each checkpoint is an event** (`activity_log.checkpoint`), so event webhooks and syslog
  forwarding carry it off the server with everything else.
- **The server's own checks** compare the log with its stored checkpoints, so events removed from
  the end now show as a break (`checkpoint N attests events up to X, but the log ends at Y`).
- **The server's own checkpoints prove little against someone who controls the server**: they can
  re-sign a rewritten log with the same key. What catches that is a copy kept elsewhere.

### Keeping a copy elsewhere

Use one or more of these; the setup check says if none is set up.

- **`-audit-checkpoint-dir`**: the server appends each checkpoint to `armada-checkpoints.jsonl` in
  this folder. Put it on storage the server's administrators can't rewrite (another host's share
  with append-only or object-lock retention). If the file holds checkpoints the server doesn't
  have (after restoring an older backup), the server stops appending and the setup check says so:
  keep that file (it shows what was lost) and move it aside; a new one starts.
- **`armadactl audit checkpoints --save FILE --key K`** from another machine (a daily job): it
  appends the server's new checkpoints after checking each one's signature and that it continues
  the last one saved. It refuses, changing nothing, if the server's history no longer matches.
- **`-audit-syslog tls://siem:6514`**: every event, checkpoints included, goes to a syslog
  collector as it happens (below).
- **Event webhooks** for `activity_log.*` to a system someone else administers.

**Checking:** `armadactl audit verify --checkpoints FILE --key K` downloads the whole log
(`GET /api/v1/events/chain`), recomputes the chain on the machine it runs on, and checks it against
the saved checkpoints: an edited event, events removed in the middle or from the end, a rewritten
log, a checkpoint missing from the server or a different one in its place, or a chain that now
starts earlier than a checkpoint said, are each reported. Events removed by retention after the
newest saved checkpoint are a warning: retention is the usual reason, but the copy can't confirm it.
Without `--checkpoints` it checks against the server's own (which, as above, a rewrite can fake).

What this still can't show: events changed after the newest copied checkpoint (up to an hour,
unless forwarded as they happen), and a server that never records an event in the first place.

### Forwarding to a SIEM

`-audit-syslog` sends every activity-log event, in order, as RFC 5424 syslog over TCP: with TLS
(`tls://host:6514`, RFC 5425, checked against the system's CAs or `-audit-syslog-ca`) or without
(`tcp://host:514`, only on a network you trust). Messages use facility `log audit`, severity
notice (warning for `activity_log.broken` and `device.identity_suspect`), the event type as
MSGID, and the event as JSON (with `id` and `hash`) as the message, framed by octet counting.

The last event sent is stored in the database: after a restart or a lost connection, sending
resumes after it, so an event may arrive twice (drop repeats by `id`) but isn't skipped. TCP doesn't
confirm delivery, so messages written just before a connection broke can be lost; the server checks
the connection is still open before each batch, which covers a collector that closed it. Event
webhooks, which the receiver acknowledges, don't have that gap. A collector that is down shows in
the setup check and as `armada_syslog_forward_ok 0`.

---

[← Armada documentation](../README.md#documentation)
