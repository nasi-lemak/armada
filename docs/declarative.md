# Configuration as a file (plan and apply)

Alert rules, channels, configuration profiles, device groups and the server's other settings can
live in a JSON file under version control. `armadactl plan` shows what applying it would change, and
`armadactl apply` makes those changes. The server stays the place where everything is stored: the
file is a way to review and repeat changes, not a second source of truth that runs by itself.

```bash
armadactl export > armada.json
```

```bash
armadactl plan -f armada.json
```

```bash
armadactl apply -f armada.json
```

## The file

```json
{
  "version": 1,
  "groups": [
    { "name": "Singapore kiosks", "labels": { "site": "sg" } }
  ],
  "channels": [
    { "name": "Ops", "type": "webhook",
      "webhook": { "url": "https://hooks.example.com/ops", "secret": "${OPS_HOOK_SECRET}" } }
  ],
  "monitors": [
    { "name": "POS API", "enabled": true, "selector": { "group": "Singapore kiosks" },
      "check": { "type": "http", "target": "http://127.0.0.1:8080/health" } }
  ],
  "alert_rules": [
    { "name": "Kiosk offline", "enabled": true, "condition": "device_offline", "offline_minutes": 15,
      "selector": { "group": "Singapore kiosks" }, "channels": ["Ops"], "notify_resolved": true }
  ]
}
```

Each section is a list of objects in the same form the [API](api.md) takes, with three differences:

- **Objects are matched by name.** Leave out `id`; names must be unique within a section.
- **References are names.** A selector's `group`, an alert rule's `channels` and escalation
  channels, and a rotation's `members` name the group or channel. `export` writes them that way.
- **`${VAR}` is replaced by the environment variable**, so secrets stay out of the file. A missing
  variable stops the plan.

| Section | Objects | Notes |
|---|---|---|
| `groups` | device groups | |
| `channels` | notification channels | secrets (webhook secret and headers, Slack URL, SMTP password) are never shown by the server, so they can't be compared: see below |
| `monitors` | program checks | |
| `config_profiles` | configuration profiles | |
| `cert_policies` | certificate policies | |
| `self_healing` | self-healing rules | |
| `scheduled_actions` | scheduled actions | |
| `alert_rules` | alert rules | |
| `event_hooks` | event webhooks | the signing secret is made by the server and printed once when the webhook is created |
| `artifact_caches` | [site caches](artifact-caches.md) | a change replaces the cache's registration |
| `service_plans` | [service plans](servicing.md) | what was done is recorded on the server, not in the file |

Only the sections in the file are managed. A section that isn't there is left alone, even with
`--prune`.

## What plan compares

For each object in the file, plan looks at the fields the file gives:

- **create** (`+`): no object of that name yet;
- **update** (`~`): a field differs; the plan lists which;
- **replace** (`±`): a field that can't change in place differs (`client_scope`, or anything about a
  site cache), so the object is removed and added again under a new ID;
- **delete** (`-`): only with `--prune`, objects of a managed section that the file doesn't name;
- **unchanged**: everything the file gives matches.

**A field left out of the file keeps the server's value**, on create (the server's default) and on
update. To clear something, give it explicitly (`"channels": []`, `"enabled": false`). The server's
own fields (IDs, times, counters, status) are never compared.

**Secrets** can't be read back, so they never count as a difference. When an object is updated for
another reason, the secret in the file is sent with it. A value containing `********` (as `export`
writes it) means "keep the current secret". To change only a secret, change it on the dashboard or
through the API, or change it in the file together with another field.

A new object has no current secret to keep, so applying a file that creates one with `********`
(an exported file applied to a different server, say) is refused: put the secret, or a `${VAR}`, in
its place.

## Applying

`apply` prints the plan and makes the changes in an order that keeps references valid: groups and
channels first, objects that refer to them after, deletions last. Each change goes through the
same API, permissions and validation as a change on the dashboard. If one is refused
(an invalid value, a missing permission, a reference to something that doesn't exist), apply stops
there and says how many changes were made; run `plan` again to see what remains.

There is no lock: if someone changes the same objects on the dashboard between your `plan` and
`apply`, apply works from what it reads at the time it runs.

In CI, `armadactl plan -f armada.json --detailed-exitcode` exits with status 2 when the server
differs from the file (0 when it matches, 1 on errors), to catch changes made outside the file.

## Limits

- Users, access grants, API tokens, enrollment tokens, releases, deployments, freezes and
  maintenance windows aren't declared in the file: they are people's access, or one-off operations.
- JSON only; convert YAML with any tool you like (`yq -o json`).
- Two objects with the same name on the server stop a plan for that section until one is renamed.
  A reference to a group or channel whose name the server has twice stops the apply at that object.
- Apply isn't a transaction: a refused change leaves the changes before it in place (the message
  says how many). Fix the file or the server and run it again; it carries on from where things are.
