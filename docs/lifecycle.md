# Device lifecycle

Every device has a lifecycle state, shown as a badge in the device list and on its page:

| State | Meaning | Updates | Alerts | Can check in |
|---|---|---|---|---|
| `active` | In service (new devices start here, unless their token enrolls spares) | yes | yes | yes |
| `spare` | In stock, ready to replace a device | yes, so it's current when needed | no | yes |
| `repair` | Out of service: RMA, at the bench | no | no | yes |
| `retired` | Decommissioned for good | no | no | **no** |

**Enrolling stock as spares.** Create the enrollment token with **Enroll as spares** on the
Enrollment page (or `armadactl tokens create --spare`). Devices that enroll with it start as spares.
They get updates so they're current when needed, but they don't alert or count as offline while
they sit in a box. Use such a token for the warehouse batch, and a normal one for devices going
straight to a customer. Spare tokens need a fleet-wide operator, like other lifecycle changes. The
device's lifecycle note records which token enrolled it.

```bash
armadactl tokens create --spare --description "warehouse batch 7" --max-uses 50
```

When a device leaves service (spare, repair, retired or removed), its open alerts close without a
"resolved" notification. The device didn't recover, it just stopped being watched. Spares and devices
in repair don't count as offline in the fleet overview.

**Replacing a device (RMA).** On the broken device's page, choose **Replace…** and pick a spare (or
any active device). In one step:

- The replacement takes over the old device's **name, channel and labels**. With them come its
  client, configuration profiles, alert rules, rollouts and maintenance by labels. It checks in
  straight away to pick up its configuration.
- The old device is renamed "… (replaced)" and **loses its labels**, so it leaves the client's
  account: the customer can't see or act on a unit sitting at your repair bench. By default it goes
  to `repair`. You can choose `spare` or `retired` instead.
- Both devices link to each other, and the activity log records the swap and its note
  (for example the RMA number).
- Each device keeps its own key and its own history. The client's accounts see the replacement's
  history only from the swap on, and a replacement that belongs to another customer is refused
  (move it with a [transfer](customers.md#which-customer-owns-a-device) first).

## Snapshots and restoring onto a replacement

A replacement takes over the old device's name, labels and configuration, but not what was
installed on it. **Restore** closes that gap. Replacing a device saves a **snapshot** of the old one
first: its exact package versions, the certificates the agent managed (subjects and names, never
private keys), location and contact, configuration state, and its OS package list.

On the replacement's page, the **Snapshots** card then offers **Review restore…**. That shows the
plan before anything changes:

| Part | What a restore does |
|---|---|
| **Package versions** | Installs the snapshot's version of each package that differs, through a one-device deployment named "Restore …". The deployment completes itself once the device has finished. Approvals, freezes and the release's platform checks apply. A newer version on the device is kept unless you tick **Also replace newer versions**. |
| **Certificates** | Starts a renewal for each managed certificate with the old one's subject and names. The replacement makes a fresh key and CSR; you sign it as for any [renewal](certificates.md). The replacement's agent must list the same target in `managed_certs`. |
| **Location and contact** | Copied when the replacement has none. The asset tag and notes belong to the hardware and are not copied. |
| **Configuration** | Shown only: it already follows the labels the replacement took over. |
| **OS packages** | Shown only: Armada doesn't install OS packages. The differences tell you what to check. |

Things a restore skips, with the reason shown: a package the device's lifecycle doesn't update, a
release missing or unfit for the device's platform, an install already under way, or a certificate
renewal already in progress. A restore of the same snapshot can be run again. What is already the
same is left alone.

You can also take a snapshot at any time (**Take snapshot…**, for example before an OS upgrade) and
restore it onto the same device later. Each device keeps its last 20 snapshots. Snapshots are deleted
with their device.

```bash
armadactl devices replace <broken-id> --with <spare-id> --note "RMA 4411" --restore
```

```bash
armadactl devices snapshot <id> --note "before the OS upgrade"
```

```bash
armadactl devices snapshots <id>
```

```bash
armadactl devices restore <id> --snapshot <snapshot-id> --all --dry-run
```

`restore` takes `--packages`, `--certificates`, `--inventory` or `--all`, plus `--allow-downgrade`.
`--dry-run` prints the plan only.

- **Who can:** operators take and delete snapshots, including client operators on their own
  devices. A restore needs a fleet-wide operator, because it may bring one device's setup to another.
  The deployment-permission check applies to installs and the certificate-permission check to renewals.
- **Across customers:** restoring a snapshot onto a device of another customer is refused.
- **Retired devices** can't be restored onto.

**Retiring a device** is final:
- **Key destroyed:** it can never check in again, and its live connection drops.
- **Licenses revoked:** its app licenses are revoked and its hardware key is forgotten.
- **Records kept:** its record, events and history stay. It leaves the device list, counts, rollouts
  and alerts. Show retired devices with the **Retired** filter or `?lifecycle=retired`.
- **Using the hardware again:** enroll it again. It joins as a new device.
- **Android:** wipe the device first (**Wipe device**), then retire it.

Removing a device instead (`DELETE`) also deletes its history.

```bash
armadactl devices lifecycle <id> spare
```

```bash
armadactl devices lifecycle <id> repair --note "RMA 4411: cracked screen"
```

```bash
armadactl devices replace <broken-id> --with <spare-id> --note "RMA 4411"
```

```bash
armadactl devices retire <id> --yes --note "end of life"
```

```bash
armadactl devices list --lifecycle spare
```

Lifecycle changes need a fleet-wide operator, because they move devices between clients and revoke
credentials. Client accounts see the state of their devices.

---

[← Armada documentation](../README.md#documentation)
