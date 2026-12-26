# CLI

```
armadactl status
armadactl forecasts [--device ID]           predicted to fail at the current rate (disk, memory, storage wear, heat), soonest first
armadactl doctor [--strict] [--quiet]        the setup check (admin): what the server is missing, with fixes
armadactl devices list [--channel C] [--label K=V] [--status online|offline] [--lifecycle spare|repair|retired|all]
armadactl devices get <id>
armadactl devices set <id> [--name N] [--channel C] [--label K=V]... [--unlabel K]...
                         [--asset-tag T] [--location L] [--contact C] [--notes N]
armadactl devices list --csv                 the devices, with serial and inventory, as CSV
armadactl devices action <id> reboot|restart-agent
armadactl devices action <id> exec -- systemctl status myapp
armadactl devices logs <id> [--unit myapp.service | --file myapp] [--lines 200] [--since 1h] [--grep error]
armadactl devices bundle <id> [-o FILE]     a support bundle (zip) to send to support
armadactl devices wake <id>
armadactl devices delete <id>
armadactl devices lifecycle <id> active|spare|repair [--note N]
armadactl devices retire <id> --yes [--note N]
armadactl devices replace <id> --with <new-id> [--old-state repair|spare|retired] [--note N] [--restore]
armadactl devices snapshot <id> [--note N]
armadactl devices snapshots <id> [<snapshot-id>] [--delete <snapshot-id>]
armadactl devices restore <id> --snapshot S [--packages] [--certificates] [--inventory] [--all] [--allow-downgrade] [--dry-run]
armadactl audit key                       # the audit key that signs activity log checkpoints
armadactl audit checkpoint                # sign one now
armadactl audit checkpoints --save FILE --key K   # append new checkpoints, after checking they follow
armadactl audit verify --checkpoints FILE --key K # check the whole log here against them
armadactl devices reset-hardware-key <id> --reason R          # admin: unbind a device whose board was replaced or TPM cleared
armadactl devices clear-identity <id> --reason R [--keep-key]   # admin: clear a copied-key alert (new key unless --keep-key)
armadactl devices transfer <id> --customer C|--no-customer --reason R   # admin: move to another customer
armadactl tunnel <id> --to 127.0.0.1:22 --reason R [--listen ADDR] [--for 1h]   # remote support (docs/tunnels.md)
armadactl tunnel list [--device ID]
armadactl tunnel close <tunnel-id>
armadactl vulns [--device ID] [--severity high] [--fixable]   # known vulnerabilities (docs/vulnerabilities.md)
armadactl vulns update                       # check osv.dev for new data now (servers with -vuln-updates)
armadactl vulns import Debian.zip Ubuntu.zip                  # OSV data, downloaded separately
armadactl vulns fix <id> [--severity high] [--package NAME]   # install the updates that fix them (agents with allow_os_updates)
armadactl vulns status
armadactl vulns packages <id>
armadactl tokens create|list|revoke             (create --spare: devices join as spares)
armadactl releases upload|list|delete      (upload --security-version N --signing-key FILE | --manifest FILE)
armadactl trust [status]                    release root, delegated release keys, warnings
armadactl trust keygen --out FILE           make an ed25519 key file; keep root keys offline
armadactl trust init --root-key FILE... [--threshold N]      prints the release_root value to pin on devices
armadactl trust delegate --root-key FILE... [--server [--server-packages a,b]] [--key NAME=PUB|FILE[:pkg+pkg]]... [--expires 180d]
armadactl trust delegate --root-key FILE... --renew          same keys, new expiry
armadactl trust rotate-root --root-key OLD... --new-root-key NEW... [--threshold N]
armadactl installer --release-root sha256:... [--windows] [--version V] [--server-url URL] [-o FILE]
                                            an install script with version, checksums and root pinned
armadactl trust sign --signing-key FILE --package P --version V [--os O] [--arch A] [--security-version N] <file>
armadactl bundle export (--release ID | --package P)... [--channel C] -o FILE
                                            signed releases and release trust in one file for an air-gapped site
armadactl bundle verify --release-root sha256:... FILE     check a bundle offline
armadactl bundle import [--release-root sha256:...] FILE   bring its releases into this server (see sites.md)
armadactl plan -f armada.json [--prune] [--detailed-exitcode]   what applying the file would change (exit 2 on differences)
armadactl apply -f armada.json [--prune]     make the server match the file (see declarative.md)
armadactl export [--only alert_rules,channels] > armada.json
armadactl caches                            site caches: devices served, online, files, hits, fills, errors
armadactl caches add NAME --device ID --url URL --serve K=V [--serve K=V]...   # admin
armadactl caches remove <id>
armadactl deployments create --release <id> [--channel C] [--label K=V] [--device ID]
                             [--stages 5,25,100] [--stage-duration 15m] [--max-failure-rate 0.2]
                             [--min-samples 3] [--manual] [--allow-downgrade] [--dry-run]
                             [--min-successes 1] [--min-stage-devices 1] [--observe 10m]
                             [--min-completion PCT] [--max-unresolved PCT]
armadactl deployments list|get|approve|pause|resume|advance|retry|complete|abort
armadactl deployments advance <id> --override --reason "bench-tested by QA"   (admin; logged)
armadactl events [--device ID] [--deployment ID] [--type T,prefix.*] [--actor WHO|system]
                 [--search TEXT] [--since 2026-11-01] [--until 2026-11-30] [--limit N] [--csv]
armadactl incidents | incidents --ack <key> [--note N]
armadactl incidents <key or alert id> [--note TEXT [--share]]   # one incident; add a note
armadactl alerts [--firing] | alerts ack <id> [--note N] | alerts unack <id>
armadactl freezes list | create --reason "..." [--label K=V] [--channel C] [--group G] [--device ID] [--for 4h] | lift <id>
armadactl notifications list [--status pending|delivered|dead] [--channel ID] | show <id> | retry <id>
                                             alert notification delivery: retrying, given up on, retry now
armadactl bulk reboot|restart-agent|wake|netcheck|lock|os-update|exec|label|unlabel|set-channel|lifecycle <devices> [--yes]
armadactl bulk list | bulk get <id>
armadactl report [--label K=V]... [--period last-month] [--from D --to D] [--tz TZ] [--format csv|html -o FILE]
armadactl report schedules list|create|send|delete
armadactl certs list|renew|csrs|email|upload|cancel
armadactl certs policies list|create|enable|disable|run|delete
armadactl maintenance list|start|schedule|end|delete   (start --device ID --for 2h; schedule --windows 02:00-04:00 --days sun)
armadactl service due|plans|plan-create|plan-enable|plan-disable|plan-delete|done|postpone|history|record-delete
                                             planned servicing: what is due, service plans, recording work
armadactl config list|get|apply -f FILE [--try N [--for 15m]] [--dry-run]|go-on|go-back|enable|disable|delete
armadactl groups [list|map --group G --role R [--scope K=V]...|unmap G]
armadactl scim tokens [list|create --name N|revoke ID]
armadactl whoami
armadactl users list|create|set|delete      (create --sso-only; set --grant ROLE[/PERM+PERM][:K=V], --reset-2fa, --unlink-sso)
armadactl me password
armadactl me tokens [list|create --name N|revoke ID]
```

Authenticate with `--token` or `ARMADA_TOKEN`: a personal token, or the admin token.

Add `--json` to any command for machine-readable output.

The `trust` commands that sign (`init`, `delegate`, `rotate-root`, `sign`) read key files locally and
send only signed documents; run them on the machine that holds the keys, not on the server. See
[Release trust](security.md#release-trust).

---

[← Armada documentation](../README.md#documentation)
