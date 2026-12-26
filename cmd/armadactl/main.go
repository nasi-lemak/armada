// Command armadactl is the command-line client for the Armada admin API.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

const usage = `armadactl - manage an Armada device fleet

Usage:
  armadactl [--server URL] [--token TOKEN] [--json] <command> [args]

Connection (flags or environment):
  --server   ARMADA_SERVER        server URL (default http://localhost:8080)
  --token    ARMADA_TOKEN         a personal API token (ut_..., from the dashboard's My account
                                  page or "armadactl me tokens create") or the admin token;
                                  ARMADA_ADMIN_TOKEN is also read

Commands:
  status                                     fleet overview
  devices list [--channel C] [--label K=V] [--group ID] [--status online|offline] [--lifecycle active|spare|repair|retired|all] [--csv]
  devices get <id>                           details, update history, actions
  devices netcheck <id>                      test the device's route to the server and print the report
  devices timeline <id> [--kinds alert,update,...] [--limit N]   history: activity, alerts, updates, maintenance
  devices set <id> [--name N] [--channel C] [--label K=V]... [--unlabel K]...
                 [--asset-tag T] [--location L] [--contact C] [--notes N]
                 [--purchased-on DATE] [--warranty-until DATE]
  devices logs <id> [--unit U | --file NAME] [--lines 200] [--since 1h] [--grep TEXT] [--timeout 2m]
  devices bundle <id> [-o FILE]                 a support bundle (zip): the device record, events, alerts, updates,
                                             configuration, outages, health history and recent action output
                                             fetch recent journal or log-file lines (waits for the answer)
  devices wake <id>                          ask the device to check in now
  devices rotate-key <id>                    give the device a new key at its next check-in (the old one then stops working)
  tunnel <id> --to HOST:PORT --reason R [--listen ADDR] [--for 1h]
                                             remote support: reach a TCP port on the device (SSH, RDP,
                                             a web UI) through the server; serves it on a local port
                                             until Ctrl-C. Needs -tunnels on the server and the
                                             target in the agent's tunnel_targets (docs/tunnels.md)
  tunnel list [--device ID]                  open and recently closed tunnels
  tunnel close <tunnel-id>
  vulns [--device ID] [--severity high] [--fixable] [--limit 50]
                                             known vulnerabilities in Linux devices' OS packages,
                                             worst and most widespread first (docs/vulnerabilities.md)
  vulns import FILE...                       import OSV data offline: a zip per distribution from
                                             osv.dev (Debian/all.zip, Ubuntu/all.zip, ...) or JSON
  vulns update                               check osv.dev for new data now (servers with -vuln-updates)
  vulns fix <id> [--severity high] [--package NAME]... [--no-wait]
                                             install the updates that fix a device's known vulnerabilities
                                             (Linux agents with allow_os_updates)
  vulns status                               the data held: records per release, updates, recent imports
  vulns packages <id>                        the OS packages a device reported
  devices action <id> lock                   Android: lock the screen
  devices action <id> wipe confirm=<id>      Android: factory reset (lost or stolen devices)
  devices delete <id>                        remove the device and its history (retire keeps them)
  devices lifecycle <id> active|spare|repair [--note N]
                                             spare: in stock, gets updates, no alerts; repair: out of service
  devices retire <id> --yes [--note N]       decommission for good: key destroyed, licenses revoked, history kept
  devices replace <id> --with <new-id> [--old-state repair|spare|retired] [--note N] [--restore]
  devices snapshot <id> [--note N]           save what the device is set up with now
  devices snapshots <id> [<snapshot-id>]     list snapshots, or show one (--delete <snapshot-id>)
  devices restore <id> --snapshot <snapshot-id> [--all | --packages --certificates --inventory]
          [--allow-downgrade] [--dry-run]    bring a device (a replacement) to a snapshot's versions,
                                             certificates and location
                                             RMA: the replacement takes over name, channel and labels
  devices clear-identity <id> --reason R [--keep-key]
                                             admin: clear an "identity in question" alert (a copied device key);
                                             gives the device a new key unless --keep-key
  devices reset-hardware-key <id> --reason R
                                             admin: unbind a device from the hardware key its device key works
                                             with (its board was replaced or its TPM cleared)
  devices transfer <id> --customer C|--no-customer --reason R
                                             admin: move a device to another customer (the customer label
                                             changes only this way; waiting actions are cancelled)
  devices action <id> reboot|restart-agent
  devices action <id> exec -- <command> [args...]
  tokens list
  tokens create [--channel C] [--label K=V]... [--max-uses N] [--ttl 24h] [--description D] [--spare]
                                             --spare: devices join as spares (in stock: updates, no alerts)
  tokens revoke <id>
  releases list [--package P]
  releases upload-agents DIR [--channel C] [--security-version N] [--signing-key FILE]
                                             upload every armada-agent_<version>_<os>_<arch> build in DIR
  releases upload --package P --version V [--channel C] [--os O] [--arch A]
                  [--notes N] [--version-code N] [--auto-deploy]
                  [--security-version N] [--signing-key FILE | --manifest FILE] <file>
                                             --signing-key signs the manifest here with a delegated release key
  releases delete <id>
  trust [status]                             release root, delegated release keys, warnings
  trust keygen --out FILE                    make a key file (root or release key; keep root keys offline)
  trust init --root-key FILE... [--threshold N]
                                             set the release root; prints the value to pin on devices
  trust delegate --root-key FILE... [--server [--server-packages a,b]] [--key NAME=PUB|FILE[:pkg+pkg]]...
                 [--expires 180d] | --renew  replace (or renew) the keys allowed to sign releases
  trust rotate-root --root-key OLD... --new-root-key NEW... [--threshold N]
  trust sign --signing-key FILE --package P --version V [--os O] [--arch A] [--security-version N] <file>
                                             print a signed manifest (for releases upload --manifest)
  bundle export (--release ID | --package P)... [--channel C] -o FILE
                                             signed releases, their manifests and release trust in one file
                                             (for a server that can't reach this one: an air-gapped site)
  bundle verify --release-root sha256:... FILE
                                             check a bundle offline against the root you trust
  bundle import [--release-root sha256:...] FILE
                                             check it against this server's root (or the pinned one, for a
                                             server without a root yet), then bring in its trust and releases
  installer --release-root sha256:... [--windows] [--version V] [--channel C] [--server-url URL] [-o FILE]
                                             an install script with the agent's version and checksums pinned,
                                             checked against the release root (--trust-server: no root)
  deployments list [--status running,paused]
  deployments get <id>
  deployments create --release <id> [--name N] [--channel C] [--label K=V]...
                  [--group ID] [--device ID]... [--stages 5,25,100] [--stage-duration 15m]
                  [--max-failure-rate 0.2] [--min-samples 3] [--manual]
                  [--allow-downgrade] [--start-at "2026-12-01 02:00"]
                  [--windows 22:00-05:00] [--days mon,tue,wed,thu,fri] [--tz Asia/Singapore]
                  [--min-successes 1] [--min-stage-devices 1] [--observe 10m]
                  [--min-completion PCT] [--max-unresolved PCT]
                  [--dry-run]       --dry-run: list the devices it would update, later or skip, and why
  deployments approve <id>                   let a rollout go past its canary (someone other than its creator)
  deployments advance <id> [--override --reason TEXT]
                                             skip the soak time; the stage must still show verified
                                             successes unless an admin overrides (logged, with the reason)
  deployments pause|resume|retry|complete|abort <id>
  events [--device ID] [--deployment ID] [--type T[,T2|prefix.*]] [--actor WHO|system]
         [--search TEXT] [--since DATE] [--until DATE] [--limit N] [--csv]
  events verify                              check the activity log's hash chain now (admin); prints the
                                             newest event's hash: keep a copy of it outside the server
  audit key                                  the server's audit key (signs activity log checkpoints)
  audit checkpoint                           sign a checkpoint of the activity log now
  audit checkpoints [--save FILE] [--key K]  print the signed checkpoints, or append new ones to FILE
                                             after checking they continue it (run from another machine)
  audit verify [--checkpoints FILE] [--key K]
                                             check the whole activity log here, against checkpoints
                                             saved elsewhere: shows events removed or rewritten

Monitoring and alerts:
  monitors list
  monitors create --name N --type http|tcp|systemd|process|command [--target T]
                  [--interval 60] [--contains S] [--label K=V]... [-- command args]
  monitors delete <id>
  device-groups list                         saved sets of devices and how many each has
  device-groups create --name N [--label K=V]... [--channel C] [--os linux] [--arch arm64] [--device ID]...
                                             all must match; use the ID as --group elsewhere
  device-groups delete <id>
  self-healing list
  self-healing create --name N --check "service kiosk" [--when critical|warning] [--label K=V]... [--group ID]
                      [--max-attempts 3] [--cooldown 10] (--restart SERVICE | -- COMMAND ARGS...)
                                             fix a failing check on the device itself, then check again
  self-healing delete <id>
  channels list
  channels create --name N --type webhook --url URL [--secret S] [--header "K: V"]... [--template T]
  channels create --name N --type slack --url HOOK_URL
  channels create --name N --type email --smtp-host H [--smtp-port 587] [--smtp-user U --smtp-password P]
                  --from ADDR --to ADDR [--to ADDR]...
  channels create --name N --type rotation --member CHANNEL --member CHANNEL... --start 2026-12-07
                  [--shift-days 7] [--handover 09:00] [--tz Asia/Singapore]
                                             an on-call rotation: members take turns
                  [--active-hours 08:00-18:00] [--active-days mon,tue,wed,thu,fri] [--tz TZ] [--critical-anytime]
                                             quiet hours (any type): outside them notifications wait
                  [--client K=V]...          a client's channel (client operators: their own client)
  channels test <id>
  channels delete <id>
  notifications list [--status pending|delivered|dead] [--channel ID] [--limit 50]
                                             alert notifications: queued, retrying, delivered or given up on
  notifications show <id>                    one notification and its delivery attempts
  notifications retry <id>                   send a given-up (or retrying) notification again now
  freezes list                               rollout freezes, and how many devices are updating against the limits
  freezes create --reason "..." [--label K=V] [--channel C] [--group G] [--device ID] [--for 4h]
                                             stop rollouts offering new updates (no selector: the whole fleet,
                                             which also holds stage advances and scheduled starts)
  freezes lift <id>                          let rollouts carry on
  rules list
  rules create --name N --condition health|device_offline|update_failed|deployment_paused|config|...
               --channel ID [--channel ID]... [--min-severity warning|critical] [--kind storage]...
               [--offline-minutes 10] [--for-minutes 10 (config)]
               [--within-days N (forecast, service_due)] [--repeat-minutes 0] [--label K=V]... [--no-resolved]
               [--client K=V]...             a client's rule: only their devices, only their channels
               [--escalate MINUTES:CHANNEL[:LABEL]]...  if unacknowledged after MINUTES, also notify CHANNEL
  rules delete <id>
  alerts [--firing]
  alerts ack <id> [--note "replacing the disk"]   stop repeat notifications (getting worse still notifies)
  alerts unack <id>

Bulk operations (pick devices with --device ID... | --label K=V... | --channel C | --group ID | --all;
without --yes they only preview what would happen):
  bulk reboot|restart-agent|wake|lock|netcheck <devices> [--yes]
  bulk os-update <devices> [--severity high] [--package NAME]... [--yes]   install security updates
  bulk exec <devices> [--yes] -- <command> [args...]
  bulk label K=V... <devices> [--yes]        add or change labels
  bulk unlabel KEY... <devices> [--yes]
  bulk set-channel C <devices> [--yes]
  bulk lifecycle active|spare|repair|retired <devices> [--note N] [--yes]
  bulk list                                  recent bulk operations
  bulk get <id>                              per-device progress

Certificates on devices (the agent's managed_certs; keys never leave the devices):
  certs list [--expiring 30] [--waiting] [--label K=V]...
  certs renew --device ID|--label K=V|--all [--target mosquitto] [--key-type rsa-2048]
              [--cn '{{.Name}}.acme.example'] [--dns NAME]... [--ip IP]...
                                             new key and CSR on each device (default: same names as now)
  certs csrs [--label K=V] [-o csrs.zip]     the CSRs waiting to be signed, with a manifest
  certs email --to ADDR [--to ADDR]... --all|--label K=V [--note N]
  certs upload FILE...                       signed certificates (any order, chains welcome): matched,
                                             checked and installed, with rollback if the service fails
  certs cancel <device-id> <service>
  certs policies list
  certs policies create [--client K=V] [--label K=V]... [--target T]... [--days 30] [--key-type T]
                        [--to ADDR]... [--remind-days 7] [--note N] [--name N]
                                             renew automatically: CSRs requested before expiry, emailed, reminded
  certs policies enable|disable|run|delete <id>

Customer reports:
  report [--label K=V]... [--period last-month|this-month|last-week|this-week|last-7d|last-30d]
         [--from 2026-10-01 --to 2026-10-31] [--tz Asia/Singapore] [--format csv|html -o FILE]
                                             availability, alerts, updates, replacements, maintenance
  report schedules list
  report schedules create --period monthly|weekly --to ADDR [--to ADDR]... [--client K=V]... [--tz TZ] [--name N]
                                             emailed through the server's SMTP relay
  report schedules send|delete <id>

Planned servicing (work people do on devices; PLAN is a plan's ID or name):
  service due [--all | --overdue] [--plan PLAN] [--limit N]
                                             what is due, soonest first, and warranties ending
  service plans                              list service plans
  service plan-create --name N --every 6months [--check ITEM]... [--instructions T] [--first-due DATE]
          [--remind-days 14] [--tz ZONE] [--label K=V|--group ID|--channel C|--device ID]... [--client K=V]
  service plan-enable|plan-disable|plan-delete PLAN
  service done <device-id>... --plan PLAN [--all-ok] [--problem "ITEM: what"]... [--skip ITEM]...
          [--date DATE] [--by NAME] [--note N]
                                             record that a plan's service was done
  service done <device-id>... --title "replaced the power supply" [--date DATE] [--by NAME] [--note N]
                                             record one-off work
  service postpone <device-id>... --plan PLAN --until DATE --reason WHY
  service history <device-id>                what is due and what was done
  service record-delete <record-id>          remove a record entered by mistake

Maintenance (alerts held and updates paused for the covered devices):
  import FILE.csv [--dry-run] [--client K=V]   update enrolled devices and pre-register serials from a CSV
                                             (columns: serial or device, name, channel, labels, label:KEY,
                                             asset_tag, location, contact, notes; "-" reads stdin)
  registrations list | registrations delete SERIAL
  schedules list | schedules run|pause|resume|delete ID
  webhooks list | webhooks create --name N --url URL [--types device.*,alert.*] [--secret S]
  webhooks test|enable|disable|rotate-secret|delete ID
  webhooks deliveries ID [DELIVERY] [--status pending|delivered|dead] [--limit 50]
                                             a webhook's outbox: waiting, retrying, delivered or given up on
  webhooks retry ID [DELIVERY]               send one delivery, or all given up on, again now
  openapi                                    print the API's OpenAPI document (JSON)
  plan -f FILE [--prune] [--detailed-exitcode]   compare a configuration file (alert rules, channels, groups,
                                             profiles, monitors, ...) with the server; exit 2 on differences
  apply -f FILE [--prune]                    make the server match the file (--prune: also delete what it leaves out)
  export [--only alert_rules,channels,...]   write the server's configuration as a file plan and apply accept
  sites list | sites add NAME [NOTE] | sites token|delete ID | sites import ID FILE   (on a central server)
  caches list | caches remove ID             site caches: agents keeping release files for the devices near them
  caches add NAME --device ID --url http://ADDRESS:8089 --serve KEY=VALUE [--serve ...]
  site status | site export [-o FILE]        (on a site server: its reports to the central one)
  schedules create --name N --at HH:MM [--op reboot|restart-agent|lock|wake|netcheck|os-update|exec]
                   [--label K=V]... [--channel C] [--group ID] [--severity high]
                   [--all] [--days mon,tue] [--tz Asia/Singapore] [--hold MINUTES] [--command "..."] [--paused]
  maintenance list [--all]
  maintenance start --device ID|--label K=V|--channel C|--group ID --for 2h [--note N] [--name N]
                    [--alerts-only|--updates-only] [--client K=V]...
  maintenance schedule ... --start "2026-12-01 01:00" --end "2026-12-01 05:00" [--tz Europe/Berlin]
  maintenance schedule ... --windows 02:00-04:00 [--days sun] [--tz Asia/Singapore] [--end ...]
                                             recurring: active only inside the windows
  maintenance end <id>                       end now (or cancel a scheduled one)
  maintenance delete <id>
  history <device-id> [--range 24h|7d|30d|90d] [--check NAME] [--csv]
  backup [-o FILE]                           download a full server backup (database, keys, artifacts)
  backup status | backup run                 automatic backups: how they're doing, or make one now
  attention [--strict]                       what needs someone now, most urgent first, with the next step;
                                             exits non-zero if anything is critical (--strict: if anything is listed)
  forecasts [--device ID]                    predicted to fail at the current rate: disk full, out of memory,
                                             storage worn out, too hot; soonest first
  incidents [--ack KEY [--note TEXT]]        firing alerts grouped by cause (a site outage with its devices,
                                             one problem on many devices); --ack acknowledges a whole incident
  incidents KEY|ALERT-ID [--note TEXT [--share]]
                                             one incident: devices, what they share, what changed before,
                                             notes; --note adds one (--share: the customer sees it too)
  doctor [--strict] [--quiet]                the setup check (admin): backups, TLS, admin token, alert rules,
                                             2FA, old agents; exits non-zero on problems (--strict: on warnings too)
  offboard plan --label K=V [--retire]       what offboarding a customer removes (admin)
  offboard export --label K=V [-o FILE]      everything about the customer, as a zip
  offboard run --label K=V --confirm K=V [--retire]
                                             remove the customer's devices (or --retire them), accounts
                                             and settings
  history checks                             check names with history, and how many devices have each
  history compare --check NAME [--range 7d] [--label K=V]... [--channel C] [--csv]

Configuration profiles:
  config list                                profiles and how many devices applied each
  config get <id|name>
  config history <id|name>                   every saved version, who saved it and what changed
  config diff <id|name> [VERSION [AGAINST]]  what a version changed (default: the latest)
  config restore <id|name> <VERSION>         make an earlier version current again (a deleted
                                             profile too, by its ID)
  config drift [--state drifted,failed,pending,removing] [--group ID] [--label K=V]... [--profile P] [--csv]
                                             devices whose configuration doesn't match their profiles
  config apply -f profile.json [--try DEVICES [--for 15m]] [--dry-run]
                                             create or update by name (one profile or a list;
                                             files may use "content_file": "./app.conf");
                                             --try: on that many devices first, then everyone
                                             if they stay well; --dry-run says which devices
                                             would change, and how
  config go-on|go-back <id|name>             end a trial: everyone gets it, or nobody keeps it
  config enable|disable|delete <id|name>

Users and access:
  whoami                                     who the token belongs to, role and scope
  users list
  users create --email E --role viewer|support|operator|admin [--name N] [--scope K=V]...
               [--password P | --sso-only]   password is read from stdin if omitted
  users set <id|email> [--role R] [--name N] [--scope K=V]... [--whole-fleet]
                       [--disable|--enable] [--reset-password]
                       [--reset-2fa]          turn off their authenticator (lost phone)
                       [--unlink-sso]         forget their single sign-on identity
                       [--grant ROLE[/PERM+PERM][:K=V,K=V]]...
                                              per-client roles, e.g. --grant operator:customer=acme
                                              --grant viewer (no labels: whole fleet)
                                              --grant operator/actions+logs (only those permissions)
  users delete <id|email>
  groups [list]                              directory group mappings
  groups map --group G --role R [--scope K=V]... [--only PERM+PERM]
                                             members get role R, limited to matching devices
                                             (no --scope: the whole fleet) and, with --only,
                                             to those permissions (see docs/users.md)
  groups unmap <id|group>
  scim tokens [list]                         SCIM tokens for directory sync
  scim tokens create --name N                prints the SCIM URL and token once
  scim tokens revoke <id>
  me password                                change your password (prompts on stdin)
  me tokens [list]
  me tokens create --name N                  prints the token once
  me tokens revoke <id>

Android:
  apps list
  apps set <package> --signer SHA256 [--signer ...] [--name N] [--license] [--license-ttl 1h]
  apps delete <package>
  devices revoke <id>                        stop issuing app licenses to a device
  devices reinstate <id>
  android qr --token et_... [--wifi-ssid S --wifi-password P] [--out qr.png]
`

type cli struct {
	server string
	token  string
	json   bool
	out    io.Writer
	errOut io.Writer // notes and warnings; os.Stderr if nil
}

func (c *cli) stderr() io.Writer {
	if c.errOut != nil {
		return c.errOut
	}
	return os.Stderr
}

func main() {
	c := &cli{out: os.Stdout}
	fs := flag.NewFlagSet("armadactl", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fs.StringVar(&c.server, "server", envOr("ARMADA_SERVER", "http://localhost:8080"), "")
	fs.StringVar(&c.token, "token", envOr("ARMADA_TOKEN", os.Getenv("ARMADA_ADMIN_TOKEN")), "")
	fs.BoolVar(&c.json, "json", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	c.server = strings.TrimRight(c.server, "/")
	if err := c.run(fs.Args()); errors.Is(err, errChanges) {
		os.Exit(2) // plan --detailed-exitcode: the plan has changes
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (c *cli) run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return nil
	}
	noun, rest := args[0], args[1:]
	verb := ""
	if len(rest) > 0 {
		verb, rest = rest[0], rest[1:]
	}
	switch noun {
	case "status":
		return c.status()
	case "events":
		return c.events(append([]string{verb}, rest...))
	case "doctor":
		return c.doctor(append([]string{verb}, rest...))
	case "attention":
		return c.attention(append([]string{verb}, rest...))
	case "plan", "apply":
		return c.declare(noun, declArgs(verb, rest))
	case "export":
		return c.export(declArgs(verb, rest))
	case "forecasts", "forecast":
		if verb == "" {
			return c.forecasts(rest)
		}
		return c.forecasts(append([]string{verb}, rest...))
	case "incidents", "incident":
		return c.incidents(append([]string{verb}, rest...))
	case "installer":
		return c.installer(append([]string{verb}, rest...))
	case "audit":
		return c.audit(verb, rest)
	case "offboard":
		return c.offboard(verb, rest)
	case "devices", "device":
		return c.devices(verb, rest)
	case "tokens", "token":
		return c.tokens(verb, rest)
	case "releases", "release":
		return c.releases(verb, rest)
	case "apps", "app":
		return c.apps(verb, rest)
	case "monitors", "monitor":
		return c.monitors(verb, rest)
	case "device-groups", "device-group":
		return c.deviceGroups(verb, rest)
	case "self-healing", "heal":
		return c.selfHealing(verb, rest)
	case "channels", "channel":
		return c.channels(verb, rest)
	case "rules", "rule":
		return c.rules(verb, rest)
	case "notifications", "notification", "deliveries":
		return c.notifications(verb, rest)
	case "freezes", "freeze":
		return c.freezes(verb, rest)
	case "alerts", "alert":
		if verb == "ack" || verb == "unack" {
			return c.ackAlert(verb, rest)
		}
		return c.alerts(append([]string{verb}, rest...))
	case "service", "servicing":
		return c.service(verb, rest)
	case "maintenance", "maint":
		return c.maintenance(verb, rest)
	case "schedules", "schedule", "scheduled":
		return c.schedules(verb, rest)
	case "caches", "cache":
		return c.caches(verb, rest)
	case "sites":
		return c.sites(verb, rest)
	case "trust":
		return c.trust(verb, rest)
	case "bundle", "bundles":
		return c.bundle(verb, rest)
	case "site":
		return c.site(verb, rest)
	case "webhooks", "webhook", "hooks":
		return c.webhooks(verb, rest)
	case "openapi":
		return c.download("/api/v1/openapi.json", c.out)
	case "registrations", "registration", "import":
		if noun == "import" { // armadactl import FILE
			return c.registrations("import", append([]string{verb}, rest...))
		}
		return c.registrations(verb, rest)
	case "bulk":
		return c.bulk(verb, rest)
	case "report", "reports":
		return c.report(verb, rest)
	case "certs", "cert", "certificates":
		return c.certs(verb, rest)
	case "history":
		return c.history(verb, rest)
	case "backup":
		switch verb {
		case "status", "run":
			var st api.BackupStatus
			method, path := "GET", "/api/v1/backup/status"
			if verb == "run" {
				method, path = "POST", "/api/v1/backup/run"
			}
			if err := c.do(method, path, nil, &st); err != nil {
				return err
			}
			if c.json {
				return c.printJSON(st)
			}
			if !st.Enabled {
				fmt.Fprintln(c.out, "automatic backups: off")
			} else {
				fmt.Fprintf(c.out, "automatic backups: every %s, keeping %d, to %s\n", st.Every, st.Keep, strings.Join(st.Destination, " and "))
				if st.LastOKAt != nil {
					fmt.Fprintf(c.out, "last good backup:  %s  %s (%s)\n", st.LastOKAt.Local().Format("2006-01-02 15:04"), st.LastFile, bytesH(uint64(st.LastSize)))
				}
				if st.LastError != "" {
					fmt.Fprintf(c.out, "last attempt failed: %s\n", st.LastError)
				}
			}
			if st.Warning != "" {
				return errors.New(st.Warning)
			}
			return nil
		}
		return c.backup(append([]string{verb}, rest...))
	case "android":
		return c.android(verb, rest)
	case "config", "profiles", "profile":
		return c.config(verb, rest)
	case "whoami":
		return c.whoami()
	case "scim":
		return c.scim(verb, rest)
	case "groups", "group":
		return c.groups(verb, rest)
	case "users", "user":
		return c.users(verb, rest)
	case "me":
		return c.meCmd(verb, rest)
	case "deployments", "deployment", "deploy":
		return c.deployments(verb, rest)
	case "tunnel", "tunnels":
		return c.tunnels(verb, rest)
	case "vulns", "vulnerabilities":
		return c.vulns(verb, rest)
	case "help", "-h", "--help":
		fmt.Fprint(os.Stderr, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q (run armadactl help)", noun)
}

// ---- flag helpers ----

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func labelsOf(m multiFlag) (map[string]string, error) {
	out := map[string]string{}
	for _, kv := range m {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("label %q must be KEY=VALUE", kv)
		}
		out[k] = v
	}
	return out, nil
}

// parse parses flags that may appear before or after positional arguments.
// Everything after "--" is positional.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func need(pos []string, n int, what string) error {
	if len(pos) < n {
		return fmt.Errorf("missing %s", what)
	}
	return nil
}

// ---- HTTP ----

func (c *cli) do(method, path string, in, out any) error {
	return c.doBased(method, path, "", in, out)
}

// doBased is do for an edit based on the object as it was at updatedAt: the
// server refuses it if the object has changed since.
func (c *cli) doBased(method, path, updatedAt string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.server+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if updatedAt != "" {
		req.Header.Set("Armada-Updated-At", updatedAt)
	}
	return c.send(req, out)
}

// download streams a response body (CSV, HTML, ...) to w.
func (c *cli) download(path string, w io.Writer) error {
	req, err := http.NewRequest("GET", c.server+path, nil)
	if err != nil {
		return err
	}
	return c.send(req, w)
}

func (c *cli) send(req *http.Request, out any) error {
	if c.token == "" {
		return errors.New("no admin token: set ARMADA_ADMIN_TOKEN or pass --token")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var er api.ErrorResponse
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(b, &er) == nil && er.Error != "" {
			return fmt.Errorf("%s (HTTP %d)", er.Error, resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	if w, ok := out.(io.Writer); ok {
		_, err := io.Copy(w, resp.Body)
		return err
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *cli) printJSON(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (c *cli) table(header string, rows [][]string) {
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, header)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func fmtLabels(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func fmtPackages(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	return strings.ReplaceAll(fmtLabels(m), "=", "@")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---- commands ----

func (c *cli) status() error {
	var s api.FleetSummary
	if err := c.do("GET", "/api/v1/summary", nil, &s); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(s)
	}
	fmt.Fprintf(c.out, "Devices:      %d (%d online, %d offline", s.Devices, s.Online, s.Offline)
	if s.Unknown > 0 {
		fmt.Fprintf(c.out, ", %d not heard from since the server was away", s.Unknown)
	}
	if s.Spare > 0 || s.InRepair > 0 {
		fmt.Fprintf(c.out, "; %d spare, %d in repair", s.Spare, s.InRepair)
	}
	if s.Retired > 0 {
		fmt.Fprintf(c.out, "; %d retired", s.Retired)
	}
	fmt.Fprintln(c.out, ")")
	fmt.Fprintf(c.out, "Releases:     %d\n", s.Releases)
	fmt.Fprintf(c.out, "Deployments:  %d active\n", s.ActiveDeployments)
	pkgs := make([]string, 0, len(s.PackageVersions))
	for p := range s.PackageVersions {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	for _, p := range pkgs {
		var parts []string
		for v, n := range s.PackageVersions[p] {
			parts = append(parts, fmt.Sprintf("%s ×%d", v, n))
		}
		sort.Strings(parts)
		fmt.Fprintf(c.out, "  %-20s %s\n", p, strings.Join(parts, ", "))
	}
	return nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i] + " …"
	}
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}

func bytesH(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func (c *cli) simpleDelete(kind, path string, args []string) error {
	if err := need(args, 1, kind+" id"); err != nil {
		return err
	}
	if err := c.do("DELETE", path+url.PathEscape(args[0]), nil, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "deleted", args[0])
	return nil
}

func ptr(s string) *string { return &s }

// httpClient never follows a redirect from HTTPS to plain HTTP, which
// would send the token in the clear (Go keeps the Authorization header on a
// redirect to the same host, whatever the scheme).
var httpClient = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect from %s to %s: it gives up TLS", via[0].URL.Host, req.URL.Redacted())
	}
	return nil
}}
