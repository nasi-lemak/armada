// Command armadactl is the command-line client for the Armada admin API.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
  devices action <id> lock                   Android: lock the screen
  devices action <id> wipe confirm=<id>      Android: factory reset (lost or stolen devices)
  devices delete <id>                        remove the device and its history (retire keeps them)
  devices lifecycle <id> active|spare|repair [--note N]
                                             spare: in stock, gets updates, no alerts; repair: out of service
  devices retire <id> --yes [--note N]       decommission for good: key destroyed, licenses revoked, history kept
  devices replace <id> --with <new-id> [--old-state repair|spare|retired] [--note N]
                                             RMA: the replacement takes over name, channel and labels
  devices clear-identity <id> --reason R [--keep-key]
                                             admin: clear an "identity in question" alert (a copied device key);
                                             gives the device a new key unless --keep-key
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
               [--offline-minutes 10] [--for-minutes 10 (config)] [--repeat-minutes 0] [--label K=V]... [--no-resolved]
               [--client K=V]...             a client's rule: only their devices, only their channels
               [--escalate MINUTES:CHANNEL[:LABEL]]...  if unacknowledged after MINUTES, also notify CHANNEL
  rules delete <id>
  alerts [--firing]
  alerts ack <id> [--note "replacing the disk"]   stop repeat notifications (getting worse still notifies)
  alerts unack <id>

Bulk operations (pick devices with --device ID... | --label K=V... | --channel C | --group ID | --all;
without --yes they only preview what would happen):
  bulk reboot|restart-agent|wake|lock|netcheck <devices> [--yes]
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
  sites list | sites add NAME [NOTE] | sites token|delete ID | sites import ID FILE   (on a central server)
  site status | site export [-o FILE]        (on a site server: its reports to the central one)
  schedules create --name N --at HH:MM [--op reboot|restart-agent|lock|wake|exec] [--label K=V]... [--channel C] [--group ID]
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
  incidents [--ack KEY [--note TEXT]]        firing alerts grouped by cause (a site outage with its devices,
                                             one problem on many devices); --ack acknowledges a whole incident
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
  config apply -f profile.json               create or update by name (one profile or a list;
                                             files may use "content_file": "./app.conf")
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
	if err := c.run(fs.Args()); err != nil {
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
	case "maintenance", "maint":
		return c.maintenance(verb, rest)
	case "schedules", "schedule", "scheduled":
		return c.schedules(verb, rest)
	case "sites":
		return c.sites(verb, rest)
	case "trust":
		return c.trust(verb, rest)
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

func (c *cli) devices(verb string, args []string) error {
	switch verb {
	case "timeline":
		fs := flag.NewFlagSet("devices timeline", flag.ContinueOnError)
		kinds := fs.String("kinds", "", "")
		limit := fs.Int("limit", 50, "")
		rest, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(rest) != 1 {
			return errors.New("usage: devices timeline <id> [--kinds alert,update,action,lifecycle,cert,health,config,maintenance,other] [--limit N]")
		}
		q := url.Values{"limit": {strconv.Itoa(*limit)}}
		if *kinds != "" {
			q.Set("kinds", *kinds)
		}
		var tl api.Timeline
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(rest[0])+"/timeline?"+q.Encode(), nil, &tl); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(tl)
		}
		for _, e := range tl.Entries {
			extra := ""
			switch {
			case e.Ongoing:
				extra = " (ongoing)"
			case e.End != nil && e.End.After(e.Time):
				extra = " (" + e.End.Sub(e.Time).Round(time.Second).String() + ")"
			}
			fmt.Fprintf(c.out, "%s  %-11s %s%s\n", e.Time.Local().Format("2006-01-02 15:04"), e.Kind, e.Title, extra)
			if e.Detail != "" {
				fmt.Fprintf(c.out, "%29s%s\n", "", e.Detail)
			}
		}
		if tl.Next != "" {
			fmt.Fprintf(c.out, "(more: raise --limit)\n")
		}
		return nil
	case "", "list", "ls":
		fs := flag.NewFlagSet("devices list", flag.ContinueOnError)
		asCSV := fs.Bool("csv", false, "")
		channel := fs.String("channel", "", "")
		status := fs.String("status", "", "")
		group := fs.String("group", "", "")
		lifecycle := fs.String("lifecycle", "", "")
		var labels multiFlag
		fs.Var(&labels, "label", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		q := url.Values{}
		if *lifecycle != "" {
			q.Set("lifecycle", *lifecycle)
		}
		if *group != "" {
			q.Set("group", *group)
		}
		if *channel != "" {
			q.Set("channel", *channel)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		for _, l := range labels {
			q.Add("label", l)
		}
		var devs []api.Device
		if err := c.do("GET", "/api/v1/devices?"+q.Encode(), nil, &devs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(devs)
		}
		if *asCSV {
			return writeDevicesCSV(c.out, devs)
		}
		var rows [][]string
		for _, d := range devs {
			platform := d.Info.OS + "/" + d.Info.Arch
			if d.ParentID != "" {
				platform = "ble:" + d.Info.Model
			}
			health := d.Health
			if health == "" {
				health = "ok"
			}
			status := d.Status
			if d.Lifecycle != "" && d.Lifecycle != api.LifecycleActive {
				status = d.Lifecycle
			}
			rows = append(rows, []string{d.ID, d.Name, status, health, d.Channel, platform, fmtPackages(d.Packages), fmtLabels(d.Labels), ago(d.LastSeenAt)})
		}
		c.table("ID\tNAME\tSTATUS\tHEALTH\tCHANNEL\tPLATFORM\tPACKAGES\tLABELS\tLAST SEEN", rows)
		return nil
	case "get", "show":
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		var det struct {
			Device  api.Device          `json:"device"`
			Updates []*api.DeviceUpdate `json:"updates"`
			Actions []*api.Action       `json:"actions"`
		}
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(args[0]), nil, &det); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(det)
		}
		d := det.Device
		fmt.Fprintf(c.out, "ID:        %s\nName:      %s\nStatus:    %s (last seen %s)\nChannel:   %s\nLabels:    %s\nSerial:    %s\n",
			d.ID, d.Name, d.Status, ago(d.LastSeenAt), d.Channel, fmtLabels(d.Labels), dash(d.Info.Serial))
		if inv := d.Inventory; inv != nil {
			for _, kv := range [][2]string{{"Asset tag", inv.AssetTag}, {"Location", inv.Location}, {"Contact", inv.Contact}, {"Notes", inv.Notes}} {
				if kv[1] != "" {
					fmt.Fprintf(c.out, "%-10s %s\n", kv[0]+":", kv[1])
				}
			}
		}
		fmt.Fprintf(c.out, "Host:      %s (%s/%s, kernel %s)\nIPs:       %s\nPackages:  %s\n",
			d.Info.Hostname, d.Info.OS, d.Info.Arch, dash(d.Info.Kernel), dash(strings.Join(d.Info.IPs, ", ")), fmtPackages(d.Packages))
		if d.AgentStatus != "" {
			fmt.Fprintf(c.out, "Agent:     %s\n", d.AgentStatus)
		}
		if li := d.LifecycleInfo; d.Lifecycle != api.LifecycleActive || li != nil {
			fmt.Fprintf(c.out, "Lifecycle: %s", d.Lifecycle)
			if li != nil {
				fmt.Fprintf(c.out, " (%s by %s)", ago(li.ChangedAt), dash(li.ChangedBy))
				if li.Note != "" {
					fmt.Fprintf(c.out, ": %s", li.Note)
				}
				if li.Replaces != "" {
					fmt.Fprintf(c.out, "; replaces %s", li.Replaces)
				}
				if li.ReplacedBy != "" {
					fmt.Fprintf(c.out, "; replaced by %s", li.ReplacedBy)
				}
			}
			fmt.Fprintln(c.out)
		}
		m := d.Metrics
		fmt.Fprintf(c.out, "Uptime:    %s   Load: %.2f   Mem free: %s / %s   Disk free: %s / %s\n",
			time.Duration(m.UptimeSeconds)*time.Second, m.Load1, bytesH(m.MemAvailableBytes), bytesH(m.MemTotalBytes), bytesH(m.DiskFreeBytes), bytesH(m.DiskTotalBytes))
		if len(det.Updates) > 0 {
			fmt.Fprintln(c.out, "\nUpdates:")
			var rows [][]string
			for _, u := range det.Updates {
				rows = append(rows, []string{u.Package, dash(u.FromVersion) + " → " + u.Version, u.Status, ago(u.UpdatedAt), u.Message})
			}
			c.table("PACKAGE\tVERSION\tSTATUS\tUPDATED\tMESSAGE", rows)
		}
		if len(det.Actions) > 0 {
			fmt.Fprintln(c.out, "\nActions:")
			var rows [][]string
			for _, a := range det.Actions {
				rows = append(rows, []string{a.ID, a.Type + " " + strings.Join(a.Args, " "), a.Status, ago(a.UpdatedAt), firstLine(a.Output)})
			}
			c.table("ID\tACTION\tSTATUS\tUPDATED\tOUTPUT", rows)
		}
		return nil
	case "lifecycle", "retire":
		fs := flag.NewFlagSet("devices "+verb, flag.ContinueOnError)
		note := fs.String("note", "", "")
		yes := fs.Bool("yes", false, "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		state := api.LifecycleRetired
		if verb == "lifecycle" {
			if err := need(pos, 2, "state (active, spare or repair; use devices retire to retire)"); err != nil {
				return err
			}
			state = pos[1]
		}
		if state == api.LifecycleRetired && !*yes {
			return fmt.Errorf("retiring is final: the device's key is destroyed and its licenses revoked; add --yes to go ahead")
		}
		var d api.Device
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/lifecycle", api.LifecycleRequest{State: state, Note: *note}, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s is now %s\n", d.Name, d.Lifecycle)
		return nil
	case "replace":
		fs := flag.NewFlagSet("devices replace", flag.ContinueOnError)
		with := fs.String("with", "", "")
		oldState := fs.String("old-state", "", "")
		note := fs.String("note", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		if *with == "" {
			return fmt.Errorf("say which device replaces it: --with <device-id>")
		}
		var d api.Device
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/replace", api.ReplaceRequest{ReplacementID: *with, OldState: *oldState, Note: *note}, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s (%s) now replaces %s\n", d.Name, d.ID, pos[0])
		return nil
	case "clear-identity":
		fs := flag.NewFlagSet("devices clear-identity", flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		keepKey := fs.Bool("keep-key", false, "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" {
			return fmt.Errorf("say what you found: --reason <text> (kept in the activity log)")
		}
		rotate := !*keepKey
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/identity/clear", api.IdentityClearRequest{Reason: *reason, RotateKey: &rotate}, nil); err != nil {
			return err
		}
		if rotate {
			fmt.Fprintf(c.out, "cleared; %s gets a new key at its next check-in (the copy that doesn't get it is locked out)\n", pos[0])
		} else {
			fmt.Fprintf(c.out, "cleared; %s keeps its key\n", pos[0])
		}
		return nil
	case "transfer":
		fs := flag.NewFlagSet("devices transfer", flag.ContinueOnError)
		to := fs.String("customer", "", "")
		none := fs.Bool("no-customer", false, "")
		reason := fs.String("reason", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		if (*to == "") == !*none {
			return fmt.Errorf("say where the device goes: --customer <name>, or --no-customer to take it out of its customer")
		}
		if strings.TrimSpace(*reason) == "" {
			return fmt.Errorf("say why the device moves: --reason <text> (kept in the activity log)")
		}
		var res api.TransferResult
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/transfer", api.TransferRequest{Customer: *to, Reason: *reason}, &res); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(res)
		}
		where := "no longer belongs to a customer"
		if *to != "" {
			where = "now belongs to customer " + *to
		}
		name := pos[0]
		if res.Device != nil {
			name = res.Device.Name + " (" + res.Device.ID + ")"
		}
		fmt.Fprintf(c.out, "%s %s", name, where)
		if res.CancelledActions > 0 {
			fmt.Fprintf(c.out, " (%s cancelled)", plural(res.CancelledActions, "waiting action"))
		}
		fmt.Fprintln(c.out)
		return nil
	case "set", "label":
		fs := flag.NewFlagSet("devices set", flag.ContinueOnError)
		name := fs.String("name", "", "")
		channel := fs.String("channel", "", "")
		// Inventory fields: set any of them (an empty value clears it).
		inv := map[string]*string{}
		for _, f := range []string{"asset-tag", "location", "contact", "notes"} {
			inv[f] = fs.String(f, "\x00", "")
		}
		var labels, unlabels multiFlag
		fs.Var(&labels, "label", "")
		fs.Var(&unlabels, "unlabel", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		// "devices label <id> k=v k2-" shorthand.
		for _, p := range pos[1:] {
			if k, ok := strings.CutSuffix(p, "-"); ok && !strings.Contains(p, "=") {
				unlabels = append(unlabels, k)
			} else {
				labels = append(labels, p)
			}
		}
		set, err := labelsOf(labels)
		if err != nil {
			return err
		}
		body := map[string]any{"set_labels": set, "remove_labels": []string(unlabels)}
		if *name != "" {
			body["name"] = *name
		}
		if *channel != "" {
			body["channel"] = *channel
		}
		var d api.Device
		changed := false
		for _, v := range inv {
			changed = changed || *v != "\x00"
		}
		if changed { // inventory is replaced as a whole: start from what's recorded
			var cur struct{ Device api.Device }
			if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(pos[0]), nil, &cur); err != nil {
				return err
			}
			next := api.Inventory{}
			if cur.Device.Inventory != nil {
				next = *cur.Device.Inventory
			}
			for f, dst := range map[string]*string{"asset-tag": &next.AssetTag, "location": &next.Location, "contact": &next.Contact, "notes": &next.Notes} {
				if v := *inv[f]; v != "\x00" {
					*dst = v
				}
			}
			body["inventory"] = next
		}
		if err := c.do("PATCH", "/api/v1/devices/"+url.PathEscape(pos[0]), body, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s updated: name=%s channel=%s labels=%s\n", d.ID, d.Name, d.Channel, fmtLabels(d.Labels))
		return nil
	case "delete", "rm":
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/devices/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "deleted", args[0])
		return nil
	case "revoke", "reinstate":
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		var d api.Device
		if err := c.do("PATCH", "/api/v1/devices/"+url.PathEscape(args[0]), map[string]any{"license_revoked": verb == "revoke"}, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		if d.LicenseRevoked {
			fmt.Fprintf(c.out, "%s: licenses revoked; its apps stop working when their current license expires\n", d.ID)
		} else {
			fmt.Fprintf(c.out, "%s: licenses reinstated\n", d.ID)
		}
		return nil
	case "action", "run":
		if err := need(args, 2, "device id and action type"); err != nil {
			return err
		}
		req := api.CreateActionRequest{Type: args[1]}
		if len(args) > 2 {
			req.Args = args[2:]
			if req.Args[0] == "--" {
				req.Args = req.Args[1:]
			}
		}
		var a api.Action
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(args[0])+"/actions", req, &a); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(a)
		}
		fmt.Fprintf(c.out, "queued %s (%s); a connected device runs it within seconds, others at their next check-in\n", a.ID, a.Type)
		return nil
	case "netcheck":
		// Queue a network check and wait for its report.
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		id := url.PathEscape(args[0])
		var a api.Action
		if err := c.do("POST", "/api/v1/devices/"+id+"/actions", api.CreateActionRequest{Type: api.ActionNetCheck}, &a); err != nil {
			return err
		}
		c.do("POST", "/api/v1/devices/"+id+"/wake", nil, nil)
		fmt.Fprintln(os.Stderr, "waiting for the device to run the network check…")
		for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
			var acts []api.Action
			if err := c.do("GET", "/api/v1/devices/"+id+"/actions", nil, &acts); err != nil {
				return err
			}
			for _, x := range acts {
				if x.ID != a.ID {
					continue
				}
				switch x.Status {
				case api.ActionSucceeded:
					fmt.Fprint(c.out, x.Output)
					return nil
				case api.ActionFailed, api.ActionRejected, api.ActionExpired, api.ActionUnknown:
					fmt.Fprint(c.out, x.Output)
					return errors.New("network check: " + x.Status)
				}
			}
		}
		return fmt.Errorf("no result yet: the device runs %s at its next check-in; see devices get %s", a.ID, args[0])
	case "logs", "log":
		return c.deviceLogs(args)
	case "bundle", "support-bundle":
		fs := flag.NewFlagSet("devices bundle", flag.ContinueOnError)
		out := fs.String("o", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		name := *out
		if name == "" {
			name = "armada-" + pos[0] + "-" + time.Now().Format("20060102-1504") + ".zip"
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := c.download("/api/v1/devices/"+url.PathEscape(pos[0])+"/support-bundle", f); err != nil {
			f.Close()
			os.Remove(name)
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "saved "+name+" (it may hold log lines from the device: share it like its logs)")
		return nil
	case "wake":
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		var wr api.WakeResponse
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(args[0])+"/wake", nil, &wr); err != nil {
			return err
		}
		if wr.Connected {
			fmt.Fprintln(c.out, "device is checking in now")
		} else {
			fmt.Fprintln(c.out, "device has no live connection; it checks in at its next heartbeat")
		}
		return nil
	case "rotate-key":
		if err := need(args, 1, "device id"); err != nil {
			return err
		}
		var kr api.KeyRotation
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(args[0])+"/rotate-key", nil, &kr); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "the device gets a new key at its next check-in; its old key stops working once it uses the new one")
		return nil
	}
	return fmt.Errorf("unknown devices command %q", verb)
}

func (c *cli) tokens(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var ts []api.EnrollmentToken
		if err := c.do("GET", "/api/v1/tokens", nil, &ts); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ts)
		}
		var rows [][]string
		for _, t := range ts {
			uses := strconv.Itoa(t.Uses)
			if t.MaxUses > 0 {
				uses += "/" + strconv.Itoa(t.MaxUses)
			}
			state := "active"
			switch {
			case t.Revoked:
				state = "revoked"
			case t.ExpiresAt != nil && time.Now().After(*t.ExpiresAt):
				state = "expired"
			case t.MaxUses > 0 && t.Uses >= t.MaxUses:
				state = "used up"
			}
			exp := "never"
			if t.ExpiresAt != nil {
				exp = t.ExpiresAt.Local().Format("2006-01-02 15:04")
			}
			rows = append(rows, []string{t.ID, state, t.Lifecycle, t.Channel, fmtLabels(t.Labels), uses, exp, dash(t.Description)})
		}
		c.table("ID\tSTATE\tENROLLS AS\tCHANNEL\tLABELS\tUSES\tEXPIRES\tDESCRIPTION", rows)
		return nil
	case "create", "new":
		fs := flag.NewFlagSet("tokens create", flag.ContinueOnError)
		req := api.CreateTokenRequest{}
		fs.StringVar(&req.Channel, "channel", "stable", "")
		fs.StringVar(&req.Description, "description", "", "")
		fs.IntVar(&req.MaxUses, "max-uses", 0, "")
		ttl := fs.Duration("ttl", 0, "")
		spare := fs.Bool("spare", false, "")
		var labels multiFlag
		fs.Var(&labels, "label", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var err error
		if req.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		if *spare {
			req.Lifecycle = api.LifecycleSpare
		}
		req.TTLSeconds = int64(ttl.Seconds())
		var t api.EnrollmentToken
		if err := c.do("POST", "/api/v1/tokens", req, &t); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(t)
		}
		as := ""
		if t.Lifecycle == api.LifecycleSpare {
			as = "; devices join as spares"
		}
		fmt.Fprintf(c.out, "Enrollment token %s created (channel %s%s). Save it now; it is not shown again:\n\n  %s\n\n", t.ID, t.Channel, as, t.Token)
		fmt.Fprintf(c.out, "Enroll a device:\n  armada-agent --server %s --token %s\n", c.server, t.Token)
		return nil
	case "revoke", "delete", "rm":
		if err := need(args, 1, "token id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/tokens/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "revoked", args[0])
		return nil
	}
	return fmt.Errorf("unknown tokens command %q", verb)
}

func (c *cli) releases(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		fs := flag.NewFlagSet("releases list", flag.ContinueOnError)
		pkg := fs.String("package", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var rels []api.Release
		if err := c.do("GET", "/api/v1/releases?package="+url.QueryEscape(*pkg), nil, &rels); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rels)
		}
		var rows [][]string
		for _, r := range rels {
			plat := dash(r.OS) + "/" + dash(r.Arch)
			if r.OS == "" && r.Arch == "" {
				plat = "any"
			}
			rows = append(rows, []string{r.ID, r.Package, r.Version, r.Channel, plat, bytesH(uint64(r.Size)), r.SHA256[:12], ago(r.CreatedAt)})
		}
		c.table("ID\tPACKAGE\tVERSION\tCHANNEL\tPLATFORM\tSIZE\tSHA256\tCREATED", rows)
		return nil
	case "upload", "create", "push":
		fs := flag.NewFlagSet("releases upload", flag.ContinueOnError)
		fields := map[string]*string{}
		for _, f := range []string{"package", "version", "channel", "os", "arch", "notes", "version-code", "security-version"} {
			fields[f] = fs.String(f, "", "")
		}
		autoDeploy := fs.Bool("auto-deploy", false, "")
		signingKey := fs.String("signing-key", "", "")
		manifestFile := fs.String("manifest", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "artifact file"); err != nil {
			return err
		}
		if *fields["package"] == "" || *fields["version"] == "" {
			return errors.New("--package and --version are required")
		}
		if err := addManifest(fields, *signingKey, *manifestFile, pos[0]); err != nil {
			return err
		}
		return c.upload(fields, *autoDeploy, pos[0])
	case "upload-agents":
		fs := flag.NewFlagSet("releases upload-agents", flag.ContinueOnError)
		channel := fs.String("channel", "", "")
		securityVersion := fs.String("security-version", "", "")
		signingKey := fs.String("signing-key", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "directory with armada-agent builds (from make agents or tools/release)"); err != nil {
			return err
		}
		builds, err := agentBuilds(pos[0])
		if err != nil {
			return err
		}
		for _, b := range builds {
			fields := map[string]*string{"package": ptr(api.AgentPackage), "version": &b.version, "channel": channel, "os": &b.os, "arch": &b.arch,
				"notes": ptr(""), "version-code": ptr(""), "security-version": securityVersion}
			if err := addManifest(fields, *signingKey, "", b.path); err != nil {
				return fmt.Errorf("%s: %w", b.path, err)
			}
			fmt.Fprintf(c.out, "%s %s/%s: ", b.version, b.os, b.arch)
			if err := c.upload(fields, false, b.path); err != nil {
				return fmt.Errorf("%s: %w", b.path, err)
			}
		}
		return nil
	case "delete", "rm":
		if err := need(args, 1, "release id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/releases/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "deleted", args[0])
		return nil
	}
	return fmt.Errorf("unknown releases command %q", verb)
}

func (c *cli) upload(fields map[string]*string, autoDeploy bool, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		err := func() error {
			keys := []string{"package", "version", "channel", "os", "arch", "notes", "version-code", "security-version", "manifest"}
			for _, k := range keys {
				if v := fields[k]; v != nil && *v != "" {
					if err := mw.WriteField(strings.ReplaceAll(k, "-", "_"), *v); err != nil {
						return err
					}
				}
			}
			if err := mw.WriteField("auto_deploy", strconv.FormatBool(autoDeploy)); err != nil {
				return err
			}
			part, err := mw.CreateFormFile("file", filepath.Base(path))
			if err != nil {
				return err
			}
			if _, err := io.Copy(part, f); err != nil {
				return err
			}
			return mw.Close()
		}()
		pw.CloseWithError(err)
	}()
	req, err := http.NewRequest("POST", c.server+"/api/v1/releases", pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	var res struct {
		Release    api.Release     `json:"release"`
		Deployment *api.Deployment `json:"deployment"`
	}
	if err := c.send(req, &res); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(res)
	}
	signed := ""
	if res.Release.SignedBy != "" {
		signed = ", manifest signed by " + res.Release.SignedBy
	}
	fmt.Fprintf(c.out, "release %s: %s %s (%s, sha256 %s%s)\n", res.Release.ID, res.Release.Package, res.Release.Version, bytesH(uint64(res.Release.Size)), res.Release.SHA256, signed)
	if res.Deployment != nil {
		fmt.Fprintf(c.out, "auto-deploy started: %s (stages %v)\n", res.Deployment.ID, res.Deployment.Strategy.Stages)
	}
	return nil
}

// addManifest puts a signed manifest in the upload: signed here with a
// delegated key (--signing-key), or read from a file (--manifest, made by
// armadactl trust sign).
func addManifest(fields map[string]*string, signingKey, manifestFile, path string) error {
	switch {
	case signingKey != "" && manifestFile != "":
		return errors.New("use --signing-key or --manifest, not both")
	case signingKey != "":
		m, err := signManifest(signingKey, fields, path)
		if err != nil {
			return err
		}
		fields["manifest"] = &m
	case manifestFile != "":
		b, err := os.ReadFile(manifestFile)
		if err != nil {
			return err
		}
		m := strings.TrimSpace(string(b))
		fields["manifest"] = &m
	}
	return nil
}

// previewDeployment prints what a deployment would do, without creating it.
func (c *cli) previewDeployment(req api.CreateDeploymentRequest) error {
	var p api.DeploymentPreview
	if err := c.do("POST", "/api/v1/deployments/preview", req, &p); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(p)
	}
	fmt.Fprintf(c.out, "%s %s: %d devices match; %d would update, %d later, %d skipped; the first stage (%d%%) reaches about %d\n",
		p.Package, p.Version, p.Matched, p.Update, p.Later, p.Skip, p.FirstStagePercent, p.FirstStage)
	for _, n := range p.Notes {
		fmt.Fprintln(c.out, "note: "+n)
	}
	if len(p.Devices) > 0 {
		tw := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "\nDEVICE\tID\tINSTALLED\tOUTCOME\tWHY")
		for _, d := range p.Devices {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.ID, dash(d.Installed), d.Outcome, d.Reason)
		}
		tw.Flush()
	}
	fmt.Fprintln(c.out, "\n(dry run: nothing was created)")
	return nil
}

func (c *cli) deployments(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		fs := flag.NewFlagSet("deployments list", flag.ContinueOnError)
		status := fs.String("status", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var deps []api.Deployment
		if err := c.do("GET", "/api/v1/deployments?status="+url.QueryEscape(*status), nil, &deps); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(deps)
		}
		var rows [][]string
		for _, d := range deps {
			s := d.Stats
			rows = append(rows, []string{d.ID, d.Name, d.Package + "@" + d.Version, d.Status, fmt.Sprintf("%d%% (%d/%d)", d.CurrentPercent(), d.StageIndex+1, len(d.Strategy.Stages)),
				fmt.Sprintf("%d ok, %d failed, %d in progress", s.Succeeded, s.Failed+s.RolledBack, s.Pending+s.InProgress), ago(d.CreatedAt)})
		}
		c.table("ID\tNAME\tRELEASE\tSTATUS\tSTAGE\tPROGRESS\tCREATED", rows)
		return nil
	case "get", "show":
		if err := need(args, 1, "deployment id"); err != nil {
			return err
		}
		var det struct {
			Deployment  api.Deployment      `json:"deployment"`
			Updates     []*api.DeviceUpdate `json:"updates"`
			Targeted    int                 `json:"targeted"`
			Eligible    int                 `json:"eligible"`
			Progression *api.Progression    `json:"progression"`
			Failures    []api.FailureGroup  `json:"failures"`
		}
		if err := c.do("GET", "/api/v1/deployments/"+url.PathEscape(args[0]), nil, &det); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(det)
		}
		d := det.Deployment
		fmt.Fprintf(c.out, "ID:        %s\nName:      %s\nRelease:   %s %s (%s)\nStatus:    %s %s\n", d.ID, d.Name, d.Package, d.Version, d.ReleaseID, d.Status, d.StatusReason)
		fmt.Fprintf(c.out, "Stage:     %d%% (stage %d of %v, started %s)\n", d.CurrentPercent(), d.StageIndex+1, d.Strategy.Stages, ago(d.StageStartedAt))
		fmt.Fprintf(c.out, "Targets:   %d devices, %d eligible at this stage\n", det.Targeted, det.Eligible)
		s := d.Stats
		fmt.Fprintf(c.out, "Progress:  %d succeeded, %d failed, %d rolled back, %d in progress, %d offered (failure rate %.1f%%)\n",
			s.Succeeded, s.Failed, s.RolledBack, s.InProgress, s.Pending, s.FailureRate*100)
		if p := det.Progression; p != nil {
			k := p.Cohort
			fmt.Fprintf(c.out, "Stage devices: %d (%d verified, %d observing, %d installing, %d rebooting, %d offered, %d waiting, %d offline, %d failed, %d rolled back, %d unknown, %d already on it, %d can't take it)\n",
				k.Size, k.Verified, k.Observing, k.Downloading+k.Installing, k.AwaitingReboot, k.Pending, k.Waiting, k.Offline, k.Failed, k.RolledBack, k.Unknown, k.AlreadyCurrent, k.Excluded)
			if !p.Final {
				fmt.Fprintf(c.out, "Gates to go past %d%%:\n", p.Percent)
				for _, g := range p.Gates {
					mark := "ok  "
					if !g.OK {
						mark = "NOT "
					}
					fmt.Fprintf(c.out, "  %s %-11s %s\n", mark, g.Gate, g.Detail)
				}
			}
		}
		if len(det.Failures) > 0 {
			fmt.Fprintln(c.out, "\nWhy devices failed:")
			for _, g := range det.Failures {
				fmt.Fprintf(c.out, "  %s: %s\n", plural(g.Count, "device"), g.Example)
				parts := []string{"from " + spread(g.FromVersions, "unknown version"), spread(g.Platforms, "?")}
				if g.Customers != nil {
					parts = append(parts, "customers "+spread(g.Customers, "(none)"))
				}
				fmt.Fprintf(c.out, "    %s\n    e.g. %s\n", strings.Join(parts, " · "), strings.Join(g.Devices[:min(3, len(g.Devices))], ", "))
			}
		}
		if len(det.Updates) > 0 {
			fmt.Fprintln(c.out)
			var rows [][]string
			for _, u := range det.Updates {
				rows = append(rows, []string{u.DeviceID, dash(u.FromVersion), u.Status, ago(u.UpdatedAt), u.Message})
			}
			c.table("DEVICE\tFROM\tSTATUS\tUPDATED\tMESSAGE", rows)
		}
		return nil
	case "create", "new":
		fs := flag.NewFlagSet("deployments create", flag.ContinueOnError)
		release := fs.String("release", "", "")
		name := fs.String("name", "", "")
		channel := fs.String("channel", "", "")
		group := fs.String("group", "", "")
		stages := fs.String("stages", "", "")
		stageDur := fs.Duration("stage-duration", -1, "")
		maxFail := fs.Float64("max-failure-rate", -1, "")
		minSamples := fs.Int("min-samples", -1, "")
		manual := fs.Bool("manual", false, "")
		downgrade := fs.Bool("allow-downgrade", false, "")
		startAt := fs.String("start-at", "", "")
		windows := fs.String("windows", "", "")
		days := fs.String("days", "", "")
		tz := fs.String("tz", "", "")
		dryRun := fs.Bool("dry-run", false, "")
		minSuccesses := fs.Int("min-successes", 0, "")
		minStageDevices := fs.Int("min-stage-devices", 0, "")
		observe := fs.Duration("observe", 0, "")
		minCompletion := fs.Int("min-completion", 0, "")
		maxUnresolved := fs.Int("max-unresolved", 0, "")
		var labels, devices multiFlag
		fs.Var(&labels, "label", "")
		fs.Var(&devices, "device", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if *release == "" && len(pos) > 0 {
			*release = pos[0]
		}
		if *release == "" {
			return errors.New("--release is required")
		}
		req := api.CreateDeploymentRequest{Name: *name, ReleaseID: *release, Selector: api.Selector{Channel: *channel, DeviceIDs: devices, Group: *group}}
		if req.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		sched := *startAt != "" || *windows != "" || *days != ""
		gates := *minSuccesses > 0 || *minStageDevices > 0 || *observe > 0 || *minCompletion > 0 || *maxUnresolved > 0
		if *stages != "" || *stageDur >= 0 || *maxFail >= 0 || *minSamples >= 0 || *manual || *downgrade || sched || gates {
			st := api.Strategy{Stages: []int{5, 25, 50, 100}, StageDurationSeconds: 900, AutoAdvance: !*manual, MaxFailureRate: 0.2, MinSamples: 3, AllowDowngrade: *downgrade,
				MinSuccesses: *minSuccesses, MinStageDevices: *minStageDevices, ObserveSeconds: int64(observe.Seconds()),
				MinCompletionPercent: *minCompletion, MaxUnresolvedPercent: *maxUnresolved}
			if *stages != "" {
				st.Stages = nil
				for _, p := range strings.Split(*stages, ",") {
					n, err := strconv.Atoi(strings.TrimSpace(p))
					if err != nil {
						return fmt.Errorf("invalid --stages: %w", err)
					}
					st.Stages = append(st.Stages, n)
				}
			}
			if *stageDur >= 0 {
				st.StageDurationSeconds = int64(stageDur.Seconds())
			}
			if *maxFail >= 0 {
				st.MaxFailureRate = *maxFail
			}
			if *minSamples >= 0 {
				st.MinSamples = *minSamples
			}
			if *startAt != "" {
				t, err := parseStartAt(*startAt, *tz)
				if err != nil {
					return err
				}
				st.StartAt = &t
			}
			st.Windows, st.TimeZone = *windows, *tz
			if *days != "" {
				st.Days = strings.Split(*days, ",")
			}
			req.Strategy = &st
		}
		if *dryRun {
			return c.previewDeployment(req)
		}
		var d api.Deployment
		if err := c.do("POST", "/api/v1/deployments", req, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		if d.Status == api.DeploymentScheduled {
			fmt.Fprintf(c.out, "deployment %s scheduled for %s: %s %s, stages %v\n", d.ID, d.Strategy.StartAt.Local().Format(time.DateTime), d.Package, d.Version, d.Strategy.Stages)
		} else {
			fmt.Fprintf(c.out, "deployment %s started: %s %s, stages %v\n", d.ID, d.Package, d.Version, d.Strategy.Stages)
		}
		return nil
	case "approve", "pause", "resume", "abort", "advance", "retry", "complete":
		fs := flag.NewFlagSet("deployments "+verb, flag.ContinueOnError)
		override := fs.Bool("override", false, "")
		reason := fs.String("reason", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "deployment id"); err != nil {
			return err
		}
		var body any
		if *override || *reason != "" {
			body = api.DeploymentOpRequest{Override: *override, Reason: *reason}
		}
		var d api.Deployment
		if err := c.do("POST", "/api/v1/deployments/"+url.PathEscape(pos[0])+"/"+verb, body, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s: %s at %d%%\n", d.ID, d.Status, d.CurrentPercent())
		return nil
	}
	return fmt.Errorf("unknown deployments command %q", verb)
}

func (c *cli) events(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "verify" {
		var st api.EventChainStatus
		if err := c.do("POST", "/api/v1/events/integrity", nil, &st); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(st)
		}
		if !st.Intact {
			fmt.Fprintf(c.out, "BROKEN: %s\n", st.Problem)
			return errors.New("the activity log's hash chain is broken")
		}
		fmt.Fprintf(c.out, "intact: %d events checked (the chain starts after event %d)\nnewest: event %d %s\n", st.Checked, st.StartsAfterID, st.HeadID, st.HeadHash)
		if st.Unchained > 0 {
			fmt.Fprintf(c.out, "%d older events were recorded before the chain existed\n", st.Unchained)
		}
		return nil
	}
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	device := fs.String("device", "", "")
	deployment := fs.String("deployment", "", "")
	typ := fs.String("type", "", "")
	actor := fs.String("actor", "", "")
	search := fs.String("search", "", "")
	since := fs.String("since", "", "")
	until := fs.String("until", "", "")
	limit := fs.Int("limit", 50, "")
	asCSV := fs.Bool("csv", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	q := url.Values{}
	for k, v := range map[string]string{"device_id": *device, "deployment_id": *deployment, "type": *typ, "actor": *actor,
		"q": *search, "since": *since, "until": *until} {
		if v != "" {
			q.Set(k, v)
		}
	}
	// Dates are local days; send exact times so the server needn't know our zone.
	for _, d := range []struct {
		key, v string
		end    bool
	}{{"since", *since, false}, {"until", *until, true}} {
		if t, err := time.ParseInLocation("2006-01-02", d.v, time.Local); err == nil {
			if d.end {
				t = t.AddDate(0, 0, 1)
			}
			q.Set(d.key, t.Format(time.RFC3339))
		}
	}
	if *asCSV {
		q.Set("format", "csv")
		limitSet := false
		fs.Visit(func(f *flag.Flag) { limitSet = limitSet || f.Name == "limit" })
		if limitSet { // only an explicit --limit caps the export
			q.Set("limit", strconv.Itoa(*limit))
		}
		return c.download("/api/v1/events?"+q.Encode(), c.out)
	}
	q.Set("limit", strconv.Itoa(*limit))
	var evs []api.Event
	if err := c.do("GET", "/api/v1/events?"+q.Encode(), nil, &evs); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(evs)
	}
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		who := e.Actor
		if who == "" {
			who = "system"
		}
		fmt.Fprintf(c.out, "%s  %-22s %-18s %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Type, who, e.Message)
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

func (c *cli) apps(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var apps []api.App
		if err := c.do("GET", "/api/v1/apps", nil, &apps); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(apps)
		}
		var rows [][]string
		for _, a := range apps {
			lic := "off"
			if a.Licensing {
				lic = (time.Duration(a.LicenseTTLSeconds) * time.Second).String() + " licenses"
			}
			var short []string
			for _, s := range a.Signers {
				short = append(short, s[:16]+"…")
			}
			rows = append(rows, []string{a.Package, dash(a.Name), strings.Join(short, ","), lic})
		}
		c.table("PACKAGE\tNAME\tSIGNERS\tLICENSING", rows)
		return nil
	case "set", "register", "put":
		fs := flag.NewFlagSet("apps set", flag.ContinueOnError)
		name := fs.String("name", "", "")
		lic := fs.Bool("license", false, "")
		ttl := fs.Duration("license-ttl", time.Hour, "")
		var signers multiFlag
		fs.Var(&signers, "signer", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "package name"); err != nil {
			return err
		}
		if len(signers) == 0 {
			return errors.New("at least one --signer (SHA-256 of the signing certificate) is required")
		}
		var a api.App
		body := api.App{Name: *name, Signers: signers, Licensing: *lic, LicenseTTLSeconds: int64(ttl.Seconds())}
		if err := c.do("PUT", "/api/v1/apps/"+url.PathEscape(pos[0]), body, &a); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(a)
		}
		fmt.Fprintf(c.out, "%s registered (%d signer(s), licensing %v)\n", a.Package, len(a.Signers), a.Licensing)
		return nil
	case "delete", "rm":
		if err := need(args, 1, "package name"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/apps/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "removed", args[0])
		return nil
	}
	return fmt.Errorf("unknown apps command %q", verb)
}

func (c *cli) android(verb string, args []string) error {
	if verb != "qr" {
		return fmt.Errorf("unknown android command %q (try: android qr)", verb)
	}
	fs := flag.NewFlagSet("android qr", flag.ContinueOnError)
	token := fs.String("token", "", "")
	ssid := fs.String("wifi-ssid", "", "")
	pass := fs.String("wifi-password", "", "")
	sec := fs.String("wifi-security", "", "")
	out := fs.String("out", "armada-android-qr.png", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *token == "" {
		return errors.New("--token is required (create one with: armadactl tokens create)")
	}
	var r struct {
		Payload     string   `json:"payload"`
		QRPNG       string   `json:"qr_png"`
		DownloadURL string   `json:"download_url"`
		Warnings    []string `json:"warnings"`
	}
	body := map[string]string{"enrollment_token": *token, "wifi_ssid": *ssid, "wifi_password": *pass, "wifi_security": *sec}
	if err := c.do("POST", "/api/v1/android/provisioning", body, &r); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(r)
	}
	png, err := base64.StdEncoding.DecodeString(r.QRPNG)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, png, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Wrote %s. On a new or factory-reset Android device, tap the welcome screen six times and scan it.\n", *out)
	for _, w := range r.Warnings {
		fmt.Fprintln(c.out, "warning:", w)
	}
	return nil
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

func (c *cli) monitors(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var ms []api.Monitor
		if err := c.do("GET", "/api/v1/monitors", nil, &ms); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ms)
		}
		var rows [][]string
		for _, m := range ms {
			target := m.Check.Target
			if m.Check.Type == "command" {
				target = strings.Join(m.Check.Command, " ")
			}
			state := "enabled"
			if !m.Enabled {
				state = "disabled"
			}
			rows = append(rows, []string{m.ID, m.Name, m.Check.Type, target, fmtLabels(m.Selector.Labels), state})
		}
		c.table("ID\tNAME\tTYPE\tTARGET\tDEVICES\tSTATE", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("monitors create", flag.ContinueOnError)
		m := api.Monitor{Enabled: true}
		fs.StringVar(&m.Name, "name", "", "")
		fs.StringVar(&m.Check.Type, "type", "", "")
		fs.StringVar(&m.Check.Target, "target", "", "")
		fs.StringVar(&m.Check.Contains, "contains", "", "")
		fs.IntVar(&m.Check.IntervalSeconds, "interval", 60, "")
		fs.IntVar(&m.Check.TimeoutSeconds, "timeout", 0, "")
		fs.IntVar(&m.Check.WarnMs, "warn-ms", 0, "")
		var labels multiFlag
		fs.Var(&labels, "label", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if m.Check.Type == "command" {
			m.Check.Command = pos
		}
		if m.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		var out api.Monitor
		if err := c.do("POST", "/api/v1/monitors", m, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "monitor %s created; matching devices start running it on their next check-in\n", out.ID)
		return nil
	case "delete", "rm":
		return c.simpleDelete("monitor", "/api/v1/monitors/", args)
	}
	return fmt.Errorf("unknown monitors command %q", verb)
}

func (c *cli) channels(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var chs []api.NotificationChannel
		if err := c.do("GET", "/api/v1/channels", nil, &chs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(chs)
		}
		var rows [][]string
		for _, ch := range chs {
			dest := ""
			switch {
			case ch.Webhook != nil:
				dest = ch.Webhook.URL
			case ch.Slack != nil:
				dest = ch.Slack.WebhookURL
			case ch.Email != nil:
				dest = strings.Join(ch.Email.To, ", ")
			}
			rows = append(rows, []string{ch.ID, ch.Name, forText(ch.ClientScope), ch.Type, dest})
		}
		c.table("ID\tNAME\tFOR\tTYPE\tDESTINATION", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("channels create", flag.ContinueOnError)
		name := fs.String("name", "", "")
		typ := fs.String("type", "", "")
		u := fs.String("url", "", "")
		secret := fs.String("secret", "", "")
		tpl := fs.String("template", "", "")
		host := fs.String("smtp-host", "", "")
		port := fs.Int("smtp-port", 587, "")
		user := fs.String("smtp-user", "", "")
		pass := fs.String("smtp-password", "", "")
		from := fs.String("from", "", "")
		var headers, to, client, members multiFlag
		fs.Var(&headers, "header", "")
		fs.Var(&to, "to", "")
		fs.Var(&client, "client", "")
		fs.Var(&members, "member", "")
		start := fs.String("start", "", "")
		shiftDays := fs.Int("shift-days", 7, "")
		handover := fs.String("handover", "09:00", "")
		tz := fs.String("tz", "UTC", "")
		activeHours := fs.String("active-hours", "", "")
		activeDays := fs.String("active-days", "", "")
		criticalAnytime := fs.Bool("critical-anytime", false, "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		ch := api.NotificationChannel{Name: *name, Type: *typ}
		if *activeHours != "" || *activeDays != "" {
			ch.Schedule = &api.ChannelSchedule{Hours: *activeHours, Days: strings.FieldsFunc(*activeDays, func(r rune) bool { return r == ',' || r == ' ' }),
				TimeZone: *tz, CriticalAnytime: *criticalAnytime}
		}
		cl, err := labelsOf(client)
		if err != nil {
			return err
		}
		ch.ClientScope.Labels = cl
		switch *typ {
		case "webhook":
			hm := map[string]string{}
			for _, hd := range headers {
				k, v, ok := strings.Cut(hd, ":")
				if !ok {
					return fmt.Errorf("header %q must be \"Name: value\"", hd)
				}
				hm[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
			ch.Webhook = &api.WebhookConfig{URL: *u, Secret: *secret, Headers: hm, BodyTemplate: *tpl}
		case "slack":
			ch.Slack = &api.SlackConfig{WebhookURL: *u}
		case "email":
			ch.Email = &api.EmailConfig{Host: *host, Port: *port, Username: *user, Password: *pass, From: *from, To: to}
		case "rotation":
			ch.Rotation = &api.Rotation{Members: members, Start: *start, ShiftDays: *shiftDays, HandoverAt: *handover, TimeZone: *tz}
		}
		var out api.NotificationChannel
		if err := c.do("POST", "/api/v1/channels", ch, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "channel %s created; try it with: armadactl channels test %s\n", out.ID, out.ID)
		return nil
	case "test":
		if err := need(args, 1, "channel id"); err != nil {
			return err
		}
		if err := c.do("POST", "/api/v1/channels/"+url.PathEscape(args[0])+"/test", nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "test notification delivered")
		return nil
	case "delete", "rm":
		return c.simpleDelete("channel", "/api/v1/channels/", args)
	}
	return fmt.Errorf("unknown channels command %q", verb)
}

func (c *cli) rules(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var rs []api.AlertRule
		if err := c.do("GET", "/api/v1/alert-rules", nil, &rs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rs)
		}
		var rows [][]string
		for _, r := range rs {
			state := "enabled"
			if !r.Enabled {
				state = "disabled"
			}
			rows = append(rows, []string{r.ID, r.Name, forText(r.ClientScope), r.Condition, fmtLabels(r.Selector.Labels), strings.Join(r.Channels, ","), state})
		}
		c.table("ID\tNAME\tFOR\tCONDITION\tDEVICES\tCHANNELS\tSTATE", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("rules create", flag.ContinueOnError)
		r := api.AlertRule{Enabled: true}
		fs.StringVar(&r.Name, "name", "", "")
		fs.StringVar(&r.Condition, "condition", "", "")
		fs.StringVar(&r.MinSeverity, "min-severity", "", "")
		fs.IntVar(&r.OfflineMinutes, "offline-minutes", 0, "")
		fs.IntVar(&r.ForMinutes, "for-minutes", 0, "")
		fs.IntVar(&r.RepeatMinutes, "repeat-minutes", 0, "")
		noResolved := fs.Bool("no-resolved", false, "")
		var labels, chans, kinds, client multiFlag
		fs.Var(&labels, "label", "")
		fs.Var(&chans, "channel", "")
		fs.Var(&kinds, "kind", "")
		fs.Var(&client, "client", "")
		var escalate multiFlag
		fs.Var(&escalate, "escalate", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var err error
		if r.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		if r.ClientScope.Labels, err = labelsOf(client); err != nil {
			return err
		}
		r.Channels, r.CheckKinds, r.NotifyResolved = chans, kinds, !*noResolved
		for _, e := range escalate {
			parts := strings.SplitN(e, ":", 3)
			mins, err := strconv.Atoi(parts[0])
			if len(parts) < 2 || err != nil {
				return fmt.Errorf("--escalate %q: use MINUTES:CHANNEL[:LABEL], e.g. 15:chn_abc:L2", e)
			}
			st := api.EscalationStep{AfterMinutes: mins, Channels: []string{parts[1]}}
			if len(parts) == 3 {
				st.Label = parts[2]
			}
			r.Escalation = append(r.Escalation, st)
		}
		var out api.AlertRule
		if err := c.do("POST", "/api/v1/alert-rules", r, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "rule %s created\n", out.ID)
		return nil
	case "delete", "rm":
		return c.simpleDelete("rule", "/api/v1/alert-rules/", args)
	}
	return fmt.Errorf("unknown rules command %q", verb)
}

func (c *cli) alerts(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("alerts", flag.ContinueOnError)
	firing := fs.Bool("firing", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	q := ""
	if *firing {
		q = "?status=firing"
	}
	var as []api.Alert
	if err := c.do("GET", "/api/v1/alerts"+q, nil, &as); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(as)
	}
	var rows [][]string
	for _, a := range as {
		note := ""
		switch {
		case a.AckedAt != nil:
			note = "acked by " + a.AckedBy
			if a.AckNote != "" {
				note += ": " + a.AckNote
			}
		case a.InMaintenance:
			note = "in maintenance"
		}
		rows = append(rows, []string{a.ID, a.Status, a.Severity, a.RuleName, firstLine(a.Summary), ago(a.StartedAt), note})
	}
	c.table("ID\tSTATUS\tSEVERITY\tRULE\tSUMMARY\tSINCE\tNOTE", rows)
	return nil
}

func (c *cli) ackAlert(verb string, args []string) error {
	fs := flag.NewFlagSet("alerts "+verb, flag.ContinueOnError)
	note := fs.String("note", "", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "alert id"); err != nil {
		return err
	}
	var a api.Alert
	if err := c.do("POST", "/api/v1/alerts/"+pos[0]+"/"+verb, api.AckRequest{Note: *note}, &a); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(a)
	}
	fmt.Fprintf(c.out, "%sed: %s\n", verb, a.RuleName+" — "+firstLine(a.Summary))
	return nil
}

func (c *cli) history(verb string, args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	rng := fs.String("range", "24h", "")
	check := fs.String("check", "", "")
	channel := fs.String("channel", "", "")
	asCSV := fs.Bool("csv", false, "")
	var labels multiFlag
	fs.Var(&labels, "label", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var series []api.HistorySeries
	if verb == "checks" {
		var names []struct {
			Name    string `json:"name"`
			Devices int    `json:"devices"`
		}
		if err := c.do("GET", "/api/v1/history/checks", nil, &names); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(names)
		}
		var rows [][]string
		for _, n := range names {
			rows = append(rows, []string{n.Name, strconv.Itoa(n.Devices)})
		}
		c.table("CHECK\tDEVICES", rows)
		return nil
	}
	if verb == "compare" {
		if *check == "" {
			return errors.New("--check is required; list the names with: armadactl history checks")
		}
		q := url.Values{"check": {*check}, "range": {*rng}, "channel": {*channel}}
		for _, l := range labels {
			q.Add("label", l)
		}
		var resp struct {
			Matching int                 `json:"matching"`
			Series   []api.HistorySeries `json:"series"`
		}
		if err := c.do("GET", "/api/v1/history/compare?"+q.Encode(), nil, &resp); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(resp)
		}
		series = resp.Series
		if !*asCSV && resp.Matching > len(series) {
			defer fmt.Fprintf(c.out, "\n%d devices have this check; showing the %d that need attention most.\n", resp.Matching, len(series))
		}
	} else {
		if verb == "" {
			return errors.New("usage: armadactl history <device-id> [--range 7d] [--csv]")
		}
		var h api.DeviceHistory
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(verb)+"/history?range="+url.QueryEscape(*rng), nil, &h); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(h)
		}
		for _, sr := range h.Series {
			if *check == "" || sr.Name == *check {
				series = append(series, sr)
			}
		}
	}
	_ = pos
	if *asCSV {
		w := csv.NewWriter(c.out)
		w.Write([]string{"device", "series", "unit", "time", "value", "min", "max", "status"})
		for _, sr := range series {
			dev := sr.DeviceName
			if dev == "" {
				dev = verb
			}
			for _, p := range sr.Points {
				w.Write([]string{dev, sr.Name, sr.Unit, time.Unix(p.T, 0).UTC().Format(time.RFC3339), num(p.V), num(p.Min), num(p.Max), p.S})
			}
		}
		w.Flush()
		return w.Error()
	}
	var rows [][]string
	for _, sr := range series {
		name := sr.Name
		if sr.DeviceName != "" {
			name = sr.DeviceName
		}
		now, lo, hi := "-", "-", "-"
		var mn, mx *float64
		for _, p := range sr.Points {
			for _, v := range []*float64{p.V, p.Min, p.Max} {
				if v == nil {
					continue
				}
				if mn == nil || *v < *mn {
					mn = v
				}
				if mx == nil || *v > *mx {
					mx = v
				}
			}
			if p.V != nil {
				now = num(p.V)
			}
		}
		if mn != nil {
			lo, hi = num(mn), num(mx)
		}
		avail := "-"
		if sr.Availability != nil {
			avail = fmt.Sprintf("%.1f%%", *sr.Availability*100)
			if sr.Name == "online" {
				avail += " up"
			} else {
				avail += " ok"
			}
		}
		rows = append(rows, []string{name, now, lo, hi, sr.Unit, avail, strconv.Itoa(len(sr.Points))})
	}
	c.table("SERIES\tLATEST\tMIN\tMAX\tUNIT\tAVAILABILITY\tPOINTS", rows)
	return nil
}

func num(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

func (c *cli) backup(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("o", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	req, err := http.NewRequest("GET", c.server+"/api/v1/backup", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("backup failed: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	encrypted := resp.Header.Get("X-Armada-Backup-Encrypted") != ""
	if *out == "-" { // to stdout, e.g. to encrypt it on the way: armadactl backup -o - | age …
		_, err := io.Copy(os.Stdout, resp.Body)
		return err
	}
	if *out == "" {
		*out = "armada-backup-" + time.Now().Format("20060102-150405") + ".tar.gz"
		if encrypted { // the server encrypts for its -backup-encrypt-to recipients
			*out += ".age"
		}
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return fmt.Errorf("backup interrupted: %w", err)
	}
	if encrypted {
		fmt.Fprintf(c.out, "wrote %s (%s), encrypted for the server's backup recipients. Restore it with -backup-identity.\n", *out, bytesH(uint64(n)))
		return nil
	}
	fmt.Fprintf(c.out, "wrote %s (%s). It contains the signing keys: store it securely.\n", *out, bytesH(uint64(n)))
	return nil
}

// csvSafe keeps a value from being read as a formula by spreadsheets.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// writeDevicesCSV writes devices with their inventory as CSV.
func writeDevicesCSV(w io.Writer, devs []api.Device) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"id", "name", "serial", "asset_tag", "location", "contact", "status", "lifecycle", "health", "channel", "platform", "labels", "packages", "ips", "last_seen", "enrolled"})
	safe := csvSafe
	for _, d := range devs {
		inv := api.Inventory{}
		if d.Inventory != nil {
			inv = *d.Inventory
		}
		platform := d.Info.OS + "/" + d.Info.Arch
		if d.ParentID != "" {
			platform = "ble/" + d.Info.Model
		}
		cw.Write([]string{d.ID, safe(d.Name), safe(d.Info.Serial), safe(inv.AssetTag), safe(inv.Location), safe(inv.Contact), d.Status, d.Lifecycle, d.Health,
			d.Channel, platform, fmtLabels(d.Labels), fmtPackages(d.Packages), strings.Join(d.Info.IPs, " "),
			d.LastSeenAt.UTC().Format(time.RFC3339), d.EnrolledAt.UTC().Format(time.RFC3339)})
	}
	cw.Flush()
	return cw.Error()
}

func ptr(s string) *string { return &s }

type agentBuild struct{ path, version, os, arch string }

// agentBuildName matches armada-agent_<version>_<os>_<arch>[.exe], as
// make agents and tools/release name them.
var agentBuildName = regexp.MustCompile(`^armada-agent_(.+)_(linux|darwin|windows|freebsd|openbsd|netbsd)_([a-z0-9]+)(\.exe)?$`)

func agentBuilds(dir string) ([]agentBuild, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []agentBuild
	versions := map[string]bool{}
	for _, e := range entries {
		m := agentBuildName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		out = append(out, agentBuild{path: filepath.Join(dir, e.Name()), version: m[1], os: m[2], arch: m[3]})
		versions[m[1]] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no armada-agent_<version>_<os>_<arch> files in %s", dir)
	}
	if len(versions) > 1 {
		return nil, fmt.Errorf("%s holds builds of %d versions; give a directory with one", dir, len(versions))
	}
	return out, nil
}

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

// spread lists a count map largest first ("1.0 ×3, 1.1 ×1"), at most four
// entries; none names the empty key.
func spread(m map[string]int, none string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var parts []string
	for _, k := range keys[:min(4, len(keys))] {
		if k == "" {
			parts = append(parts, fmt.Sprintf("%s ×%d", none, m[k]))
		} else {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, m[k]))
		}
	}
	return strings.Join(parts, ", ")
}
