package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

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
			return errors.New("usage: devices timeline <id> [--kinds alert,update,action,lifecycle,cert,health,config,maintenance,service,other] [--limit N]")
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
			for _, kv := range [][2]string{{"Asset tag", inv.AssetTag}, {"Location", inv.Location}, {"Contact", inv.Contact}, {"Notes", inv.Notes},
				{"Purchased", inv.PurchasedOn}, {"Warranty", inv.WarrantyUntil}} {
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
	case "snapshot", "snapshots", "restore":
		return c.snapshotCmd(verb, args)
	case "replace":
		fs := flag.NewFlagSet("devices replace", flag.ContinueOnError)
		with := fs.String("with", "", "")
		oldState := fs.String("old-state", "", "")
		note := fs.String("note", "", "")
		restore := fs.Bool("restore", false, "")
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
		if *restore {
			if !c.json {
				fmt.Fprintf(c.out, "%s (%s) now replaces %s\n\n", d.Name, d.ID, pos[0])
			}
			if d.LifecycleInfo == nil || d.LifecycleInfo.Snapshot == "" {
				return errors.New("the server saved no snapshot of the old device (it is older than this armadactl); nothing restored")
			}
			return c.restore(d.ID, api.RestoreRequest{SnapshotID: d.LifecycleInfo.Snapshot, Packages: true, Certificates: true, Inventory: true})
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s (%s) now replaces %s\n", d.Name, d.ID, pos[0])
		if d.LifecycleInfo != nil && d.LifecycleInfo.Snapshot != "" {
			fmt.Fprintf(c.out, "to give it the old device's versions, certificates and location: armadactl devices restore %s --snapshot %s --all\n", d.ID, d.LifecycleInfo.Snapshot)
		}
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
	case "reset-hardware-key":
		fs := flag.NewFlagSet("devices reset-hardware-key", flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" {
			return fmt.Errorf("say why: --reason <text> (kept in the activity log)")
		}
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/hardware-key/reset", api.HardwareKeyResetRequest{Reason: *reason}, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%s is no longer bound to its hardware key; the next one it offers is taken\n", pos[0])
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
		for _, f := range []string{"asset-tag", "location", "contact", "notes", "purchased-on", "warranty-until"} {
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
			for f, dst := range map[string]*string{"asset-tag": &next.AssetTag, "location": &next.Location, "contact": &next.Contact, "notes": &next.Notes,
				"purchased-on": &next.PurchasedOn, "warranty-until": &next.WarrantyUntil} {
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
		return c.waitAction(args[0], a.ID, "network check", 3*time.Minute)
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
	cw.Write([]string{"id", "name", "serial", "asset_tag", "location", "contact", "status", "lifecycle", "health", "channel", "platform", "labels", "packages", "ips", "last_seen", "enrolled", "purchased_on", "warranty_until"})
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
			d.LastSeenAt.UTC().Format(time.RFC3339), d.EnrolledAt.UTC().Format(time.RFC3339), inv.PurchasedOn, inv.WarrantyUntil})
	}
	cw.Flush()
	return cw.Error()
}

// waitAction waits for an action's result and prints its output; what
// names it in an error.
func (c *cli) waitAction(device, action, what string, wait time.Duration) error {
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		var acts []api.Action
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(device)+"/actions", nil, &acts); err != nil {
			return err
		}
		for _, x := range acts {
			if x.ID != action {
				continue
			}
			switch x.Status {
			case api.ActionSucceeded:
				printOutput(c.out, x.Output)
				return nil
			case api.ActionFailed, api.ActionRejected, api.ActionExpired, api.ActionUnknown:
				printOutput(c.out, x.Output)
				return errors.New(what + ": " + x.Status)
			}
		}
	}
	return fmt.Errorf("no result yet: the device runs %s at its next check-in; see devices get %s", action, device)
}

// printOutput prints a device's output, ending with a newline.
func printOutput(w io.Writer, s string) {
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	fmt.Fprint(w, s)
}
