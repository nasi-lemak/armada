package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// Device snapshots and restores.
//
//	armadactl devices snapshot ID [--note TEXT]
//	armadactl devices snapshots ID [SNAPSHOT_ID]       list, or show one
//	armadactl devices snapshots ID --delete SNAPSHOT_ID
//	armadactl devices restore ID --snapshot SNAPSHOT_ID [--packages] [--certificates] [--inventory] [--all] [--allow-downgrade] [--dry-run]
func (c *cli) snapshotCmd(verb string, args []string) error {
	switch verb {
	case "snapshot":
		fs := flag.NewFlagSet("devices snapshot", flag.ContinueOnError)
		note := fs.String("note", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		var sum api.DeviceSnapshotSummary
		if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(pos[0])+"/snapshots", api.SnapshotRequest{Note: *note}, &sum); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(sum)
		}
		fmt.Fprintf(c.out, "snapshot %s of %s saved: %s\n", sum.ID, sum.DeviceName, snapshotCounts(sum))
		return nil
	case "snapshots":
		fs := flag.NewFlagSet("devices snapshots", flag.ContinueOnError)
		del := fs.String("delete", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		base := "/api/v1/devices/" + url.PathEscape(pos[0]) + "/snapshots"
		switch {
		case *del != "":
			if err := c.do("DELETE", base+"/"+url.PathEscape(*del), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(c.out, "snapshot %s deleted\n", *del)
			return nil
		case len(pos) > 1:
			var sn api.DeviceSnapshot
			if err := c.do("GET", base+"/"+url.PathEscape(pos[1]), nil, &sn); err != nil {
				return err
			}
			if c.json {
				return c.printJSON(sn)
			}
			printSnapshot(c.out, &sn)
			return nil
		}
		var list []api.DeviceSnapshotSummary
		if err := c.do("GET", base, nil, &list); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(list)
		}
		if len(list) == 0 {
			fmt.Fprintln(c.out, "no snapshots (take one with: armadactl devices snapshot "+pos[0]+")")
			return nil
		}
		var rows [][]string
		for _, s := range list {
			rows = append(rows, []string{s.ID, s.TakenAt.Local().Format("2006-01-02 15:04"), s.Reason, dash(s.TakenBy),
				fmt.Sprint(s.Packages), fmt.Sprint(s.Certs), fmt.Sprint(s.Config), fmt.Sprint(s.OSPackages), s.Note})
		}
		c.table("ID\tTAKEN\tWHY\tBY\tPACKAGES\tCERTS\tCONFIG\tOS PACKAGES\tNOTE", rows)
		return nil
	case "restore":
		fs := flag.NewFlagSet("devices restore", flag.ContinueOnError)
		snap := fs.String("snapshot", "", "")
		req := api.RestoreRequest{}
		fs.BoolVar(&req.Packages, "packages", false, "")
		fs.BoolVar(&req.Certificates, "certificates", false, "")
		fs.BoolVar(&req.Inventory, "inventory", false, "")
		fs.BoolVar(&req.AllowDowngrade, "allow-downgrade", false, "")
		fs.BoolVar(&req.DryRun, "dry-run", false, "")
		all := fs.Bool("all", false, "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "device id"); err != nil {
			return err
		}
		if *snap == "" {
			return errors.New("say which snapshot: --snapshot <id> (armadactl devices snapshots <old-device> lists them)")
		}
		req.SnapshotID = *snap
		if *all {
			req.Packages, req.Certificates, req.Inventory = true, true, true
		}
		if !req.Packages && !req.Certificates && !req.Inventory && !req.DryRun {
			return errors.New("say what to restore: --packages, --certificates, --inventory or --all (or --dry-run to see the plan)")
		}
		return c.restore(pos[0], req)
	}
	return fmt.Errorf("unknown command %q", verb)
}

func (c *cli) restore(id string, req api.RestoreRequest) error {
	var plan api.RestorePlan
	if err := c.do("POST", "/api/v1/devices/"+url.PathEscape(id)+"/restore", req, &plan); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(plan)
	}
	printRestorePlan(c.out, &plan)
	return nil
}

func snapshotCounts(s api.DeviceSnapshotSummary) string {
	return fmt.Sprintf("%d packages, %d certificates, %d config items, %d OS packages", s.Packages, s.Certs, s.Config, s.OSPackages)
}

func printSnapshot(w io.Writer, sn *api.DeviceSnapshot) {
	fmt.Fprintf(w, "Snapshot %s of %s (%s), %s by %s (%s)\n", sn.ID, sn.DeviceName, sn.DeviceID, sn.TakenAt.Local().Format("2006-01-02 15:04"), dash(sn.TakenBy), sn.Reason)
	if sn.Note != "" {
		fmt.Fprintf(w, "Note:      %s\n", sn.Note)
	}
	fmt.Fprintf(w, "Name:      %s   Channel: %s\nLabels:    %s\n", sn.Name, dash(sn.Channel), labelText(sn.Labels))
	if inv := sn.Inventory; inv != nil {
		fmt.Fprintf(w, "Inventory: asset tag %s; location %s; contact %s\n", dash(inv.AssetTag), dash(inv.Location), dash(inv.Contact))
	}
	fmt.Fprintf(w, "Packages:  %s\n", labelText(sn.Packages))
	for _, c := range sn.Certs {
		if c.Error != "" && c.NotAfter == nil {
			fmt.Fprintf(w, "Cert:      %s: %s\n", c.Target, c.Error)
			continue
		}
		fmt.Fprintf(w, "Cert:      %s: CN %s; %s; %s, until %s\n", c.Target, dash(c.Subject.CommonName), dash(strings.Join(append(append([]string{}, c.DNSNames...), c.IPAddresses...), ", ")), c.KeyType, c.NotAfter.Format("2006-01-02"))
	}
	for _, c := range sn.Config {
		fmt.Fprintf(w, "Config:    %s (%s) %s\n", c.Key, dash(c.Profile), c.Status)
	}
	if sn.Software != nil {
		fmt.Fprintf(w, "OS:        %s, %d packages (%s)\n", dash(sn.Software.Ecosystem), len(sn.Software.Packages), sn.Software.Format)
	}
}

func labelText(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
}

func printRestorePlan(w io.Writer, p *api.RestorePlan) {
	what := "Restored"
	if p.DryRun {
		what = "Plan to restore"
	}
	fmt.Fprintf(w, "%s %s (%s) from the snapshot of %s taken %s\n", what, p.Device, p.DeviceID, p.Snapshot.DeviceName, p.Snapshot.TakenAt.Local().Format("2006-01-02 15:04"))
	step := func(s, reason string) string {
		if reason != "" {
			return s + ": " + reason
		}
		return s
	}
	if len(p.Packages) > 0 {
		fmt.Fprintln(w, "\nPackages:")
		for _, x := range p.Packages {
			line := fmt.Sprintf("  %-20s %s → %s  %s", x.Package, dash(x.Have), dash(x.Want), step(x.Step, x.Reason))
			if x.DeploymentID != "" {
				line += " (deployment " + x.DeploymentID + ")"
			}
			if x.Note != "" {
				line += "; " + x.Note
			}
			fmt.Fprintln(w, line)
		}
	}
	if len(p.Certificates) > 0 {
		fmt.Fprintln(w, "\nCertificates:")
		for _, x := range p.Certificates {
			line := fmt.Sprintf("  %-20s CN %s  %s", x.Target, dash(x.Subject.CommonName), step(x.Step, x.Reason))
			if x.RenewalID != "" {
				line += " (renewal " + x.RenewalID + ": the device makes a CSR; get it signed as for any renewal)"
			}
			fmt.Fprintln(w, line)
		}
	}
	if len(p.Inventory) > 0 {
		fmt.Fprintln(w, "\nInventory:")
		for _, x := range p.Inventory {
			fmt.Fprintf(w, "  %-20s %q (device: %s)  %s\n", x.Field, x.Want, dash(x.Have), step(x.Step, x.Reason))
		}
	}
	if len(p.Identity) > 0 {
		fmt.Fprintln(w, "\nDifferent from the snapshot (not changed by a restore; replacing a device moves these):")
		for _, x := range p.Identity {
			fmt.Fprintf(w, "  %-20s %s (device: %s)\n", x.Field, dash(x.Want), dash(x.Have))
		}
	}
	diff := map[string]int{}
	for _, x := range p.Config {
		diff[x.State]++
	}
	if len(p.Config) > 0 {
		fmt.Fprintf(w, "\nConfiguration (follows labels): %d same, %d different, %d missing, %d extra\n", diff["same"], diff["different"], diff["missing"], diff["extra"])
		for _, x := range p.Config {
			if x.State != "same" {
				fmt.Fprintf(w, "  %-20s %s\n", x.Key, x.State)
			}
		}
	}
	if d := p.OSPackages; d != nil {
		if d.Note != "" && d.Same == 0 && d.DifferentCount == 0 {
			fmt.Fprintf(w, "\nOS packages: %s\n", d.Note)
		} else {
			fmt.Fprintf(w, "\nOS packages (shown, not changed): %d same, %d different version, %d missing, %d extra\n", d.Same, d.DifferentCount, d.MissingCount, d.ExtraCount)
			if d.Note != "" {
				fmt.Fprintf(w, "  %s\n", d.Note)
			}
			for i, x := range d.Different {
				if i == 10 {
					fmt.Fprintf(w, "  … %d more\n", d.DifferentCount-10)
					break
				}
				fmt.Fprintf(w, "  %-28s %s → %s\n", x.Name, x.Have, x.Want)
			}
		}
	}
}
