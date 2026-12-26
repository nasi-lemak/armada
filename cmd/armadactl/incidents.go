package main

import (
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// incidents lists firing alerts grouped into incidents, or acknowledges
// every alert of one (--ack KEY). Given a key, or an alert of it, it shows
// that incident or adds a note to it (--note).
func (c *cli) incidents(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("incidents", flag.ContinueOnError)
	ack := fs.String("ack", "", "")
	note := fs.String("note", "", "")
	share := fs.Bool("share", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) > 1:
		return fmt.Errorf("one incident at a time; quote a key or note with spaces in it")
	case len(pos) == 1 && *ack != "":
		return fmt.Errorf("--ack takes the key itself: armadactl incidents --ack %q", pos[0])
	case len(pos) == 0 && *ack == "" && *note != "":
		return fmt.Errorf("--note needs an incident: its key, or one of its alerts")
	case *share && (len(pos) == 0 || *note == ""):
		return fmt.Errorf("--share goes with a note on an incident")
	}
	var list []api.Incident
	if err := c.do("GET", "/api/v1/incidents", nil, &list); err != nil {
		return err
	}
	if len(pos) == 1 {
		alert := pos[0] // of an incident that is over, say
		if i := slices.IndexFunc(list, func(in api.Incident) bool { return in.Key == pos[0] }); i >= 0 && len(list[i].AlertIDs) > 0 {
			alert = list[i].AlertIDs[0]
		}
		return c.incident(alert, *note, *share)
	}
	if *ack != "" {
		for _, in := range list {
			if in.Key != *ack {
				continue
			}
			var res api.BulkAckResult
			if err := c.do("POST", "/api/v1/alerts/ack", api.BulkAckRequest{IDs: in.AlertIDs, Note: *note}, &res); err != nil {
				return err
			}
			if c.json {
				return c.printJSON(res)
			}
			fmt.Fprintf(c.out, "Acknowledged %s.\n", plural(len(res.Acked), "alert"))
			for _, s := range res.Skipped {
				fmt.Fprintf(c.out, "  skipped %s: %s\n", s.ID, s.Reason)
			}
			return nil
		}
		return fmt.Errorf("no firing incident %q (armadactl incidents lists them)", *ack)
	}
	if c.json {
		return c.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.out, "No firing alerts.")
		return nil
	}
	for _, in := range list {
		acked := ""
		switch {
		case in.Acked == in.Alerts:
			acked = ", acknowledged"
		case in.Acked > 0:
			acked = fmt.Sprintf(", %d acknowledged", in.Acked)
		}
		fmt.Fprintf(c.out, "%-8s %s — %s, %s, started %s%s\n", in.Severity, in.Title, plural(in.Alerts, "alert"), plural(in.Devices, "device"), ago(in.StartedAt), acked)
		fmt.Fprintf(c.out, "         %s\n", in.Summary)
		if in.Devices > 1 {
			more := ""
			if in.Devices > len(in.DeviceNames) {
				more = fmt.Sprintf(" and %d more", in.Devices-len(in.DeviceNames))
			}
			fmt.Fprintf(c.out, "         devices: %s%s\n", strings.Join(in.DeviceNames, ", "), more)
		}
		fmt.Fprintf(c.out, "         key: %s\n", in.Key)
	}
	return nil
}

// incident shows the incident an alert belongs to, or adds a note to it.
func (c *cli) incident(alert, note string, share bool) error {
	path := "/api/v1/incidents/" + url.PathEscape(alert)
	if note != "" {
		var n api.IncidentNote
		if err := c.do("POST", path+"/notes", api.IncidentNoteRequest{Text: note, Shared: share}, &n); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(n)
		}
		who := "for staff only"
		if n.Shared {
			who = "the customer sees it too"
		}
		fmt.Fprintf(c.out, "Note added (%s).\n", who)
		return nil
	}
	var in api.IncidentDetail
	if err := c.do("GET", path, nil, &in); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(in)
	}
	fmt.Fprintf(c.out, "%s: %s\n%s\n\n", in.Severity, in.Title, in.Summary)
	if in.ResolvedAt != nil {
		fmt.Fprintf(c.out, "Over since %s; it started %s.\n", ago(*in.ResolvedAt), ago(in.StartedAt))
	} else {
		fmt.Fprintf(c.out, "Started %s. %d of %s still firing, %d acknowledged.\n", ago(in.StartedAt), in.Firing, plural(len(in.AlertList), "alert"), in.Acked)
	}
	if len(in.Customers) > 0 {
		fmt.Fprintf(c.out, "Customers: %s\n", strings.Join(in.Customers, ", "))
	}
	if in.DeploymentID != "" {
		fmt.Fprintf(c.out, "Rollout: %s\n", in.DeploymentID)
	}
	if in.RunbookURL != "" {
		do := in.RunbookURL
		if strings.HasPrefix(do, "/") { // one of the server's own pages
			do = strings.TrimRight(c.server, "/") + do
		}
		fmt.Fprintf(c.out, "What to do: %s\n", do)
	}
	if len(in.Affected) > 0 {
		fmt.Fprintf(c.out, "\nDevices (%d):\n", in.Devices)
		for i, d := range in.Affected {
			if i == 20 {
				fmt.Fprintf(c.out, "  and %d more\n", max(in.Devices, len(in.Affected))-i)
				break
			}
			state := ""
			if d.Recovered && in.ResolvedAt == nil {
				state = "  (recovered)"
			}
			fmt.Fprintf(c.out, "  %s  %s%s\n", d.Name, d.ID, state)
		}
	}
	if len(in.Common) > 0 {
		fmt.Fprintf(c.out, "\nWhat they share (not necessarily the cause):\n")
		for _, t := range in.Common {
			name := t.Kind
			if t.Name != "" && t.Name != t.Kind {
				name += " " + t.Name
			}
			fmt.Fprintf(c.out, "  %s = %s: %d of %d affected, %d of %d others\n", name, t.Value, t.Affected, len(in.Affected), t.Others, in.Compared)
		}
	}
	if len(in.Before) > 0 {
		fmt.Fprintf(c.out, "\nBefore it started:\n")
		for _, b := range in.Before {
			fmt.Fprintf(c.out, "  %s  %s", b.Time.Local().Format("2006-01-02 15:04"), b.Title)
			if b.Devices > 0 && len(in.Affected) > 1 {
				fmt.Fprintf(c.out, ", on %d of the devices", b.Devices)
			}
			if b.Actor != "" {
				fmt.Fprintf(c.out, " (%s)", b.Actor)
			}
			fmt.Fprintln(c.out)
		}
	}
	if len(in.Notes) > 0 {
		fmt.Fprintf(c.out, "\nNotes:\n")
		for _, n := range in.Notes {
			shared := ""
			if n.Shared {
				shared = ", shared with the customer"
			}
			fmt.Fprintf(c.out, "  %s  %s%s\n    %s\n", n.At.Local().Format("2006-01-02 15:04"), n.Author, shared, strings.ReplaceAll(n.Text, "\n", "\n    "))
		}
	}
	return nil
}
