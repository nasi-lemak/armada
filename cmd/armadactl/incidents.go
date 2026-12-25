package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// incidents lists firing alerts grouped into incidents, or acknowledges
// every alert of one (--ack KEY).
func (c *cli) incidents(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("incidents", flag.ContinueOnError)
	ack := fs.String("ack", "", "")
	note := fs.String("note", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var list []api.Incident
	if err := c.do("GET", "/api/v1/incidents", nil, &list); err != nil {
		return err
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
