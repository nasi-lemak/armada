package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// attention prints what needs someone now, most urgent first, with what
// to do next. It exits non-zero when anything is critical (or, with
// --strict, when anything is listed), so it can drive a monitoring check.
func (c *cli) attention(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("attention", flag.ContinueOnError)
	strict := fs.Bool("strict", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var a api.Attention
	if err := c.do("GET", "/api/v1/attention", nil, &a); err != nil {
		return err
	}
	critical := 0
	for _, it := range a.Items {
		if it.Severity == api.AttentionCritical {
			critical++
		}
	}
	if c.json {
		if err := c.printJSON(a); err != nil {
			return err
		}
	} else if len(a.Items) == 0 {
		fmt.Fprintln(c.out, "Nothing needs attention.")
	} else {
		mark := map[string]string{api.AttentionCritical: "✗", api.AttentionWarning: "!", api.AttentionInfo: "·"}
		for _, it := range a.Items {
			fmt.Fprintf(c.out, "%s %-8s %s\n", mark[it.Severity], it.Severity, it.Title)
			if it.Detail != "" {
				fmt.Fprintf(c.out, "           %s\n", it.Detail)
			}
			if len(it.Customers) > 0 {
				fmt.Fprintf(c.out, "           %ss: %s\n", labelOr(a.CustomerLabel), strings.Join(it.Customers, ", "))
			}
			fmt.Fprintf(c.out, "           → %s\n", it.Action)
		}
		if len(a.Customers) > 1 {
			fmt.Fprintf(c.out, "\n%-20s %8s %8s %9s %7s %9s\n", "Most affected", "devices", "offline", "critical", "alerts", "identity")
			for _, cu := range a.Customers {
				name := cu.Customer
				if name == "" {
					name = "(no " + labelOr(a.CustomerLabel) + ")"
				}
				fmt.Fprintf(c.out, "%-20s %8d %8d %9d %7d %9d\n", name, cu.Devices, cu.Offline, cu.HealthCritical, cu.Alerts, cu.Identity)
			}
		}
	}
	switch {
	case critical > 0:
		return fmt.Errorf("%s", plural(critical, "critical item"))
	case *strict && len(a.Items) > 0:
		return fmt.Errorf("%s (--strict)", plural(len(a.Items), "item"))
	}
	return nil
}

func labelOr(l string) string {
	if l == "" {
		return "customer"
	}
	return l
}
