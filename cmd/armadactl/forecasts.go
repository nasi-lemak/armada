package main

import (
	"flag"
	"fmt"
	"math"

	"github.com/nasi-lemak/armada/internal/api"
)

// forecasts lists what is heading for a limit at the current rate (disk
// full, out of memory, storage worn out, too hot), soonest first.
func (c *cli) forecasts(args []string) error {
	fs := flag.NewFlagSet("forecasts", flag.ContinueOnError)
	device := fs.String("device", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	path := "/api/v1/forecasts"
	if *device != "" {
		path = "/api/v1/devices/" + *device + "/forecasts"
	}
	var out api.Forecasts
	if err := c.do("GET", path, nil, &out); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(out)
	}
	if len(out.Forecasts) == 0 {
		fmt.Fprintln(c.out, "Nothing is heading for a limit at the current rate.")
		return nil
	}
	fmt.Fprintf(c.out, "%-20s %-26s %-17s %9s %-8s %s\n", "DEVICE", "CHECK", "PREDICTED", "IN", "SEVERITY", "NOW, RATE (BASED ON)")
	for _, f := range out.Forecasts {
		fmt.Fprintf(c.out, "%-20s %-26s %-17s %9s %-8s %s, +%s/day (%s)\n", f.DeviceName, f.Check, f.What, days(f.Days), f.Severity,
			withUnit(f.Current, f.Unit), withUnit(f.RatePerDay, rateUnit(f.Unit)), days(f.BasisDays))
	}
	return nil
}

func days(d float64) string {
	switch n := math.Round(d); {
	case d < 1:
		return "<1 day"
	case n == 1:
		return "1 day"
	default:
		return fmt.Sprintf("%.0f days", n)
	}
}

func withUnit(v float64, unit string) string {
	switch {
	case unit == "":
		return fmt.Sprintf("%g", v)
	case unit[0] == '%':
		return fmt.Sprintf("%g%s", v, unit)
	default:
		return fmt.Sprintf("%g %s", v, unit)
	}
}

func rateUnit(u string) string {
	if u != "" && u[0] == '%' {
		return "%"
	}
	return u
}
