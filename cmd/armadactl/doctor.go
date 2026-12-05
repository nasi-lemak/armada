package main

import (
	"flag"
	"fmt"

	"github.com/nasi-lemak/armada/internal/api"
)

// doctor prints the server's setup check: what it's missing before it runs
// a real fleet. It fails when something must be fixed now (or, with
// --strict, also on warnings), so it can gate a deploy script.
func (c *cli) doctor(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	strict := fs.Bool("strict", false, "")
	quiet := fs.Bool("quiet", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var rep api.SetupReport
	if err := c.do("GET", "/api/v1/setup-check", nil, &rep); err != nil {
		return err
	}
	if c.json {
		if err := c.printJSON(rep); err != nil {
			return err
		}
	} else {
		mark := map[string]string{api.SetupOK: "✓", api.SetupInfo: "·", api.SetupWarn: "!", api.SetupFail: "✗"}
		for _, ch := range rep.Checks {
			if *quiet && (ch.Status == api.SetupOK || ch.Status == api.SetupInfo) {
				continue
			}
			fmt.Fprintf(c.out, "%s %-22s %s\n", mark[ch.Status], ch.Title, ch.Detail)
			if ch.Fix != "" && ch.Status != api.SetupOK {
				fmt.Fprintf(c.out, "  %-22s → %s\n", "", ch.Fix)
			}
		}
		fmt.Fprintf(c.out, "\n%d to fix now, %d to fix soon, %d fine\n", rep.Fail, rep.Warn, rep.OK)
	}
	switch {
	case rep.Fail > 0:
		return fmt.Errorf("%s to fix now", plural(rep.Fail, "setup problem"))
	case *strict && rep.Warn > 0:
		return fmt.Errorf("%s (--strict)", plural(rep.Warn, "setup warning"))
	}
	return nil
}

func plural(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}
