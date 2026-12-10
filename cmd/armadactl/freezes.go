package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// freezes lists, creates and lifts rollout freezes.
func (c *cli) freezes(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var l api.FreezeList
		if err := c.do("GET", "/api/v1/freezes", nil, &l); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(l)
		}
		lim := "no fleet limit"
		if l.Limits.MaxConcurrent > 0 {
			lim = fmt.Sprintf("at most %d at once", l.Limits.MaxConcurrent)
		}
		var per []string
		for k, n := range l.Limits.PerLabel {
			per = append(per, fmt.Sprintf("%d per %s", n, k))
		}
		sort.Strings(per)
		if len(per) > 0 {
			lim += ", " + strings.Join(per, ", ")
		}
		fmt.Fprintf(c.out, "devices updating: %d (%s)\n", l.Limits.InFlight, lim)
		if len(l.Freezes) == 0 {
			fmt.Fprintln(c.out, "no freezes")
			return nil
		}
		var rows [][]string
		for _, f := range l.Freezes {
			rows = append(rows, []string{f.ID, freezeScope(f), freezeState(f), f.CreatedBy, ago(f.CreatedAt), f.Reason})
		}
		c.table("ID\tSCOPE\tSTATE\tBY\tSINCE\tREASON", rows)
		return nil
	case "create", "add", "freeze":
		fs := flag.NewFlagSet("freezes create", flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		channel := fs.String("channel", "", "")
		group := fs.String("group", "", "")
		forDur := fs.Duration("for", 0, "")
		var devices, labels multiFlag
		fs.Var(&devices, "device", "")
		fs.Var(&labels, "label", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		req := api.CreateFreezeRequest{Reason: *reason, Selector: api.Selector{Channel: *channel, Group: *group, DeviceIDs: devices}}
		var err error
		if req.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		if *forDur > 0 {
			end := time.Now().Add(*forDur)
			req.EndsAt = &end
		}
		var f api.RolloutFreeze
		if err := c.do("POST", "/api/v1/freezes", req, &f); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(f)
		}
		fmt.Fprintf(c.out, "froze %s (%s); lift with: armadactl freezes lift %s\n", freezeScope(&f), f.ID, f.ID)
		return nil
	case "lift", "unfreeze", "end":
		if len(args) != 1 {
			return errors.New("usage: freezes lift <id>")
		}
		var f api.RolloutFreeze
		if err := c.do("POST", "/api/v1/freezes/"+url.PathEscape(args[0])+"/lift", nil, &f); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(f)
		}
		fmt.Fprintf(c.out, "lifted the freeze on %s\n", freezeScope(&f))
		return nil
	}
	return fmt.Errorf("unknown freezes command %q (list, create, lift)", verb)
}

func freezeScope(f *api.RolloutFreeze) string {
	if f.FleetWide() {
		return "all rollouts"
	}
	var parts []string
	if f.Selector.Channel != "" {
		parts = append(parts, "channel="+f.Selector.Channel)
	}
	if f.Selector.Group != "" {
		parts = append(parts, "group="+f.Selector.Group)
	}
	var keys []string
	for k := range f.Selector.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+f.Selector.Labels[k])
	}
	if n := len(f.Selector.DeviceIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d device(s)", n))
	}
	return strings.Join(parts, " ")
}

func freezeState(f *api.RolloutFreeze) string {
	switch {
	case f.LiftedAt != nil:
		return "lifted by " + f.LiftedBy
	case !f.Active:
		return "ended"
	case f.EndsAt != nil:
		return "until " + f.EndsAt.Local().Format(time.DateTime)
	}
	return "active"
}
