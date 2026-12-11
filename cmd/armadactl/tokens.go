package main

import (
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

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
