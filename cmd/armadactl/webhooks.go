package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) webhooks(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var hooks []api.EventHook
		if err := c.do("GET", "/api/v1/event-hooks", nil, &hooks); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(hooks)
		}
		if len(hooks) == 0 {
			fmt.Fprintln(c.out, "no event webhooks")
			return nil
		}
		for _, h := range hooks {
			state := "on"
			if !h.Enabled {
				state = "off"
			}
			types := "all events"
			if len(h.Types) > 0 {
				types = strings.Join(h.Types, " ")
			}
			last := "nothing sent yet"
			if d := h.LastDelivery; d != nil {
				last = fmt.Sprintf("last %s %s", map[bool]string{true: "delivered", false: "FAILED"}[d.OK], d.EventType)
				if d.Error != "" {
					last += ": " + d.Error
				}
			}
			fmt.Fprintf(c.out, "%s  %-16s %-3s %-40s %-24s %s\n", h.ID, h.Name, state, h.URL, types, last)
			if h.DisabledReason != "" {
				fmt.Fprintf(c.out, "    %s\n", h.DisabledReason)
			}
		}
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("webhooks create", flag.ContinueOnError)
		name := fs.String("name", "", "")
		u := fs.String("url", "", "")
		types := fs.String("types", "", "")
		secret := fs.String("secret", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *name == "" || *u == "" {
			return errors.New("usage: webhooks create --name N --url https://... [--types device.*,alert.*] [--secret S]")
		}
		h := api.EventHook{Name: *name, URL: *u, Secret: *secret, Enabled: true}
		if *types != "" {
			h.Types = strings.FieldsFunc(*types, func(r rune) bool { return r == ',' || r == ' ' })
		}
		var out api.EventHook
		if err := c.do("POST", "/api/v1/event-hooks", h, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "created %s\nsigning secret (shown once): %s\n", out.ID, out.Secret)
		return nil
	case "deliveries":
		fs := flag.NewFlagSet("webhooks deliveries", flag.ContinueOnError)
		status := fs.String("status", "", "")
		limit := fs.Int("limit", 50, "")
		rest, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(rest) < 1 || len(rest) > 2 {
			return errors.New("usage: webhooks deliveries ID [DELIVERY] [--status pending|delivered|dead] [--limit 50]")
		}
		base := "/api/v1/event-hooks/" + url.PathEscape(rest[0]) + "/deliveries"
		if len(rest) == 2 {
			var d api.EventHookDelivery
			if err := c.do("GET", base+"/"+url.PathEscape(rest[1]), nil, &d); err != nil {
				return err
			}
			if c.json {
				return c.printJSON(d)
			}
			fmt.Fprintf(c.out, "delivery %d of event %d (%s) to %s: %s\n", d.ID, d.EventID, d.EventType, d.HookName,
				deliveryState(d.Status, d.Attempts, d.NextAttemptAt))
			fmt.Fprintf(c.out, "  queued %s, gives up %s\n", d.CreatedAt.Local().Format(time.DateTime), d.GiveUpAt.Local().Format(time.DateTime))
			c.printAttempts(d.History)
			return nil
		}
		q := url.Values{"limit": {fmt.Sprint(*limit)}}
		if *status != "" {
			q.Set("status", *status)
		}
		var ds []api.EventHookDelivery
		if err := c.do("GET", base+"?"+q.Encode(), nil, &ds); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ds)
		}
		if len(ds) == 0 {
			fmt.Fprintln(c.out, "no deliveries")
			return nil
		}
		var rows [][]string
		for _, d := range ds {
			rows = append(rows, []string{fmt.Sprint(d.ID), fmt.Sprint(d.EventID), d.EventType,
				deliveryState(d.Status, d.Attempts, d.NextAttemptAt), ago(d.CreatedAt), d.LastError})
		}
		c.table("ID\tEVENT\tTYPE\tSTATE\tQUEUED\tLAST ERROR", rows)
		return nil
	case "retry":
		if len(args) < 1 || len(args) > 2 {
			return errors.New("usage: webhooks retry ID [DELIVERY]   (without DELIVERY: every delivery given up on)")
		}
		path := "/api/v1/event-hooks/" + url.PathEscape(args[0]) + "/deliveries/retry"
		if len(args) == 2 {
			path = "/api/v1/event-hooks/" + url.PathEscape(args[0]) + "/deliveries/" + url.PathEscape(args[1]) + "/retry"
		}
		var res api.HookRetryResult
		if err := c.do("POST", path, nil, &res); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(res)
		}
		fmt.Fprintf(c.out, "%d delivery(s) will be sent again now\n", res.Retried)
		return nil
	case "test", "delete", "rm", "enable", "disable", "rotate-secret":
		if len(args) != 1 {
			return fmt.Errorf("usage: webhooks %s ID", verb)
		}
		id := url.PathEscape(args[0])
		switch verb {
		case "test":
			var res struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if err := c.do("POST", "/api/v1/event-hooks/"+id+"/test", nil, &res); err != nil {
				return err
			}
			if !res.OK {
				return errors.New("test delivery failed: " + res.Error)
			}
			fmt.Fprintln(c.out, "test delivered")
			return nil
		case "delete", "rm":
			return c.do("DELETE", "/api/v1/event-hooks/"+id, nil, nil)
		}
		var hooks []api.EventHook
		if err := c.do("GET", "/api/v1/event-hooks", nil, &hooks); err != nil {
			return err
		}
		for _, h := range hooks {
			if h.ID != args[0] {
				continue
			}
			switch verb {
			case "enable", "disable":
				h.Enabled = verb == "enable"
			case "rotate-secret":
				h.RotateSecret = true
			}
			var out api.EventHook
			if err := c.do("PUT", "/api/v1/event-hooks/"+id, h, &out); err != nil {
				return err
			}
			if out.Secret != "" {
				fmt.Fprintf(c.out, "new signing secret (shown once): %s\n", out.Secret)
			}
			return nil
		}
		return fmt.Errorf("no event webhook %s", args[0])
	}
	return fmt.Errorf("unknown webhooks command %q", verb)
}
