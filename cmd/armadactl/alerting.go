package main

import (
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) monitors(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var ms []api.Monitor
		if err := c.do("GET", "/api/v1/monitors", nil, &ms); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ms)
		}
		var rows [][]string
		for _, m := range ms {
			target := m.Check.Target
			if m.Check.Type == "command" {
				target = strings.Join(m.Check.Command, " ")
			}
			state := "enabled"
			if !m.Enabled {
				state = "disabled"
			}
			rows = append(rows, []string{m.ID, m.Name, m.Check.Type, target, fmtLabels(m.Selector.Labels), state})
		}
		c.table("ID\tNAME\tTYPE\tTARGET\tDEVICES\tSTATE", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("monitors create", flag.ContinueOnError)
		m := api.Monitor{Enabled: true}
		fs.StringVar(&m.Name, "name", "", "")
		fs.StringVar(&m.Check.Type, "type", "", "")
		fs.StringVar(&m.Check.Target, "target", "", "")
		fs.StringVar(&m.Check.Contains, "contains", "", "")
		fs.IntVar(&m.Check.IntervalSeconds, "interval", 60, "")
		fs.IntVar(&m.Check.TimeoutSeconds, "timeout", 0, "")
		fs.IntVar(&m.Check.WarnMs, "warn-ms", 0, "")
		var labels multiFlag
		fs.Var(&labels, "label", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if m.Check.Type == "command" {
			m.Check.Command = pos
		}
		if m.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		var out api.Monitor
		if err := c.do("POST", "/api/v1/monitors", m, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "monitor %s created; matching devices start running it on their next check-in\n", out.ID)
		return nil
	case "delete", "rm":
		return c.simpleDelete("monitor", "/api/v1/monitors/", args)
	}
	return fmt.Errorf("unknown monitors command %q", verb)
}

func (c *cli) channels(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var chs []api.NotificationChannel
		if err := c.do("GET", "/api/v1/channels", nil, &chs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(chs)
		}
		var rows [][]string
		for _, ch := range chs {
			dest := ""
			switch {
			case ch.Webhook != nil:
				dest = ch.Webhook.URL
			case ch.Slack != nil:
				dest = ch.Slack.WebhookURL
			case ch.Email != nil:
				dest = strings.Join(ch.Email.To, ", ")
			}
			rows = append(rows, []string{ch.ID, ch.Name, forText(ch.ClientScope), ch.Type, dest})
		}
		c.table("ID\tNAME\tFOR\tTYPE\tDESTINATION", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("channels create", flag.ContinueOnError)
		name := fs.String("name", "", "")
		typ := fs.String("type", "", "")
		u := fs.String("url", "", "")
		secret := fs.String("secret", "", "")
		tpl := fs.String("template", "", "")
		host := fs.String("smtp-host", "", "")
		port := fs.Int("smtp-port", 587, "")
		user := fs.String("smtp-user", "", "")
		pass := fs.String("smtp-password", "", "")
		from := fs.String("from", "", "")
		var headers, to, client, members multiFlag
		fs.Var(&headers, "header", "")
		fs.Var(&to, "to", "")
		fs.Var(&client, "client", "")
		fs.Var(&members, "member", "")
		start := fs.String("start", "", "")
		shiftDays := fs.Int("shift-days", 7, "")
		handover := fs.String("handover", "09:00", "")
		tz := fs.String("tz", "UTC", "")
		activeHours := fs.String("active-hours", "", "")
		activeDays := fs.String("active-days", "", "")
		criticalAnytime := fs.Bool("critical-anytime", false, "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		ch := api.NotificationChannel{Name: *name, Type: *typ}
		if *activeHours != "" || *activeDays != "" {
			ch.Schedule = &api.ChannelSchedule{Hours: *activeHours, Days: strings.FieldsFunc(*activeDays, func(r rune) bool { return r == ',' || r == ' ' }),
				TimeZone: *tz, CriticalAnytime: *criticalAnytime}
		}
		cl, err := labelsOf(client)
		if err != nil {
			return err
		}
		ch.ClientScope.Labels = cl
		switch *typ {
		case "webhook":
			hm := map[string]string{}
			for _, hd := range headers {
				k, v, ok := strings.Cut(hd, ":")
				if !ok {
					return fmt.Errorf("header %q must be \"Name: value\"", hd)
				}
				hm[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
			ch.Webhook = &api.WebhookConfig{URL: *u, Secret: *secret, Headers: hm, BodyTemplate: *tpl}
		case "slack":
			ch.Slack = &api.SlackConfig{WebhookURL: *u}
		case "email":
			ch.Email = &api.EmailConfig{Host: *host, Port: *port, Username: *user, Password: *pass, From: *from, To: to}
		case "rotation":
			ch.Rotation = &api.Rotation{Members: members, Start: *start, ShiftDays: *shiftDays, HandoverAt: *handover, TimeZone: *tz}
		}
		var out api.NotificationChannel
		if err := c.do("POST", "/api/v1/channels", ch, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "channel %s created; try it with: armadactl channels test %s\n", out.ID, out.ID)
		return nil
	case "test":
		if err := need(args, 1, "channel id"); err != nil {
			return err
		}
		if err := c.do("POST", "/api/v1/channels/"+url.PathEscape(args[0])+"/test", nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "test notification delivered")
		return nil
	case "delete", "rm":
		return c.simpleDelete("channel", "/api/v1/channels/", args)
	}
	return fmt.Errorf("unknown channels command %q", verb)
}

func (c *cli) rules(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var rs []api.AlertRule
		if err := c.do("GET", "/api/v1/alert-rules", nil, &rs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rs)
		}
		var rows [][]string
		for _, r := range rs {
			state := "enabled"
			if !r.Enabled {
				state = "disabled"
			}
			rows = append(rows, []string{r.ID, r.Name, forText(r.ClientScope), r.Condition, fmtLabels(r.Selector.Labels), strings.Join(r.Channels, ","), state})
		}
		c.table("ID\tNAME\tFOR\tCONDITION\tDEVICES\tCHANNELS\tSTATE", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("rules create", flag.ContinueOnError)
		r := api.AlertRule{Enabled: true}
		fs.StringVar(&r.Name, "name", "", "")
		fs.StringVar(&r.Condition, "condition", "", "")
		fs.StringVar(&r.MinSeverity, "min-severity", "", "")
		fs.IntVar(&r.OfflineMinutes, "offline-minutes", 0, "")
		fs.IntVar(&r.ForMinutes, "for-minutes", 0, "")
		fs.IntVar(&r.RepeatMinutes, "repeat-minutes", 0, "")
		fs.IntVar(&r.WithinDays, "within-days", 0, "")
		noResolved := fs.Bool("no-resolved", false, "")
		var labels, chans, kinds, client multiFlag
		fs.Var(&labels, "label", "")
		fs.Var(&chans, "channel", "")
		fs.Var(&kinds, "kind", "")
		fs.Var(&client, "client", "")
		var escalate multiFlag
		fs.Var(&escalate, "escalate", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var err error
		if r.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		if r.ClientScope.Labels, err = labelsOf(client); err != nil {
			return err
		}
		r.Channels, r.CheckKinds, r.NotifyResolved = chans, kinds, !*noResolved
		for _, e := range escalate {
			parts := strings.SplitN(e, ":", 3)
			mins, err := strconv.Atoi(parts[0])
			if len(parts) < 2 || err != nil {
				return fmt.Errorf("--escalate %q: use MINUTES:CHANNEL[:LABEL], e.g. 15:chn_abc:L2", e)
			}
			st := api.EscalationStep{AfterMinutes: mins, Channels: []string{parts[1]}}
			if len(parts) == 3 {
				st.Label = parts[2]
			}
			r.Escalation = append(r.Escalation, st)
		}
		var out api.AlertRule
		if err := c.do("POST", "/api/v1/alert-rules", r, &out); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.out, "rule %s created\n", out.ID)
		return nil
	case "delete", "rm":
		return c.simpleDelete("rule", "/api/v1/alert-rules/", args)
	}
	return fmt.Errorf("unknown rules command %q", verb)
}

func (c *cli) alerts(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("alerts", flag.ContinueOnError)
	firing := fs.Bool("firing", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	q := ""
	if *firing {
		q = "?status=firing"
	}
	var as []api.Alert
	if err := c.do("GET", "/api/v1/alerts"+q, nil, &as); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(as)
	}
	var rows [][]string
	for _, a := range as {
		note := ""
		switch {
		case a.AckedAt != nil:
			note = "acked by " + a.AckedBy
			if a.AckNote != "" {
				note += ": " + a.AckNote
			}
		case a.InMaintenance:
			note = "in maintenance"
		}
		rows = append(rows, []string{a.ID, a.Status, a.Severity, a.RuleName, firstLine(a.Summary), ago(a.StartedAt), note})
	}
	c.table("ID\tSTATUS\tSEVERITY\tRULE\tSUMMARY\tSINCE\tNOTE", rows)
	return nil
}

func (c *cli) ackAlert(verb string, args []string) error {
	fs := flag.NewFlagSet("alerts "+verb, flag.ContinueOnError)
	note := fs.String("note", "", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "alert id"); err != nil {
		return err
	}
	var a api.Alert
	if err := c.do("POST", "/api/v1/alerts/"+pos[0]+"/"+verb, api.AckRequest{Note: *note}, &a); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(a)
	}
	fmt.Fprintf(c.out, "%sed: %s\n", verb, a.RuleName+" — "+firstLine(a.Summary))
	return nil
}
