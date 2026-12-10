package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// notifications shows the alert notification outbox and retries dead letters.
func (c *cli) notifications(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		fs := flag.NewFlagSet("notifications list", flag.ContinueOnError)
		status := fs.String("status", "", "")
		channel := fs.String("channel", "", "")
		limit := fs.Int("limit", 50, "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *channel != "" {
			q.Set("channel", *channel)
		}
		q.Set("limit", fmt.Sprint(*limit))
		var ds []api.NotificationDelivery
		if err := c.do("GET", "/api/v1/notifications?"+q.Encode(), nil, &ds); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ds)
		}
		if len(ds) == 0 {
			fmt.Fprintln(c.out, "no notifications")
			return nil
		}
		var rows [][]string
		for _, d := range ds {
			rows = append(rows, []string{fmt.Sprint(d.ID), d.ChannelName, d.Notification.Status + " " + d.Notification.Rule,
				deliveryState(d.Status, d.Attempts, d.NextAttemptAt), ago(d.CreatedAt), d.LastError})
		}
		c.table("ID\tCHANNEL\tNOTIFICATION\tSTATE\tQUEUED\tLAST ERROR", rows)
		return nil
	case "show", "get":
		if len(args) != 1 {
			return errors.New("usage: notifications show <id>")
		}
		var d api.NotificationDelivery
		if err := c.do("GET", "/api/v1/notifications/"+url.PathEscape(args[0]), nil, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "notification %d to %s: %s\n", d.ID, d.ChannelName, deliveryState(d.Status, d.Attempts, d.NextAttemptAt))
		fmt.Fprintf(c.out, "  %s %s: %s\n", d.Notification.Status, d.Notification.Rule, d.Notification.Summary)
		fmt.Fprintf(c.out, "  queued %s, gives up %s\n", d.CreatedAt.Local().Format(time.DateTime), d.GiveUpAt.Local().Format(time.DateTime))
		c.printAttempts(d.History)
		return nil
	case "retry":
		if len(args) != 1 {
			return errors.New("usage: notifications retry <id>")
		}
		var d api.NotificationDelivery
		if err := c.do("POST", "/api/v1/notifications/"+url.PathEscape(args[0])+"/retry", nil, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "notification %d to %s will be sent again now\n", d.ID, d.ChannelName)
		return nil
	}
	return fmt.Errorf("unknown notifications command %q", verb)
}

func (c *cli) printAttempts(history []api.DeliveryAttempt) {
	for _, h := range history {
		what := "delivered"
		switch {
		case h.Note != "":
			what = h.Note
		case h.Error != "":
			what = "failed: " + h.Error
		}
		fmt.Fprintf(c.out, "  %s  %5dms  %s\n", h.At.Local().Format(time.DateTime), h.DurationMS, what)
	}
}

// deliveryState describes an outbox entry (a notification or a webhook
// delivery).
func deliveryState(status string, attempts int, next *time.Time) string {
	switch status {
	case api.DeliveryPending:
		if attempts == 0 {
			return "waiting"
		}
		s := fmt.Sprintf("retrying (%d failed)", attempts)
		if next != nil {
			s += ", next " + next.Local().Format(time.TimeOnly)
		}
		return s
	case api.DeliveryDead:
		return fmt.Sprintf("GAVE UP after %d attempt(s)", attempts)
	}
	return status
}
