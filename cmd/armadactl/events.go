package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) events(args []string) error {
	if len(args) > 0 && args[0] == "" {
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "verify" {
		var st api.EventChainStatus
		if err := c.do("POST", "/api/v1/events/integrity", nil, &st); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(st)
		}
		if !st.Intact {
			fmt.Fprintf(c.out, "BROKEN: %s\n", st.Problem)
			return errors.New("the activity log's hash chain is broken")
		}
		fmt.Fprintf(c.out, "intact: %d events checked (the chain starts after event %d)\nnewest: event %d %s\n", st.Checked, st.StartsAfterID, st.HeadID, st.HeadHash)
		if st.Unchained > 0 {
			fmt.Fprintf(c.out, "%d older events were recorded before the chain existed\n", st.Unchained)
		}
		return nil
	}
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	device := fs.String("device", "", "")
	deployment := fs.String("deployment", "", "")
	typ := fs.String("type", "", "")
	actor := fs.String("actor", "", "")
	search := fs.String("search", "", "")
	since := fs.String("since", "", "")
	until := fs.String("until", "", "")
	limit := fs.Int("limit", 50, "")
	asCSV := fs.Bool("csv", false, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	q := url.Values{}
	for k, v := range map[string]string{"device_id": *device, "deployment_id": *deployment, "type": *typ, "actor": *actor,
		"q": *search, "since": *since, "until": *until} {
		if v != "" {
			q.Set(k, v)
		}
	}
	// Dates are local days; send exact times so the server needn't know our zone.
	for _, d := range []struct {
		key, v string
		end    bool
	}{{"since", *since, false}, {"until", *until, true}} {
		if t, err := time.ParseInLocation("2006-01-02", d.v, time.Local); err == nil {
			if d.end {
				t = t.AddDate(0, 0, 1)
			}
			q.Set(d.key, t.Format(time.RFC3339))
		}
	}
	if *asCSV {
		q.Set("format", "csv")
		limitSet := false
		fs.Visit(func(f *flag.Flag) { limitSet = limitSet || f.Name == "limit" })
		if limitSet { // only an explicit --limit caps the export
			q.Set("limit", strconv.Itoa(*limit))
		}
		return c.download("/api/v1/events?"+q.Encode(), c.out)
	}
	q.Set("limit", strconv.Itoa(*limit))
	var evs []api.Event
	if err := c.do("GET", "/api/v1/events?"+q.Encode(), nil, &evs); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(evs)
	}
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		who := e.Actor
		if who == "" {
			who = "system"
		}
		fmt.Fprintf(c.out, "%s  %-22s %-18s %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Type, who, e.Message)
	}
	return nil
}
