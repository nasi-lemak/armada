package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) history(verb string, args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	rng := fs.String("range", "24h", "")
	check := fs.String("check", "", "")
	channel := fs.String("channel", "", "")
	asCSV := fs.Bool("csv", false, "")
	var labels multiFlag
	fs.Var(&labels, "label", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var series []api.HistorySeries
	if verb == "checks" {
		var names []struct {
			Name    string `json:"name"`
			Devices int    `json:"devices"`
		}
		if err := c.do("GET", "/api/v1/history/checks", nil, &names); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(names)
		}
		var rows [][]string
		for _, n := range names {
			rows = append(rows, []string{n.Name, strconv.Itoa(n.Devices)})
		}
		c.table("CHECK\tDEVICES", rows)
		return nil
	}
	if verb == "compare" {
		if *check == "" {
			return errors.New("--check is required; list the names with: armadactl history checks")
		}
		q := url.Values{"check": {*check}, "range": {*rng}, "channel": {*channel}}
		for _, l := range labels {
			q.Add("label", l)
		}
		var resp struct {
			Matching int                 `json:"matching"`
			Series   []api.HistorySeries `json:"series"`
		}
		if err := c.do("GET", "/api/v1/history/compare?"+q.Encode(), nil, &resp); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(resp)
		}
		series = resp.Series
		if !*asCSV && resp.Matching > len(series) {
			defer fmt.Fprintf(c.out, "\n%d devices have this check; showing the %d that need attention most.\n", resp.Matching, len(series))
		}
	} else {
		if verb == "" {
			return errors.New("usage: armadactl history <device-id> [--range 7d] [--csv]")
		}
		var h api.DeviceHistory
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(verb)+"/history?range="+url.QueryEscape(*rng), nil, &h); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(h)
		}
		for _, sr := range h.Series {
			if *check == "" || sr.Name == *check {
				series = append(series, sr)
			}
		}
	}
	_ = pos
	if *asCSV {
		w := csv.NewWriter(c.out)
		w.Write([]string{"device", "series", "unit", "time", "value", "min", "max", "status"})
		for _, sr := range series {
			dev := sr.DeviceName
			if dev == "" {
				dev = verb
			}
			for _, p := range sr.Points {
				w.Write([]string{dev, sr.Name, sr.Unit, time.Unix(p.T, 0).UTC().Format(time.RFC3339), num(p.V), num(p.Min), num(p.Max), p.S})
			}
		}
		w.Flush()
		return w.Error()
	}
	var rows [][]string
	for _, sr := range series {
		name := sr.Name
		if sr.DeviceName != "" {
			name = sr.DeviceName
		}
		now, lo, hi := "-", "-", "-"
		var mn, mx *float64
		for _, p := range sr.Points {
			for _, v := range []*float64{p.V, p.Min, p.Max} {
				if v == nil {
					continue
				}
				if mn == nil || *v < *mn {
					mn = v
				}
				if mx == nil || *v > *mx {
					mx = v
				}
			}
			if p.V != nil {
				now = num(p.V)
			}
		}
		if mn != nil {
			lo, hi = num(mn), num(mx)
		}
		avail := "-"
		if sr.Availability != nil {
			avail = fmt.Sprintf("%.1f%%", *sr.Availability*100)
			if sr.Name == "online" {
				avail += " up"
			} else {
				avail += " ok"
			}
		}
		rows = append(rows, []string{name, now, lo, hi, sr.Unit, avail, strconv.Itoa(len(sr.Points))})
	}
	c.table("SERIES\tLATEST\tMIN\tMAX\tUNIT\tAVAILABILITY\tPOINTS", rows)
	return nil
}

func num(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}
