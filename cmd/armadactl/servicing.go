package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

var intervalRe = regexp.MustCompile(`^(\d+)\s*(day|week|month|year)s?$`)

// parseInterval reads "6months", "6 months" or "1year".
func parseInterval(s string) (int, string, error) {
	m := intervalRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return 0, "", fmt.Errorf("--every %q: use a number of days, weeks, months or years, e.g. 6months", s)
	}
	n, err := strconv.Atoi(m[1])
	return n, m[2] + "s", err
}

func describeEvery(p *api.ServicePlan) string {
	if p.Every == 1 {
		return "every " + strings.TrimSuffix(p.Unit, "s")
	}
	return fmt.Sprintf("every %d %s", p.Every, p.Unit)
}

func dueText(it api.ServiceItem) string {
	switch {
	case it.DaysLeft < 0:
		return plural(-it.DaysLeft, "day") + " overdue"
	case it.DaysLeft == 0:
		return "today"
	}
	return "in " + plural(it.DaysLeft, "day")
}

// service lists what is due for servicing, manages service plans and
// records work.
func (c *cli) service(verb string, args []string) error {
	switch verb {
	case "", "due":
		return c.serviceDue(args)
	case "plans":
		return c.servicePlans()
	case "plan-create", "create-plan":
		return c.createServicePlan(args)
	case "plan-enable", "plan-disable":
		if err := need(args, 1, "service plan"); err != nil {
			return err
		}
		pl, err := c.servicePlan(args[0])
		if err != nil {
			return err
		}
		pl.Enabled = verb == "plan-enable"
		if err := c.do("PUT", "/api/v1/service-plans/"+pl.ID, pl, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%s %sd\n", pl.Name, strings.TrimPrefix(verb, "plan-"))
		return nil
	case "plan-delete":
		if err := need(args, 1, "service plan"); err != nil {
			return err
		}
		pl, err := c.servicePlan(args[0])
		if err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/service-plans/"+pl.ID, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "deleted %s\n", pl.Name)
		return nil
	case "done", "record":
		return c.serviceDone(args)
	case "postpone":
		return c.servicePostpone(args)
	case "history":
		return c.serviceHistory(args)
	case "record-delete":
		return c.simpleDelete("service record", "/api/v1/service-records/", args)
	}
	return fmt.Errorf("unknown service command %q", verb)
}

func (c *cli) serviceDue(args []string) error {
	fs := flag.NewFlagSet("service due", flag.ContinueOnError)
	all := fs.Bool("all", false, "")
	overdue := fs.Bool("overdue", false, "")
	plan := fs.String("plan", "", "")
	limit := fs.Int("limit", 500, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *all && *overdue {
		return errors.New("--all and --overdue contradict each other")
	}
	q := url.Values{"limit": {strconv.Itoa(*limit)}}
	switch {
	case *all:
		q.Set("state", "all")
	case *overdue:
		q.Set("state", "overdue")
	}
	if *plan != "" {
		pl, err := c.servicePlan(*plan)
		if err != nil {
			return err
		}
		q.Set("plan", pl.ID)
	}
	var l api.Servicing
	if err := c.do("GET", "/api/v1/servicing?"+q.Encode(), nil, &l); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(l)
	}
	fmt.Fprintf(c.out, "%s under a service plan: %d overdue, %d due soon\n", plural(l.Counts.Devices, "device"), l.Counts.Overdue, l.Counts.Soon)
	if len(l.Items) > 0 {
		var rows [][]string
		for _, it := range l.Items {
			due := it.Due
			if it.Postponed {
				due += " (postponed)"
			}
			rows = append(rows, []string{it.DeviceName, it.DeviceID, it.PlanName, due, dueText(it), dash(it.LastDone), dash(it.Location)})
		}
		c.table("DEVICE\tID\tSERVICE\tDUE\tWHEN\tLAST DONE\tLOCATION", rows)
	}
	if l.Truncated {
		fmt.Fprintf(c.out, "only the first %d are shown; see more with --limit\n", len(l.Items))
	}
	if len(l.Warranties) > 0 {
		fmt.Fprintln(c.out, "\nWarranties ending:")
		var rows [][]string
		for _, w := range l.Warranties {
			when := "in " + plural(w.DaysLeft, "day")
			if w.DaysLeft < 0 {
				when = "ended " + plural(-w.DaysLeft, "day") + " ago"
			}
			rows = append(rows, []string{w.DeviceName, w.DeviceID, w.Until, when})
		}
		c.table("DEVICE\tID\tUNTIL\tWHEN", rows)
	}
	return nil
}

func (c *cli) servicePlans() error {
	var ps []*api.ServicePlan
	if err := c.do("GET", "/api/v1/service-plans", nil, &ps); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(ps)
	}
	var rows [][]string
	for _, p := range ps {
		state := "enabled"
		if !p.Enabled {
			state = "disabled"
		}
		n := api.ServiceCounts{}
		if p.Counts != nil {
			n = *p.Counts
		}
		rows = append(rows, []string{p.ID, p.Name, describeEvery(p), dash(scopeLabels(p.ClientScope)), strconv.Itoa(n.Devices), strconv.Itoa(n.Overdue), strconv.Itoa(n.Soon), state})
	}
	c.table("ID\tNAME\tEVERY\tCLIENT\tDEVICES\tOVERDUE\tDUE SOON\tSTATE", rows)
	return nil
}

func scopeLabels(s api.Selector) string {
	if len(s.Labels) == 0 {
		return ""
	}
	return fmtLabels(s.Labels)
}

// servicePlan finds a plan by ID or by name.
func (c *cli) servicePlan(ref string) (*api.ServicePlan, error) {
	var ps []*api.ServicePlan
	if err := c.do("GET", "/api/v1/service-plans", nil, &ps); err != nil {
		return nil, err
	}
	var found *api.ServicePlan
	for _, p := range ps {
		if p.ID == ref {
			return p, nil
		}
		if p.Name == ref {
			if found != nil {
				return nil, fmt.Errorf("several service plans are called %q; use the ID (armadactl service plans)", ref)
			}
			found = p
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no service plan %q (see armadactl service plans)", ref)
	}
	return found, nil
}

// devicePlan finds a plan by ID or name among those a device is under,
// which includes plans the account can't list (its vendor's). A device out
// of service has none due, so fall back to the plans the account manages.
func (c *cli) devicePlan(device, ref string) (*api.ServicePlanInfo, error) {
	var ds api.DeviceServicing
	if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(device)+"/servicing", nil, &ds); err != nil {
		return nil, err
	}
	var found *api.ServicePlanInfo
	for i, p := range ds.Plans {
		if p.ID == ref {
			return &ds.Plans[i], nil
		}
		if p.Name == ref {
			if found != nil {
				return nil, fmt.Errorf("%s has several service plans called %q; use the ID (armadactl service history %s)", device, ref, device)
			}
			found = &ds.Plans[i]
		}
	}
	if found != nil {
		return found, nil
	}
	pl, err := c.servicePlan(ref)
	if err != nil {
		return nil, fmt.Errorf("%s has no service plan %q", device, ref)
	}
	return &api.ServicePlanInfo{ID: pl.ID, Name: pl.Name, Checklist: pl.Checklist}, nil
}

func (c *cli) createServicePlan(args []string) error {
	fs := flag.NewFlagSet("service plan-create", flag.ContinueOnError)
	p := api.ServicePlan{Enabled: true}
	fs.StringVar(&p.Name, "name", "", "")
	fs.StringVar(&p.Instructions, "instructions", "", "")
	fs.StringVar(&p.FirstDue, "first-due", "", "")
	fs.StringVar(&p.TimeZone, "tz", "", "")
	fs.StringVar(&p.Selector.Group, "group", "", "")
	fs.StringVar(&p.Selector.Channel, "channel", "", "")
	every := fs.String("every", "", "")
	remind := fs.Int("remind-days", -1, "")
	var devices, labels, client, checks multiFlag
	fs.Var(&devices, "device", "")
	fs.Var(&labels, "label", "")
	fs.Var(&client, "client", "")
	fs.Var(&checks, "check", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if p.Name == "" || *every == "" {
		return errors.New("usage: service plan-create --name N --every 6months [--check ITEM]... [--label K=V]...")
	}
	var err error
	if p.Every, p.Unit, err = parseInterval(*every); err != nil {
		return err
	}
	if *remind >= 0 {
		p.RemindDays = remind
	}
	p.Checklist, p.Selector.DeviceIDs = checks, devices
	if p.Selector.Labels, err = labelsOf(labels); err != nil {
		return err
	}
	if p.ClientScope.Labels, err = labelsOf(client); err != nil {
		return err
	}
	var out api.ServicePlan
	if err := c.do("POST", "/api/v1/service-plans", p, &out); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(out)
	}
	fmt.Fprintf(c.out, "service plan %s created: %s, %s\n", out.ID, out.Name, describeEvery(&out))
	return nil
}

func (c *cli) serviceDone(args []string) error {
	fs := flag.NewFlagSet("service done", flag.ContinueOnError)
	var req api.CreateServiceRecordRequest
	plan := fs.String("plan", "", "")
	fs.StringVar(&req.Title, "title", "", "")
	fs.StringVar(&req.Date, "date", "", "")
	fs.StringVar(&req.DoneBy, "by", "", "")
	fs.StringVar(&req.Note, "note", "", "")
	allOK := fs.Bool("all-ok", false, "")
	var problems, skips multiFlag
	fs.Var(&problems, "problem", "")
	fs.Var(&skips, "skip", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: service done <device-id>... --plan PLAN [--all-ok] [--problem \"ITEM: what\"] [--skip ITEM], or --title WHAT for one-off work")
	}
	req.DeviceIDs = pos
	if *plan != "" {
		pl, err := c.devicePlan(pos[0], *plan)
		if err != nil {
			return err
		}
		req.PlanID = pl.ID
		if req.Results, err = checklistResults(pl.Checklist, *allOK, problems, skips); err != nil {
			return err
		}
	} else if *allOK || len(problems)+len(skips) > 0 {
		return errors.New("--all-ok, --problem and --skip answer a plan's checklist; name the plan with --plan")
	}
	return c.postServiceRecords(req)
}

// checklistResults turns the flags into a result for each checklist item:
// --problem and --skip name items, --all-ok says the others are fine.
func checklistResults(checklist []string, allOK bool, problems, skips []string) ([]api.ServiceResult, error) {
	set := map[string]api.ServiceResult{}
	put := func(result, arg string) error {
		// Items may contain colons themselves: the longest that fits is meant.
		item, note := "", ""
		for _, it := range checklist {
			if rest, ok := strings.CutPrefix(arg, it); ok && len(it) > len(item) && (rest == "" || strings.HasPrefix(rest, ":")) {
				item, note = it, strings.TrimSpace(strings.TrimPrefix(rest, ":"))
			}
		}
		if item == "" {
			return fmt.Errorf("%q isn't on the checklist: %s", arg, strings.Join(checklist, "; "))
		}
		if _, dup := set[item]; dup {
			return fmt.Errorf("%q has two results", item)
		}
		set[item] = api.ServiceResult{Item: item, Result: result, Note: note}
		return nil
	}
	for _, p := range problems {
		if err := put(api.CheckItemProblem, p); err != nil {
			return nil, err
		}
	}
	for _, s := range skips {
		if err := put(api.CheckItemSkipped, s); err != nil {
			return nil, err
		}
	}
	var out []api.ServiceResult
	var missing []string
	for _, it := range checklist {
		r, ok := set[it]
		if !ok && !allOK {
			missing = append(missing, it)
			continue
		}
		if !ok {
			r = api.ServiceResult{Item: it, Result: api.CheckItemOK}
		}
		out = append(out, r)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the checklist needs a result for: %s (--all-ok if everything else is fine)", strings.Join(missing, "; "))
	}
	return out, nil
}

func (c *cli) servicePostpone(args []string) error {
	fs := flag.NewFlagSet("service postpone", flag.ContinueOnError)
	req := api.CreateServiceRecordRequest{Kind: api.ServicePostponed}
	plan := fs.String("plan", "", "")
	fs.StringVar(&req.Until, "until", "", "")
	fs.StringVar(&req.Note, "reason", "", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 || *plan == "" || req.Until == "" || req.Note == "" {
		return errors.New("usage: service postpone <device-id>... --plan PLAN --until 2027-02-01 --reason WHY")
	}
	pl, err := c.devicePlan(pos[0], *plan)
	if err != nil {
		return err
	}
	req.DeviceIDs, req.PlanID = pos, pl.ID
	return c.postServiceRecords(req)
}

func (c *cli) postServiceRecords(req api.CreateServiceRecordRequest) error {
	var recs []*api.ServiceRecord
	if err := c.do("POST", "/api/v1/service-records", req, &recs); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(recs)
	}
	for _, r := range recs {
		fmt.Fprintf(c.out, "%s: %s\n", r.DeviceName, serviceRecordText(r))
	}
	return nil
}

func serviceRecordText(r *api.ServiceRecord) string {
	if r.Kind == api.ServicePostponed {
		return fmt.Sprintf("%s postponed to %s", r.Title, r.Until)
	}
	s := fmt.Sprintf("%s done on %s", r.Title, r.Date)
	if r.Problems > 0 {
		s += ", " + plural(r.Problems, "problem") + " found"
	}
	return s
}

func (c *cli) serviceHistory(args []string) error {
	if err := need(args, 1, "device id"); err != nil {
		return err
	}
	var ds api.DeviceServicing
	if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(args[0])+"/servicing", nil, &ds); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(ds)
	}
	if len(ds.Items) == 0 {
		fmt.Fprintln(c.out, "nothing planned")
	} else {
		var rows [][]string
		for _, it := range ds.Items {
			rows = append(rows, []string{it.PlanName, it.PlanID, it.Due, dueText(it), dash(it.LastDone)})
		}
		c.table("SERVICE\tPLAN\tDUE\tWHEN\tLAST DONE", rows)
	}
	if len(ds.Records) == 0 {
		fmt.Fprintln(c.out, "\nno service records")
		return nil
	}
	fmt.Fprintln(c.out)
	var rows [][]string
	for _, r := range ds.Records {
		var notes []string
		for _, x := range r.Results {
			if x.Result != api.CheckItemOK {
				notes = append(notes, x.Result+": "+strings.TrimSuffix(x.Item+": "+x.Note, ": "))
			}
		}
		if r.Note != "" {
			notes = append(notes, r.Note)
		}
		rows = append(rows, []string{r.Date, serviceRecordText(r), dash(r.DoneBy), dash(strings.Join(notes, "; ")), r.ID})
	}
	c.table("DATE\tWHAT\tBY\tNOTES\tID", rows)
	if ds.Truncated {
		fmt.Fprintf(c.out, "only the latest %d records are shown\n", len(ds.Records))
	}
	return nil
}
