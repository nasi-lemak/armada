package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// printChecks prints what is worth a look before a change.
func (c *cli) printChecks(checks []api.PreviewCheck) {
	for _, k := range checks {
		fmt.Fprintf(c.out, "%s: %s\n", k.Severity, k.Title)
		if k.Detail != "" {
			fmt.Fprintln(c.out, "  "+k.Detail)
		}
		if len(k.DeviceNames) > 0 {
			more := ""
			if k.Count > len(k.DeviceNames) {
				more = fmt.Sprintf(" and %d more", k.Count-len(k.DeviceNames))
			}
			fmt.Fprintln(c.out, "  "+strings.Join(k.DeviceNames, ", ")+more)
		}
	}
}

// previewDeployment prints what a deployment would do, without creating it.
func (c *cli) previewDeployment(req api.CreateDeploymentRequest) error {
	var p api.DeploymentPreview
	if err := c.do("POST", "/api/v1/deployments/preview", req, &p); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(p)
	}
	fmt.Fprintf(c.out, "%s %s: %d devices match; %d would update, %d later, %d skipped; the first stage (%d%%) reaches about %d\n",
		p.Package, p.Version, p.Matched, p.Update, p.Later, p.Skip, p.FirstStagePercent, p.FirstStage)
	c.printChecks(p.Checks)
	if len(p.Customers) > 1 {
		var by []string
		for _, cu := range p.Customers {
			by = append(by, fmt.Sprintf("%s %d", dash(cu.Customer), cu.Devices))
		}
		fmt.Fprintln(c.out, "customers: "+strings.Join(by, ", "))
	}
	for _, n := range p.Notes {
		fmt.Fprintln(c.out, "note: "+n)
	}
	if len(p.Devices) > 0 {
		tw := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "\nDEVICE\tID\tINSTALLED\tOUTCOME\tWHY")
		for _, d := range p.Devices {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.ID, dash(d.Installed), d.Outcome, d.Reason)
		}
		tw.Flush()
	}
	fmt.Fprintln(c.out, "\n(dry run: nothing was created)")
	return nil
}

func (c *cli) deployments(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		fs := flag.NewFlagSet("deployments list", flag.ContinueOnError)
		status := fs.String("status", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var deps []api.Deployment
		if err := c.do("GET", "/api/v1/deployments?status="+url.QueryEscape(*status), nil, &deps); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(deps)
		}
		var rows [][]string
		for _, d := range deps {
			s := d.Stats
			rows = append(rows, []string{d.ID, d.Name, d.Package + "@" + d.Version, d.Status, fmt.Sprintf("%d%% (%d/%d)", d.CurrentPercent(), d.StageIndex+1, len(d.Strategy.Stages)),
				fmt.Sprintf("%d ok, %d failed, %d in progress", s.Succeeded, s.Failed+s.RolledBack, s.Pending+s.InProgress), ago(d.CreatedAt)})
		}
		c.table("ID\tNAME\tRELEASE\tSTATUS\tSTAGE\tPROGRESS\tCREATED", rows)
		return nil
	case "get", "show":
		if err := need(args, 1, "deployment id"); err != nil {
			return err
		}
		var det struct {
			Deployment  api.Deployment      `json:"deployment"`
			Updates     []*api.DeviceUpdate `json:"updates"`
			Targeted    int                 `json:"targeted"`
			Eligible    int                 `json:"eligible"`
			Progression *api.Progression    `json:"progression"`
			Failures    []api.FailureGroup  `json:"failures"`
		}
		if err := c.do("GET", "/api/v1/deployments/"+url.PathEscape(args[0]), nil, &det); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(det)
		}
		d := det.Deployment
		fmt.Fprintf(c.out, "ID:        %s\nName:      %s\nRelease:   %s %s (%s)\nStatus:    %s %s\n", d.ID, d.Name, d.Package, d.Version, d.ReleaseID, d.Status, d.StatusReason)
		fmt.Fprintf(c.out, "Stage:     %d%% (stage %d of %v, started %s)\n", d.CurrentPercent(), d.StageIndex+1, d.Strategy.Stages, ago(d.StageStartedAt))
		fmt.Fprintf(c.out, "Targets:   %d devices, %d eligible at this stage\n", det.Targeted, det.Eligible)
		s := d.Stats
		fmt.Fprintf(c.out, "Progress:  %d succeeded, %d failed, %d rolled back, %d in progress, %d offered (failure rate %.1f%%)\n",
			s.Succeeded, s.Failed, s.RolledBack, s.InProgress, s.Pending, s.FailureRate*100)
		if p := det.Progression; p != nil {
			k := p.Cohort
			fmt.Fprintf(c.out, "Stage devices: %d (%d verified, %d observing, %d installing, %d rebooting, %d offered, %d waiting, %d offline, %d failed, %d rolled back, %d no longer needed, %d unknown, %d already on it, %d can't take it)\n",
				k.Size, k.Verified, k.Observing, k.Downloading+k.Installing, k.AwaitingReboot, k.Pending, k.Waiting, k.Offline, k.Failed, k.RolledBack, k.Cancelled, k.Unknown, k.AlreadyCurrent, k.Excluded)
			if !p.Final {
				fmt.Fprintf(c.out, "Gates to go past %d%%:\n", p.Percent)
				for _, g := range p.Gates {
					mark := "ok  "
					if !g.OK {
						mark = "NOT "
					}
					fmt.Fprintf(c.out, "  %s %-11s %s\n", mark, g.Gate, g.Detail)
				}
			}
		}
		if len(det.Failures) > 0 {
			fmt.Fprintln(c.out, "\nWhy devices failed:")
			for _, g := range det.Failures {
				fmt.Fprintf(c.out, "  %s: %s\n", plural(g.Count, "device"), g.Example)
				parts := []string{"from " + spread(g.FromVersions, "unknown version"), spread(g.Platforms, "?")}
				if g.Customers != nil {
					parts = append(parts, "customers "+spread(g.Customers, "(none)"))
				}
				fmt.Fprintf(c.out, "    %s\n    e.g. %s\n", strings.Join(parts, " · "), strings.Join(g.Devices[:min(3, len(g.Devices))], ", "))
			}
		}
		if len(det.Updates) > 0 {
			fmt.Fprintln(c.out)
			var rows [][]string
			for _, u := range det.Updates {
				rows = append(rows, []string{u.DeviceID, dash(u.FromVersion), u.Status, ago(u.UpdatedAt), u.Message})
			}
			c.table("DEVICE\tFROM\tSTATUS\tUPDATED\tMESSAGE", rows)
		}
		return nil
	case "create", "new":
		fs := flag.NewFlagSet("deployments create", flag.ContinueOnError)
		release := fs.String("release", "", "")
		name := fs.String("name", "", "")
		channel := fs.String("channel", "", "")
		group := fs.String("group", "", "")
		stages := fs.String("stages", "", "")
		stageDur := fs.Duration("stage-duration", -1, "")
		maxFail := fs.Float64("max-failure-rate", -1, "")
		minSamples := fs.Int("min-samples", -1, "")
		manual := fs.Bool("manual", false, "")
		downgrade := fs.Bool("allow-downgrade", false, "")
		startAt := fs.String("start-at", "", "")
		windows := fs.String("windows", "", "")
		days := fs.String("days", "", "")
		tz := fs.String("tz", "", "")
		dryRun := fs.Bool("dry-run", false, "")
		minSuccesses := fs.Int("min-successes", 0, "")
		minStageDevices := fs.Int("min-stage-devices", 0, "")
		observe := fs.Duration("observe", 0, "")
		minCompletion := fs.Int("min-completion", 0, "")
		maxUnresolved := fs.Int("max-unresolved", 0, "")
		var labels, devices multiFlag
		fs.Var(&labels, "label", "")
		fs.Var(&devices, "device", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if *release == "" && len(pos) > 0 {
			*release = pos[0]
		}
		if *release == "" {
			return errors.New("--release is required")
		}
		req := api.CreateDeploymentRequest{Name: *name, ReleaseID: *release, Selector: api.Selector{Channel: *channel, DeviceIDs: devices, Group: *group}}
		if req.Selector.Labels, err = labelsOf(labels); err != nil {
			return err
		}
		sched := *startAt != "" || *windows != "" || *days != ""
		gates := *minSuccesses > 0 || *minStageDevices > 0 || *observe > 0 || *minCompletion > 0 || *maxUnresolved > 0
		if *stages != "" || *stageDur >= 0 || *maxFail >= 0 || *minSamples >= 0 || *manual || *downgrade || sched || gates {
			st := api.Strategy{Stages: []int{5, 25, 50, 100}, StageDurationSeconds: 900, AutoAdvance: !*manual, MaxFailureRate: 0.2, MinSamples: 3, AllowDowngrade: *downgrade,
				MinSuccesses: *minSuccesses, MinStageDevices: *minStageDevices, ObserveSeconds: int64(observe.Seconds()),
				MinCompletionPercent: *minCompletion, MaxUnresolvedPercent: *maxUnresolved}
			if *stages != "" {
				st.Stages = nil
				for _, p := range strings.Split(*stages, ",") {
					n, err := strconv.Atoi(strings.TrimSpace(p))
					if err != nil {
						return fmt.Errorf("invalid --stages: %w", err)
					}
					st.Stages = append(st.Stages, n)
				}
			}
			if *stageDur >= 0 {
				st.StageDurationSeconds = int64(stageDur.Seconds())
			}
			if *maxFail >= 0 {
				st.MaxFailureRate = *maxFail
			}
			if *minSamples >= 0 {
				st.MinSamples = *minSamples
			}
			if *startAt != "" {
				t, err := parseStartAt(*startAt, *tz)
				if err != nil {
					return err
				}
				st.StartAt = &t
			}
			st.Windows, st.TimeZone = *windows, *tz
			if *days != "" {
				st.Days = strings.Split(*days, ",")
			}
			req.Strategy = &st
		}
		if *dryRun {
			return c.previewDeployment(req)
		}
		var d api.Deployment
		if err := c.do("POST", "/api/v1/deployments", req, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		if d.Status == api.DeploymentScheduled {
			fmt.Fprintf(c.out, "deployment %s scheduled for %s: %s %s, stages %v\n", d.ID, d.Strategy.StartAt.Local().Format(time.DateTime), d.Package, d.Version, d.Strategy.Stages)
		} else {
			fmt.Fprintf(c.out, "deployment %s started: %s %s, stages %v\n", d.ID, d.Package, d.Version, d.Strategy.Stages)
		}
		return nil
	case "approve", "pause", "resume", "abort", "advance", "retry", "complete":
		fs := flag.NewFlagSet("deployments "+verb, flag.ContinueOnError)
		override := fs.Bool("override", false, "")
		reason := fs.String("reason", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "deployment id"); err != nil {
			return err
		}
		var body any
		if *override || *reason != "" {
			body = api.DeploymentOpRequest{Override: *override, Reason: *reason}
		}
		var d api.Deployment
		if err := c.do("POST", "/api/v1/deployments/"+url.PathEscape(pos[0])+"/"+verb, body, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		fmt.Fprintf(c.out, "%s: %s at %d%%\n", d.ID, d.Status, d.CurrentPercent())
		return nil
	}
	return fmt.Errorf("unknown deployments command %q", verb)
}

// spread lists a count map largest first ("1.0 ×3, 1.1 ×1"), at most four
// entries; none names the empty key.
func spread(m map[string]int, none string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var parts []string
	for _, k := range keys[:min(4, len(keys))] {
		if k == "" {
			parts = append(parts, fmt.Sprintf("%s ×%d", none, m[k]))
		} else {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, m[k]))
		}
	}
	return strings.Join(parts, ", ")
}
