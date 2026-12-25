package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// vulns: known vulnerabilities in devices' OS packages.
//
//	armadactl vulns [list] [--device ID] [--severity high] [--fixable] [--limit 50]
//	armadactl vulns import FILE [FILE...]
//	armadactl vulns status
//	armadactl vulns packages DEVICE_ID
//	armadactl vulns fix DEVICE_ID [--severity high] [--package NAME]... [--no-wait]
func (c *cli) vulns(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		return c.listVulns(args)
	case "import":
		return c.importVulns(args)
	case "status":
		return c.vulnStatus()
	case "update":
		return c.updateVulns()
	case "fix":
		return c.fixVulns(args)
	case "packages", "software":
		if len(args) != 1 {
			return errors.New("usage: armadactl vulns packages DEVICE_ID")
		}
		return c.devicePackages(args[0])
	}
	if strings.HasPrefix(verb, "-") {
		return c.listVulns(append([]string{verb}, args...))
	}
	return fmt.Errorf("unknown vulns command %q (list, fix, import, update, status, packages)", verb)
}

// osUpdateFlags adds what limits a security update, and gives the
// action's args once the flags are parsed.
func osUpdateFlags(fs *flag.FlagSet) func() []string {
	severity := fs.String("severity", "", "")
	var packages multiFlag
	fs.Var(&packages, "package", "")
	return func() (args []string) {
		if *severity != "" {
			args = append(args, "severity="+*severity)
		}
		for _, p := range packages {
			args = append(args, "package="+p)
		}
		return args
	}
}

// fixVulns has a device install the updates for its known vulnerabilities.
func (c *cli) fixVulns(args []string) error {
	fs := flag.NewFlagSet("vulns fix", flag.ContinueOnError)
	limits := osUpdateFlags(fs)
	noWait := fs.Bool("no-wait", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: armadactl vulns fix DEVICE_ID [--severity critical|high|medium|low] [--package NAME]... [--no-wait]")
	}
	id := url.PathEscape(pos[0])
	var a api.Action
	if err := c.do("POST", "/api/v1/devices/"+id+"/actions", api.CreateActionRequest{Type: api.ActionOSUpdate, Args: limits()}, &a); err != nil {
		return err
	}
	c.do("POST", "/api/v1/devices/"+id+"/wake", nil, nil)
	if *noWait {
		if c.json {
			return c.printJSON(a)
		}
		fmt.Fprintf(c.out, "queued %s: updates %d package(s) at the next check-in\n", a.ID, len(a.Args))
		return nil
	}
	fmt.Fprintf(os.Stderr, "updating %d package(s) on the device; this can take some minutes…\n", len(a.Args))
	return c.waitAction(pos[0], a.ID, "security updates", 90*time.Minute)
}

func (c *cli) listVulns(args []string) error {
	fs := flag.NewFlagSet("vulns list", flag.ContinueOnError)
	device := fs.String("device", "", "")
	severity := fs.String("severity", "", "")
	fixable := fs.Bool("fixable", false, "")
	limit := fs.Int("limit", 50, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return errors.New("usage: armadactl vulns [list] [--device ID] [--severity critical|high|medium|low] [--fixable] [--limit N]")
	}
	switch *severity {
	case "", "critical", "high", "medium", "low":
	default:
		return fmt.Errorf("--severity: critical, high, medium or low, not %q", *severity)
	}
	q := url.Values{}
	if *severity != "" {
		q.Set("severity", *severity)
	}
	if *fixable {
		q.Set("fixable", "1")
	}
	if *device != "" {
		var dv api.DeviceVulns
		if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(*device)+"/vulnerabilities?"+q.Encode(), nil, &dv); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(dv)
		}
		return c.printDeviceVulns(dv, *limit)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	var fv api.FleetVulns
	if err := c.do("GET", "/api/v1/vulnerabilities?"+q.Encode(), nil, &fv); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(fv)
	}
	return c.printFleetVulns(fv)
}

func (c *cli) printDeviceVulns(dv api.DeviceVulns, limit int) error {
	if dv.ScannedAt != nil {
		fmt.Fprintf(c.out, "%s, %d packages, reported %s.\n", orUnknown(dv.Ecosystem), dv.Packages, ago(*dv.ScannedAt))
	}
	if dv.Note != "" {
		fmt.Fprintln(c.out, capitalize(dv.Note)+".")
	}
	if len(dv.Findings) == 0 {
		if dv.Note == "" {
			fmt.Fprintln(c.out, "No known vulnerabilities.")
		}
		return nil
	}
	fmt.Fprintln(c.out, vulnCounts(dv.Findings)+".")
	rows := [][]string{}
	for i, f := range dv.Findings {
		if limit > 0 && i == limit {
			break
		}
		rows = append(rows, []string{f.ID, severityText(f.Severity, f.Score), f.Package, f.Installed, orNone(f.Fixed), vulnTitle(f)})
	}
	c.table("ID\tSEVERITY\tPACKAGE\tINSTALLED\tFIXED IN\tSUMMARY", rows)
	if limit > 0 && len(dv.Findings) > limit {
		fmt.Fprintf(c.out, "… and %d more (--limit 0 for all).\n", len(dv.Findings)-limit)
	}
	return nil
}

func (c *cli) printFleetVulns(fv api.FleetVulns) error {
	if fv.Database.Records == 0 {
		fmt.Fprintln(c.out, "No vulnerability data imported yet: armadactl vulns import FILE (see docs/vulnerabilities.md).")
	} else if at := fv.Database.CurrentAt; at != nil {
		how := "imported"
		if fv.Database.Updates.Enabled {
			how = "checked"
		}
		fmt.Fprintf(c.out, "Vulnerability data: %d records, %s %s.\n", fv.Database.Records, how, ago(*at))
	}
	reports := "report their"
	if fv.Devices == 1 {
		reports = "reports its"
	}
	fmt.Fprintf(c.out, "%s %s packages; %d affected.\n", plural(fv.Devices, "device"), reports, fv.DevicesAffected)
	if len(fv.Uncovered) > 0 {
		fmt.Fprintf(c.out, "No records imported for: %s.\n", strings.Join(fv.Uncovered, ", "))
	}
	if len(fv.Vulns) == 0 {
		return nil
	}
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "unknown"} {
		if n := fv.BySeverity[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	fmt.Fprintf(c.out, "Vulnerabilities: %s; %d with a fix published.\n", strings.Join(parts, ", "), fv.Fixable)
	rows := [][]string{}
	for _, v := range fv.Vulns {
		rows = append(rows, []string{v.ID, severityText(v.Severity, v.Score), v.Package, orNone(v.Fixed), strconv.Itoa(v.Devices), strings.Join(v.Ecosystems, ", "), vulnTitle(v.VulnFinding)})
	}
	c.table("ID\tSEVERITY\tPACKAGE\tFIXED IN\tDEVICES\tRELEASE\tSUMMARY", rows)
	return nil
}

func (c *cli) importVulns(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: armadactl vulns import FILE [FILE...]  (OSV zips such as Debian/all.zip, or JSON)")
	}
	for _, path := range args {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		st, _ := f.Stat()
		start := time.Now()
		req, err := http.NewRequest("POST", c.server+"/api/v1/vulnerabilities/import?file="+url.QueryEscape(filepath.Base(path)), f)
		if err != nil {
			f.Close()
			return err
		}
		if st != nil {
			req.ContentLength = st.Size()
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		var im api.VulnImport
		err = c.send(req, &im)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if c.json {
			if err := c.printJSON(im); err != nil {
				return err
			}
			continue
		}
		fmt.Fprintf(c.out, "%s: %d records (%d new, %d updated", im.File, im.Records, im.Added, im.Updated)
		if im.Withdraw > 0 {
			fmt.Fprintf(c.out, ", %d withdrawn removed", im.Withdraw)
		}
		if im.Skipped > 0 {
			fmt.Fprintf(c.out, ", %d for other ecosystems skipped", im.Skipped)
		}
		fmt.Fprintf(c.out, ") in %s.\n", time.Since(start).Round(100*time.Millisecond))
	}
	return nil
}

func (c *cli) updateVulns() error {
	var st api.VulnDBStatus
	if err := c.do("POST", "/api/v1/vulnerabilities/update", nil, &st); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(st)
	}
	names := make([]string, len(st.Updates.Feeds))
	for i, f := range st.Updates.Feeds {
		names[i] = f.Name
	}
	fmt.Fprintf(c.out, "Checking %s for new vulnerability data (%s). The server does it in the background: see armadactl vulns status.\n", st.Updates.Source, strings.Join(names, ", "))
	return nil
}

// printVulnUpdates shows how automatic updates stand.
func (c *cli) printVulnUpdates(up api.VulnUpdates) {
	if !up.Enabled {
		return
	}
	if up.Source == "" { // an account limited to some devices
		fmt.Fprintln(c.out, "Automatic updates are on.")
		return
	}
	running := ""
	if up.Running {
		running = "; an update is running"
	}
	fmt.Fprintf(c.out, "Automatic updates every %g h from %s%s.\n", up.EveryHours, up.Source, running)
	rows := [][]string{}
	for _, f := range up.Feeds {
		at := "never"
		if f.OKAt != nil {
			at = ago(*f.OKAt)
		}
		problem := f.Error
		if problem == "" {
			problem = "none"
		}
		rows = append(rows, []string{f.Name, at, problem})
	}
	if len(rows) > 0 {
		c.table("DISTRIBUTION\tLAST UPDATED\tPROBLEM", rows)
	}
}

func (c *cli) vulnStatus() error {
	var st api.VulnDBStatus
	if err := c.do("GET", "/api/v1/vulnerabilities/status", nil, &st); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(st)
	}
	c.printVulnUpdates(st.Updates)
	if st.Records == 0 {
		fmt.Fprintln(c.out, "No vulnerability data imported yet: armadactl vulns import FILE (see docs/vulnerabilities.md).")
		return nil
	}
	fmt.Fprintf(c.out, "%d records", st.Records)
	if st.ImportedAt != nil {
		fmt.Fprintf(c.out, ", last imported %s", ago(*st.ImportedAt))
	}
	fmt.Fprintln(c.out, ".")
	ecos := make([]string, 0, len(st.Ecosystems))
	for e := range st.Ecosystems {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	rows := [][]string{}
	for _, e := range ecos {
		rows = append(rows, []string{e, strconv.Itoa(st.Ecosystems[e])})
	}
	c.table("RELEASE\tRECORDS", rows)
	if len(st.Imports) > 0 {
		fmt.Fprintln(c.out)
		rows = rows[:0]
		for _, im := range st.Imports {
			rows = append(rows, []string{ago(im.At), im.Actor, im.File, strconv.Itoa(im.Records), strconv.Itoa(im.Added), strconv.Itoa(im.Updated), strconv.Itoa(im.Withdraw)})
		}
		c.table("IMPORTED\tBY\tFILE\tRECORDS\tNEW\tUPDATED\tWITHDRAWN", rows)
	}
	return nil
}

func (c *cli) devicePackages(device string) error {
	var sw api.DeviceSoftware
	if err := c.do("GET", "/api/v1/devices/"+url.PathEscape(device)+"/software", nil, &sw); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(sw)
	}
	fmt.Fprintf(c.out, "%s (%s, %s): %s, reported %s.\n", orUnknown(sw.OS), orUnknown(sw.Ecosystem), sw.Format, plural(len(sw.Packages), "package"), ago(sw.UpdatedAt))
	rows := [][]string{}
	for _, p := range sw.Packages {
		src := p.Source
		if p.SourceVersion != "" {
			src += " " + p.SourceVersion
		}
		rows = append(rows, []string{p.Name, p.Version, p.Arch, src})
	}
	c.table("PACKAGE\tVERSION\tARCH\tSOURCE", rows)
	return nil
}

func vulnCounts(fs []api.VulnFinding) string {
	by := map[string]int{}
	fixable := 0
	for _, f := range fs {
		by[f.Severity]++
		if f.Fixed != "" {
			fixable++
		}
	}
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "unknown"} {
		if n := by[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return fmt.Sprintf("%s: %s; %d fixable by updating", plural(len(fs), "vulnerability"), strings.Join(parts, ", "), fixable)
}

func severityText(sev string, score float64) string {
	if score > 0 {
		return fmt.Sprintf("%s %.1f", sev, score)
	}
	return sev
}

// vulnTitle is the summary, or the CVE it's about when there's none.
func vulnTitle(f api.VulnFinding) string {
	s := f.Summary
	if s == "" && len(f.Aliases) > 0 {
		s = strings.Join(f.Aliases, ", ")
	}
	if len(s) > 70 {
		s = s[:67] + "..."
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "no fix yet"
	}
	return s
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
