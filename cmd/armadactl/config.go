package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// profileFile is a profile as written in a file for "config apply". Files
// may give content_file (relative to the profile file) instead of content.
type profileFile struct {
	api.ConfigProfile
	Files []struct {
		api.ConfigFile
		ContentFile string `json:"content_file,omitempty"`
	} `json:"files,omitempty"`
	Enabled *bool `json:"enabled,omitempty"`
}

func (c *cli) config(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var ps []api.ConfigProfile
		if err := c.do("GET", "/api/v1/config-profiles", nil, &ps); err != nil {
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
			if t := p.Trial; t != nil {
				state = fmt.Sprintf("trial on %d devices", len(t.DeviceIDs))
				if t.State == api.ConfigTrialHeld {
					state = "trial stopped: " + t.Reason
				}
			}
			key := p.Kind
			if p.Target != "" {
				key += ":" + p.Target
			}
			rows = append(rows, []string{p.ID, p.Name, key, scopeString(p.Selector), strconv.Itoa(p.Priority), state,
				fmt.Sprintf("%d applied, %d pending, %d failed, %d drifted", p.Compliance[api.ConfigApplied], p.Compliance[api.ConfigPending],
					p.Compliance[api.ConfigFailed], p.Compliance[api.ConfigDrifted])})
		}
		c.table("ID\tNAME\tCONFIGURES\tDEVICES\tPRIORITY\tSTATE\tCOMPLIANCE", rows)
		return nil
	case "history":
		p, err := c.findProfile(args)
		if err != nil {
			return err
		}
		var vs []api.ConfigProfileVersion
		if err := c.do("GET", "/api/v1/config-profiles/"+p.ID+"/versions", nil, &vs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(vs)
		}
		var rows [][]string
		for _, v := range vs {
			rows = append(rows, []string{strconv.Itoa(v.Version), v.SavedAt.Local().Format("2006-01-02 15:04"), v.SavedBy, v.Note})
		}
		c.table("VERSION\tSAVED\tBY\tWHAT CHANGED", rows)
		return nil
	case "diff":
		if len(args) < 1 || len(args) > 3 {
			return errors.New("usage: armadactl config diff <profile> [VERSION [AGAINST]]   (default: the latest against the one before)")
		}
		p, err := c.findProfile(args[:1])
		if err != nil {
			return err
		}
		version := ""
		if len(args) > 1 {
			version = args[1]
		} else {
			var vs []api.ConfigProfileVersion
			if err := c.do("GET", "/api/v1/config-profiles/"+p.ID+"/versions", nil, &vs); err != nil {
				return err
			}
			if len(vs) == 0 {
				return errors.New("no history yet: it starts with the next save")
			}
			version = strconv.Itoa(vs[0].Version)
		}
		path := "/api/v1/config-profiles/" + p.ID + "/versions/" + url.PathEscape(version) + "/diff"
		if len(args) > 2 {
			path += "?against=" + url.QueryEscape(args[2])
		}
		var d api.ConfigProfileDiff
		if err := c.do("GET", path, nil, &d); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(d)
		}
		if d.Diff == "" {
			fmt.Fprintln(c.out, "no changes")
			return nil
		}
		fmt.Fprint(c.out, d.Diff)
		return nil
	case "restore":
		if len(args) != 2 {
			return errors.New("usage: armadactl config restore <profile> <VERSION>")
		}
		id := args[0]
		if p, err := c.findProfile(args[:1]); err == nil {
			id = p.ID
		} // else: a deleted profile, by ID
		var p api.ConfigProfile
		if err := c.do("POST", "/api/v1/config-profiles/"+url.PathEscape(id)+"/versions/"+url.PathEscape(args[1])+"/restore", nil, &p); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "restored %s to version %s\n", p.Name, args[1])
		return nil
	case "drift":
		fs := flag.NewFlagSet("config drift", flag.ContinueOnError)
		group := fs.String("group", "", "")
		state := fs.String("state", "", "")
		profile := fs.String("profile", "", "")
		asCSV := fs.Bool("csv", false, "")
		var labels multiFlag
		fs.Var(&labels, "label", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		q := url.Values{}
		if *group != "" {
			q.Set("group", *group)
		}
		for _, s := range strings.Split(*state, ",") {
			if s = strings.TrimSpace(s); s != "" {
				q.Add("state", s)
			}
		}
		if *profile != "" {
			p, err := c.findProfile([]string{*profile})
			if err != nil {
				return err
			}
			q.Set("profile", p.ID)
		}
		for _, l := range labels {
			q.Add("label", l)
		}
		var rep api.ConfigDriftReport
		if err := c.do("GET", "/api/v1/config/drift?"+q.Encode(), nil, &rep); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rep)
		}
		since := func(it api.ConfigDriftItem) string {
			if it.Since == nil {
				return ""
			}
			return it.Since.UTC().Format(time.RFC3339)
		}
		if *asCSV {
			w := csv.NewWriter(c.out)
			w.Write([]string{"device_id", "device", "device_status", "key", "profile", "state", "message", "restoring", "since"})
			for _, it := range rep.Items {
				w.Write([]string{it.DeviceID, csvSafe(it.DeviceName), it.DeviceStatus, it.Key, csvSafe(it.ProfileName), it.State, csvSafe(it.Message), strconv.FormatBool(it.Restoring), since(it)})
			}
			w.Flush()
			return w.Error()
		}
		fmt.Fprintf(c.out, "%d of %d devices match their profiles\n", rep.Compliant, rep.Devices)
		if len(rep.Items) == 0 {
			return nil
		}
		var rows [][]string
		for _, it := range rep.Items {
			detail := it.Message
			if it.State == api.ConfigDrifted {
				if it.Restoring {
					detail += " (restoring)"
				} else {
					detail += " (left as is)"
				}
			}
			rows = append(rows, []string{it.DeviceName, it.DeviceStatus, it.Key, it.ProfileName, it.State, detail})
		}
		c.table("DEVICE\tSTATUS\tCONFIGURATION\tPROFILE\tSTATE\tDETAIL", rows)
		return nil
	case "get", "show":
		p, err := c.findProfile(args)
		if err != nil {
			return err
		}
		return c.printJSON(p)
	case "apply":
		fs := flag.NewFlagSet("config apply", flag.ContinueOnError)
		file := fs.String("f", "", "")
		dryRun := fs.Bool("dry-run", false, "")
		try := fs.Int("try", 0, "")
		watch := fs.Duration("for", 15*time.Minute, "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if *file == "" && len(pos) > 0 {
			*file = pos[0]
		}
		if *file == "" {
			return errors.New("usage: armadactl config apply -f profile.json [--try DEVICES [--for 15m]] [--dry-run]")
		}
		var trial *api.ConfigTrial
		if *try > 0 {
			trial = &api.ConfigTrial{Devices: *try, Minutes: int(watch.Minutes())}
		}
		return c.applyProfiles(*file, trial, *dryRun)
	case "go-on", "go-back":
		p, err := c.findProfile(args)
		if err != nil {
			return err
		}
		what, said := "finish", "every device it is for gets it"
		if verb == "go-back" {
			what, said = "undo", "trial undone"
		}
		if err := c.do("POST", "/api/v1/config-profiles/"+p.ID+"/trial/"+what, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%s: %s\n", p.Name, said)
		return nil
	case "delete", "rm":
		p, err := c.findProfile(args)
		if err != nil {
			return err
		}
		return c.simpleDelete("profile", "/api/v1/config-profiles/", []string{p.ID})
	case "enable", "disable":
		p, err := c.findProfile(args)
		if err != nil {
			return err
		}
		p.Enabled = verb == "enable"
		if err := c.do("PUT", "/api/v1/config-profiles/"+url.PathEscape(p.ID), p, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%sd %s\n", verb, p.Name)
		return nil
	}
	return fmt.Errorf("unknown config command %q", verb)
}

// findProfile resolves an ID or name.
func (c *cli) findProfile(args []string) (*api.ConfigProfile, error) {
	if err := need(args, 1, "profile id or name"); err != nil {
		return nil, err
	}
	var ps []api.ConfigProfile
	if err := c.do("GET", "/api/v1/config-profiles", nil, &ps); err != nil {
		return nil, err
	}
	for i := range ps {
		if ps[i].ID == args[0] || strings.EqualFold(ps[i].Name, args[0]) {
			return &ps[i], nil
		}
	}
	return nil, fmt.Errorf("no profile %q", args[0])
}

// previewProfile prints what saving a profile would do.
func (c *cli) previewProfile(p api.ConfigProfile) error {
	var pv api.ConfigPreview
	if err := c.do("POST", "/api/v1/config-profiles/preview", api.ConfigPreviewRequest{Profile: p}, &pv); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(pv)
	}
	fmt.Fprintf(c.out, "%s: for %d devices; %d would get it, %d change, %d lose it, %d stay as they are\n", p.Name, pv.Matched, pv.Apply, pv.Change, pv.Remove, pv.Same)
	c.printChecks(pv.Checks)
	if len(pv.Trial) > 0 {
		var names []string
		for _, d := range pv.Trial {
			names = append(names, d.Name)
		}
		fmt.Fprintln(c.out, "tried first on: "+strings.Join(names, ", "))
	}
	if pv.Diff != "" {
		fmt.Fprint(c.out, pv.Diff)
	}
	fmt.Fprintln(c.out, "(dry run: nothing was saved)")
	return nil
}

// applyProfiles creates or updates (by name) the profiles in a JSON file
// holding one profile or a list.
func (c *cli) applyProfiles(path string, trial *api.ConfigTrial, dryRun bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var list []profileFile
	if strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
		err = json.Unmarshal(b, &list)
	} else {
		var one profileFile
		err = json.Unmarshal(b, &one)
		list = []profileFile{one}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var existing []api.ConfigProfile
	if err := c.do("GET", "/api/v1/config-profiles", nil, &existing); err != nil {
		return err
	}
	for _, pf := range list {
		p := pf.ConfigProfile
		p.Enabled = pf.Enabled == nil || *pf.Enabled
		p.Files = nil
		for _, f := range pf.Files {
			if f.ContentFile != "" {
				src := f.ContentFile
				if !filepath.IsAbs(src) {
					src = filepath.Join(filepath.Dir(path), src)
				}
				data, err := os.ReadFile(src)
				if err != nil {
					return err
				}
				f.Content = string(data)
			}
			p.Files = append(p.Files, f.ConfigFile)
		}
		method, target, verb := "POST", "/api/v1/config-profiles", "created"
		for _, e := range existing {
			if strings.EqualFold(e.Name, p.Name) {
				method, target, verb = "PUT", "/api/v1/config-profiles/"+url.PathEscape(e.ID), "updated"
				p.ID = e.ID
			}
		}
		p.Trial = trial
		if dryRun {
			if err := c.previewProfile(p); err != nil {
				return fmt.Errorf("%s: %w", p.Name, err)
			}
			continue
		}
		var out api.ConfigProfile
		if err := c.do(method, target, p, &out); err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		fmt.Fprintf(c.out, "%s %s (%s)\n", verb, out.Name, out.ID)
		if t := out.Trial; t != nil {
			fmt.Fprintf(c.out, "  tried on %d devices first (%s); see config list\n", len(t.DeviceIDs), strings.Join(t.DeviceIDs, ", "))
		}
	}
	return nil
}
