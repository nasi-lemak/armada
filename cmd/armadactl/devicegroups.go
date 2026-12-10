package main

import (
	"flag"
	"fmt"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// deviceGroups: list, create and delete device groups.
func (c *cli) deviceGroups(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var gs []api.DeviceGroup
		if err := c.do("GET", "/api/v1/groups", nil, &gs); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(gs)
		}
		var rows [][]string
		for _, g := range gs {
			rows = append(rows, []string{g.ID, g.Name, describeGroup(g), strconv.Itoa(g.Devices)})
		}
		c.table("ID\tNAME\tDEVICES ARE\tCOUNT", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("device-groups create", flag.ContinueOnError)
		name := fs.String("name", "", "")
		desc := fs.String("description", "", "")
		channel := fs.String("channel", "", "")
		osName := fs.String("os", "", "")
		arch := fs.String("arch", "", "")
		var labelArgs, devices multiFlag
		fs.Var(&labelArgs, "label", "")
		fs.Var(&devices, "device", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		labels, err := labelsOf(labelArgs)
		if err != nil {
			return err
		}
		g := api.DeviceGroup{Name: *name, Description: *desc, Labels: labels, Channel: *channel, OS: *osName, Arch: *arch, DeviceIDs: devices}
		var out api.DeviceGroup
		if err := c.do("POST", "/api/v1/groups", g, &out); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "created", out.ID)
		return nil
	case "delete", "rm":
		if err := need(args, 1, "group id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/groups/"+args[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "deleted", args[0])
		return nil
	}
	return fmt.Errorf("unknown device-groups command %q", verb)
}

func describeGroup(g api.DeviceGroup) string {
	var parts []string
	if l := labelString(g.Labels); l != "" {
		parts = append(parts, l)
	}
	if g.Channel != "" {
		parts = append(parts, "channel "+g.Channel)
	}
	if g.OS != "" {
		parts = append(parts, g.OS)
	}
	if g.Arch != "" {
		parts = append(parts, g.Arch)
	}
	if n := len(g.DeviceIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d named devices", n))
	}
	return strings.Join(parts, ", ")
}
