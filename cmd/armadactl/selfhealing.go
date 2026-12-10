package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// selfHealing: list, create and delete self-healing rules.
func (c *cli) selfHealing(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var rules []api.SelfHealingRule
		if err := c.do("GET", "/api/v1/self-healing", nil, &rules); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rules)
		}
		var rows [][]string
		for _, r := range rules {
			fix := "restart " + r.Fix.Service
			if r.Fix.Type == api.FixCommand {
				fix = "run " + strings.Join(r.Fix.Command, " ")
			}
			state := "enabled"
			if !r.Enabled {
				state = "disabled"
			}
			rows = append(rows, []string{r.ID, r.Name, r.Check + " is " + r.MinStatus, fix, labelString(r.Selector.Labels), fmt.Sprintf("%d/day, %dm apart", r.MaxAttempts, r.CooldownMinutes), state})
		}
		c.table("ID\tNAME\tWHEN\tFIX\tDEVICES\tLIMITS\tSTATE", rows)
		return nil
	case "create", "add":
		fs := flag.NewFlagSet("self-healing create", flag.ContinueOnError)
		name := fs.String("name", "", "")
		check := fs.String("check", "", "")
		minStatus := fs.String("when", "critical", "")
		group := fs.String("group", "", "")
		service := fs.String("restart", "", "")
		attempts := fs.Int("max-attempts", 0, "")
		cooldown := fs.Int("cooldown", 0, "")
		var labelArgs multiFlag
		fs.Var(&labelArgs, "label", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		labels, err := labelsOf(labelArgs)
		if err != nil {
			return err
		}
		r := api.SelfHealingRule{Name: *name, Enabled: true, Check: *check, MinStatus: *minStatus, Selector: api.Selector{Labels: labels, Group: *group},
			MaxAttempts: *attempts, CooldownMinutes: *cooldown}
		switch {
		case *service != "" && len(pos) > 0:
			return errors.New("give either --restart SERVICE or a command after --, not both")
		case *service != "":
			r.Fix = api.SelfHealingAct{Type: api.FixRestartService, Service: *service}
		case len(pos) > 0:
			r.Fix = api.SelfHealingAct{Type: api.FixCommand, Command: pos}
		default:
			return errors.New("say what fixes it: --restart SERVICE, or -- COMMAND ARGS...")
		}
		var out api.SelfHealingRule
		if err := c.do("POST", "/api/v1/self-healing", r, &out); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "created", out.ID)
		return nil
	case "delete", "rm":
		if err := need(args, 1, "rule id"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/self-healing/"+args[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "deleted", args[0])
		return nil
	}
	return fmt.Errorf("unknown self-healing command %q: list, create or delete", verb)
}
