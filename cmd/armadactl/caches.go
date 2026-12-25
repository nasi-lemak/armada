package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
)

// caches manages site caches: agents that keep release files for the
// devices near them.
func (c *cli) caches(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var list []api.ArtifactCache
		if err := c.do("GET", "/api/v1/artifact-caches", nil, &list); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(list)
		}
		if len(list) == 0 {
			fmt.Fprintln(c.out, "no site caches")
			return nil
		}
		for _, sc := range list {
			state := "offline"
			if sc.Online {
				state = "online"
			}
			fmt.Fprintf(c.out, "%s  %-20s on %s (%s), %s\n    serves %s: %d devices\n", sc.ID, sc.Name, sc.DeviceName, state, sc.URL,
				labelText(sc.Serves), sc.Devices)
			if r := sc.Report; r != nil {
				fmt.Fprintf(c.out, "    %d files, %s of %s; %d served from the cache, %d fetched from the server, %d failed; reported %s\n",
					r.Files, mb(r.Bytes), mb(r.MaxBytes), r.Hits, r.Fills, r.Errors, sc.ReportAt.Local().Format("01-02 15:04"))
				if r.LastError != "" {
					fmt.Fprintf(c.out, "    last error: %s\n", r.LastError)
				}
			} else {
				fmt.Fprintln(c.out, "    no report yet: set artifact_cache in the device's agent config")
			}
		}
		return nil
	case "add":
		fs := flag.NewFlagSet("caches add", flag.ContinueOnError)
		device := fs.String("device", "", "")
		u := fs.String("url", "", "")
		var serves multiFlag
		fs.Var(&serves, "serve", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 || *device == "" || *u == "" || len(serves) == 0 {
			return errors.New("usage: caches add NAME --device ID --url http://ADDRESS:8089 --serve KEY=VALUE [--serve ...]")
		}
		req := api.ArtifactCacheRequest{Name: pos[0], DeviceID: *device, URL: *u, Serves: map[string]string{}}
		for _, s := range serves {
			k, v, ok := strings.Cut(s, "=")
			if !ok || k == "" {
				return errors.New("--serve must look like key=value")
			}
			req.Serves[k] = v
		}
		var sc api.ArtifactCache
		if err := c.do("POST", "/api/v1/artifact-caches", req, &sc); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "added %s: devices with %s download from %s first\n", sc.ID, labelText(sc.Serves), sc.URL)
		return nil
	case "remove", "rm", "delete":
		if len(args) != 1 {
			return errors.New("usage: caches remove ID")
		}
		if err := c.do("DELETE", "/api/v1/artifact-caches/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "removed; its devices download from the server again")
		return nil
	}
	return fmt.Errorf("unknown caches command %q (list, add, remove)", verb)
}

func mb(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", n>>10)
}
