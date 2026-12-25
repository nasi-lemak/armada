package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func (c *cli) apps(verb string, args []string) error {
	switch verb {
	case "", "list", "ls":
		var apps []api.App
		if err := c.do("GET", "/api/v1/apps", nil, &apps); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(apps)
		}
		var rows [][]string
		for _, a := range apps {
			lic := "off"
			if a.Licensing {
				lic = (time.Duration(a.LicenseTTLSeconds) * time.Second).String() + " licenses"
			}
			var short []string
			for _, s := range a.Signers {
				short = append(short, s[:16]+"…")
			}
			rows = append(rows, []string{a.Package, dash(a.Name), strings.Join(short, ","), lic})
		}
		c.table("PACKAGE\tNAME\tSIGNERS\tLICENSING", rows)
		return nil
	case "set", "register", "put":
		fs := flag.NewFlagSet("apps set", flag.ContinueOnError)
		name := fs.String("name", "", "")
		lic := fs.Bool("license", false, "")
		ttl := fs.Duration("license-ttl", time.Hour, "")
		var signers multiFlag
		fs.Var(&signers, "signer", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "package name"); err != nil {
			return err
		}
		if len(signers) == 0 {
			return errors.New("at least one --signer (SHA-256 of the signing certificate) is required")
		}
		var a api.App
		body := api.App{Name: *name, Signers: signers, Licensing: *lic, LicenseTTLSeconds: int64(ttl.Seconds())}
		if err := c.do("PUT", "/api/v1/apps/"+url.PathEscape(pos[0]), body, &a); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(a)
		}
		fmt.Fprintf(c.out, "%s registered (%d signer(s), licensing %v)\n", a.Package, len(a.Signers), a.Licensing)
		return nil
	case "delete", "rm":
		if err := need(args, 1, "package name"); err != nil {
			return err
		}
		if err := c.do("DELETE", "/api/v1/apps/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "removed", args[0])
		return nil
	}
	return fmt.Errorf("unknown apps command %q", verb)
}

func (c *cli) android(verb string, args []string) error {
	if verb != "qr" {
		return fmt.Errorf("unknown android command %q (try: android qr)", verb)
	}
	fs := flag.NewFlagSet("android qr", flag.ContinueOnError)
	token := fs.String("token", "", "")
	ssid := fs.String("wifi-ssid", "", "")
	pass := fs.String("wifi-password", "", "")
	sec := fs.String("wifi-security", "", "")
	out := fs.String("out", "armada-android-qr.png", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *token == "" {
		return errors.New("--token is required (create one with: armadactl tokens create)")
	}
	var r struct {
		Payload     string   `json:"payload"`
		QRPNG       string   `json:"qr_png"`
		DownloadURL string   `json:"download_url"`
		ReleaseRoot string   `json:"release_root,omitempty"`
		Warnings    []string `json:"warnings"`
	}
	body := map[string]string{"enrollment_token": *token, "wifi_ssid": *ssid, "wifi_password": *pass, "wifi_security": *sec}
	if err := c.do("POST", "/api/v1/android/provisioning", body, &r); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(r)
	}
	png, err := base64.StdEncoding.DecodeString(r.QRPNG)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, png, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Wrote %s. On a new or factory-reset Android device, tap the welcome screen six times and scan it.\n", *out)
	if r.ReleaseRoot != "" {
		fmt.Fprintln(c.out, "It pins the release root", r.ReleaseRoot)
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(c.out, "warning:", w)
	}
	return nil
}
