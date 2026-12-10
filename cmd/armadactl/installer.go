package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/rollout"
	"github.com/nasi-lemak/armada/internal/trust"
	"github.com/nasi-lemak/armada/web/installer"
)

// installer writes an install script with the agent's version and
// checksums pinned. The checksums come from release manifests verified
// here, against the release root the owner pins, so a device installed
// with it doesn't depend on what the server sends at install time. The
// script itself comes from this binary, not from the server.
func (c *cli) installer(args []string) error {
	fs := flag.NewFlagSet("installer", flag.ContinueOnError)
	windows := fs.Bool("windows", false, "")
	version := fs.String("version", "", "")
	channel := fs.String("channel", "stable", "")
	root := fs.String("release-root", os.Getenv("ARMADA_RELEASE_ROOT"), "")
	trustServer := fs.Bool("trust-server", false, "")
	serverURL := fs.String("server-url", c.server, "")
	out := fs.String("o", "", "")
	if _, err := parse(fs, slices.DeleteFunc(args, func(a string) bool { return a == "" })); err != nil {
		return err
	}
	if *root != "" && *trustServer {
		return errors.New("--release-root and --trust-server don't go together")
	}
	if *root == "" && !*trustServer {
		return errors.New("say which release root to check the agent against: --release-root sha256:... (printed by armadactl trust init; or set ARMADA_RELEASE_ROOT). " +
			"Without release trust, --trust-server pins what the server says now, which only protects against later changes")
	}
	now := time.Now()

	var rels []*api.Release
	if err := c.do("GET", "/api/v1/releases?package="+api.AgentPackage, nil, &rels); err != nil {
		return err
	}
	osOK := func(o string) bool {
		return (o == "windows") == *windows && (o == "linux" || o == "darwin" || o == "windows")
	}
	if *version == "" {
		for _, r := range rels {
			if r.Channel == *channel && osOK(r.OS) && r.Arch != "" && (*version == "" || rollout.Compare(r.Version, *version) > 0) {
				*version = r.Version
			}
		}
		if *version == "" {
			return fmt.Errorf("no %s release in channel %s for %s", api.AgentPackage, *channel, map[bool]string{true: "Windows", false: "Linux or macOS"}[*windows])
		}
	}

	var state *trust.State
	if *root != "" {
		st, err := c.trustStatus()
		if err != nil {
			return err
		}
		b := &trust.Bundle{}
		for _, raw := range st.Roots {
			var e trust.Envelope
			if err := json.Unmarshal(raw, &e); err != nil {
				return fmt.Errorf("the server's root: %w", err)
			}
			b.Roots = append(b.Roots, &e)
		}
		if len(st.Delegations) > 0 {
			var e trust.Envelope
			if err := json.Unmarshal(st.Delegations, &e); err != nil {
				return fmt.Errorf("the server's delegations: %w", err)
			}
			b.Delegations = &e
		}
		state = &trust.State{}
		if _, err := state.Update(b, *root, now); err != nil {
			return fmt.Errorf("checking the server's release trust against %s: %w", *root, err)
		}
		if state.Delegations == nil {
			return errors.New("no release keys are delegated yet (armadactl trust delegate)")
		}
	}

	pins := installer.Pins{ServerURL: strings.TrimRight(*serverURL, "/"), Version: *version, ReleaseRoot: *root, SHA256: map[string]string{}}
	var platforms []string
	for _, listed := range rels {
		if listed.Version != *version || !osOK(listed.OS) || listed.Arch == "" {
			continue
		}
		plat := listed.OS + "_" + listed.Arch
		if _, dup := pins.SHA256[plat]; dup {
			return fmt.Errorf("two %s %s releases for %s", api.AgentPackage, *version, plat)
		}
		if state != nil {
			var rel api.Release // the single-release view signs a manifest if the server's key may
			if err := c.do("GET", "/api/v1/releases/"+listed.ID, nil, &rel); err != nil {
				return err
			}
			if len(rel.Manifest) == 0 {
				return fmt.Errorf("%s %s for %s has no signed manifest; upload it with --signing-key or delegate the server's key", api.AgentPackage, *version, plat)
			}
			var e trust.Envelope
			if err := json.Unmarshal(rel.Manifest, &e); err != nil {
				return fmt.Errorf("%s: manifest: %w", plat, err)
			}
			m, err := state.Verify(&e, now)
			if err != nil {
				return fmt.Errorf("%s %s for %s: %w", api.AgentPackage, *version, plat, err)
			}
			if msg := m.Matches(api.AgentPackage, *version, rel.SHA256, rel.Size); msg != "" {
				return fmt.Errorf("%s %s for %s: %s", api.AgentPackage, *version, plat, msg)
			}
			if m.OS != listed.OS || m.Arch != listed.Arch {
				return fmt.Errorf("%s %s for %s: the signed manifest is for %s/%s", api.AgentPackage, *version, plat, m.OS, m.Arch)
			}
			// Pin the signed digest, not the server's copy of it.
			pins.SHA256[plat] = strings.TrimPrefix(m.SHA256, "sha256:")
		} else {
			pins.SHA256[plat] = listed.SHA256
		}
		platforms = append(platforms, listed.OS+"/"+listed.Arch)
	}
	if len(platforms) == 0 {
		return fmt.Errorf("no %s %s builds for %s", api.AgentPackage, *version, map[bool]string{true: "Windows", false: "Linux or macOS"}[*windows])
	}
	slices.Sort(platforms)
	how := "checksums verified against release root " + *root
	if state == nil {
		how = "checksums as the server reported them (not verified against a release root)"
	}
	pins.Notes = []string{
		fmt.Sprintf("Armada agent installer made by armadactl on %s for %s.", now.UTC().Format("2006-01-02"), pins.ServerURL),
		fmt.Sprintf("Installs armada-agent %s (%s); %s.", *version, strings.Join(platforms, ", "), how),
	}
	var script []byte
	var err error
	if *windows {
		pins.Notes = append(pins.Notes, "Run in an elevated PowerShell: $env:ARMADA_ENROLLMENT_TOKEN='et_...'; .\\install.ps1")
		script, err = installer.PinnedPowerShell(pins)
	} else {
		pins.Notes = append(pins.Notes, "Run as root: ARMADA_ENROLLMENT_TOKEN=et_... sh install.sh")
		script, err = installer.PinnedShell(pins)
	}
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = c.out.Write(script)
		return err
	}
	if err := os.WriteFile(*out, script, 0o755); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "wrote %s: armada-agent %s for %s; %s\n", *out, *version, strings.Join(platforms, ", "), how)
	return nil
}
