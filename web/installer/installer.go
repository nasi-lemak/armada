// Package installer holds the device install scripts: install.sh (Linux
// and macOS) and install.ps1 (Windows). The server serves them as they are;
// armadactl writes copies with pinned values (Pins), so a device can be
// installed without trusting what the server sends at that moment.
package installer

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Shell is served at /install.sh.
//
//go:embed install.sh
var Shell []byte

// PowerShell is served at /install.ps1.
//
//go:embed install.ps1
var PowerShell []byte

// Pins are the values a pinned installer carries instead of taking them
// from the server.
type Pins struct {
	ServerURL   string
	Version     string            // the armada-agent version to install
	ReleaseRoot string            // written to the agent's config as release_root
	SHA256      map[string]string // "linux_amd64" → hex digest of that build
	Notes       []string          // comment lines at the top
}

var (
	hexDigest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	rootPin    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	safeVer    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~_-]{0,63}$`)
	platformRe = regexp.MustCompile(`^[a-z0-9]+_[a-z0-9]+$`)
	safeURL    = regexp.MustCompile(`^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$`)
)

func (p Pins) check() error {
	if !safeURL.MatchString(p.ServerURL) {
		return fmt.Errorf("server URL %q can't be written into an installer", p.ServerURL)
	}
	if !safeVer.MatchString(p.Version) {
		return fmt.Errorf("version %q can't be written into an installer", p.Version)
	}
	if p.ReleaseRoot != "" && !rootPin.MatchString(p.ReleaseRoot) {
		return fmt.Errorf("release root %q is not sha256:<64 hex digits>", p.ReleaseRoot)
	}
	if len(p.SHA256) == 0 {
		return fmt.Errorf("no builds to pin")
	}
	for plat, sum := range p.SHA256 {
		if !platformRe.MatchString(plat) || !hexDigest.MatchString(sum) {
			return fmt.Errorf("bad pin %s=%s", plat, sum)
		}
	}
	for _, n := range p.Notes {
		if strings.ContainsAny(n, "\r\n") {
			return fmt.Errorf("note lines can't contain line breaks")
		}
	}
	return nil
}

func (p Pins) platforms() []string {
	var ps []string
	for k := range p.SHA256 {
		ps = append(ps, k)
	}
	slices.Sort(ps)
	return ps
}

// PinnedShell is install.sh with the pins set at the top. Values in the
// environment can't override them, except the server URL (a device may
// reach the server by another name).
func PinnedShell(p Pins) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("#!/bin/sh\n")
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "# %s\n", n)
	}
	fmt.Fprintf(&b, ": \"${ARMADA_SERVER_URL:=%s}\"\n", p.ServerURL)
	b.WriteString("ARMADA_PINNED=1\n")
	fmt.Fprintf(&b, "ARMADA_AGENT_VERSION='%s'\n", p.Version)
	fmt.Fprintf(&b, "ARMADA_RELEASE_ROOT='%s'\n", p.ReleaseRoot)
	b.WriteString("ARMADA_AGENT_SHA256=\n")
	for _, plat := range p.platforms() {
		fmt.Fprintf(&b, "ARMADA_AGENT_SHA256_%s='%s'\n", plat, p.SHA256[plat])
	}
	b.WriteString("\n")
	b.Write(bytes.TrimPrefix(Shell, []byte("#!/bin/sh\n")))
	return b.Bytes(), nil
}

// PinnedPowerShell is install.ps1 with the pins set at the top.
func PinnedPowerShell(p Pins) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "# %s\n", n)
	}
	fmt.Fprintf(&b, "if (-not $env:ARMADA_SERVER_URL) { $env:ARMADA_SERVER_URL = '%s' }\n", p.ServerURL)
	b.WriteString("$env:ARMADA_PINNED = '1'\n")
	fmt.Fprintf(&b, "$env:ARMADA_AGENT_VERSION = '%s'\n", p.Version)
	fmt.Fprintf(&b, "$env:ARMADA_RELEASE_ROOT = '%s'\n", p.ReleaseRoot)
	b.WriteString("$env:ARMADA_AGENT_SHA256 = $null\n")
	for _, plat := range p.platforms() {
		fmt.Fprintf(&b, "$env:ARMADA_AGENT_SHA256_%s = '%s'\n", plat, p.SHA256[plat])
	}
	b.WriteString("\n")
	b.Write(PowerShell)
	return b.Bytes(), nil
}
