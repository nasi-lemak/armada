package installer

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestShellConfig runs the part of install.sh that writes agent.json.
func TestShellConfig(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	lines := strings.Split(string(Shell), "\n")
	start, end := -1, -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "root_line=" && start < 0 {
			start = i
		}
		if start >= 0 && l == "JSON" {
			end = i
			break
		}
	}
	if start < 0 || end < 0 {
		t.Fatal("can't find the config block in install.sh")
	}
	block := strings.Join(lines[start:end+1], "\n")
	root := "sha256:" + strings.Repeat("0a", 32)
	for _, tc := range [][3]string{{"", "", ""}, {root, "", ""}, {"", "armada-agent", ""}, {root, "armada-agent", "1"}, {"", "", "1"}} {
		releaseRoot, runAs, hardwareKey := tc[0], tc[1], tc[2]
		dir := t.TempDir()
		cmd := exec.Command("sh", "-c", "set -eu\nCONF_DIR=$1\nSTATE_DIR=/var/lib/armada\nroot=$2\nrun_as=$3\nhardware_key=$4\nlog_files=\n"+block, "sh", dir, releaseRoot, runAs, hardwareKey)
		cmd.Env = append(os.Environ(), "ARMADA_SERVER_URL=https://fleet.example.com", "ARMADA_ENROLLMENT_TOKEN=et_1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "agent.json"))
		var cfg map[string]any
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatalf("agent.json with root %q isn't JSON: %v\n%s", releaseRoot, err, b)
		}
		if got, _ := cfg["run_as"].(string); got != runAs {
			t.Fatalf("run_as %q, want %q", got, runAs)
		}
		if got, _ := cfg["hardware_key"].(bool); got != (hardwareKey != "") {
			t.Fatalf("hardware_key %v with ARMADA_HARDWARE_KEY=%q", got, hardwareKey)
		}
		if got, _ := cfg["release_root"].(string); got != releaseRoot || cfg["server_url"] != "https://fleet.example.com" {
			t.Fatalf("agent.json: %s", b)
		}
	}
}

// The installer refuses a user it couldn't write into the config safely,
// before it downloads or changes anything.
func TestShellAgentUser(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	head, _, ok := strings.Cut(string(Shell), "BIN=/usr/local/bin/armada-agent\n")
	if !ok {
		t.Fatal("can't find the start of install.sh")
	}
	for user, good := range map[string]bool{"": true, "armada-agent": true, "nobody": true,
		"root": false, "-x": false, `a"b`: false, "a b": false, "a$(id)": false, "1000": false} {
		cmd := exec.Command("sh", "-c", head+"\necho accepted")
		cmd.Env = append(os.Environ(), "ARMADA_SERVER_URL=https://fleet.example.com", "ARMADA_ENROLLMENT_TOKEN=et_1", "ARMADA_AGENT_USER="+user)
		out, err := cmd.CombinedOutput()
		if (err == nil && strings.Contains(string(out), "accepted")) != good {
			t.Errorf("user %q: %v %s", user, err, out)
		}
		if !good && !strings.Contains(string(out), "ARMADA_AGENT_USER must be") {
			t.Errorf("user %q: %s", user, out)
		}
	}
}

func TestPinsRejectUnsafeValues(t *testing.T) {
	ok := Pins{ServerURL: "https://fleet.example.com", Version: "1.2.3+build.4", ReleaseRoot: "sha256:" + strings.Repeat("ab", 32),
		SHA256: map[string]string{"linux_amd64": strings.Repeat("cd", 32)}}
	if _, err := PinnedShell(ok); err != nil {
		t.Fatal(err)
	}
	if _, err := PinnedPowerShell(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(p *Pins){
		"url with a quote":   func(p *Pins) { p.ServerURL = "https://fleet.example.com/'$(id)'" },
		"url with a space":   func(p *Pins) { p.ServerURL = "https://fleet example.com" },
		"version with quote": func(p *Pins) { p.Version = "1.0'" },
		"version with $":     func(p *Pins) { p.Version = "1.0$(id)" },
		"short root":         func(p *Pins) { p.ReleaseRoot = "sha256:abc" },
		"bad digest":         func(p *Pins) { p.SHA256["linux_amd64"] = "nothex" },
		"bad platform":       func(p *Pins) { p.SHA256 = map[string]string{"linux;id": strings.Repeat("cd", 32)} },
		"no builds":          func(p *Pins) { p.SHA256 = nil },
		"note with newline":  func(p *Pins) { p.Notes = []string{"a\nrm -rf /"} },
	} {
		p := ok
		p.SHA256 = map[string]string{"linux_amd64": strings.Repeat("cd", 32)}
		change(&p)
		if _, err := PinnedShell(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := PinnedPowerShell(p); err == nil {
			t.Errorf("%s: accepted by PowerShell", name)
		}
	}
}

// install.sh runs under sh on devices: a carriage return (a Windows checkout
// without .gitattributes) would break every line of it.
func TestShellHasUnixLineEndings(t *testing.T) {
	if i := strings.IndexByte(string(Shell), '\r'); i >= 0 {
		t.Fatalf("install.sh has a carriage return at byte %d; it must keep LF line endings (see .gitattributes)", i)
	}
}
