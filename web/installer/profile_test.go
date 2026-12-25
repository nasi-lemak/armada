package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The hardened drop-in in install.sh is the one in deploy/, and systemd
// accepts it and scores it as a real reduction of the agent's exposure.
func TestHardenedProfile(t *testing.T) {
	want, err := os.ReadFile("../../deploy/armada-agent-hardened.conf")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(Shell), "<<'DROPIN'\n")
	got, _, ok2 := strings.Cut(rest, "DROPIN\n")
	if !ok || !ok2 || got != string(want) {
		t.Fatalf("install.sh's hardened drop-in differs from deploy/armada-agent-hardened.conf")
	}
	unit, err := os.ReadFile("../../deploy/armada-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	// See the units: User= stops the sandboxed agent from using run_as.
	_, rest, _ = strings.Cut(string(Shell), "<<'UNIT'\n")
	installed, _, _ := strings.Cut(rest, "UNIT\n")
	for name, u := range map[string]string{"deploy": string(unit), "install.sh": installed} {
		if !strings.Contains(u, "ExecStart=") || !strings.Contains(u, "\nEnvironment=HOME=/root ") || regexp.MustCompile(`(?m)^User=`).MatchString(u) {
			t.Errorf("the unit in %s must set HOME and not User:\n%s", name, u)
		}
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("no systemd-analyze to check the units with")
	}
	// The unit with the drop-in applied (offline analysis doesn't read
	// drop-ins), starting a program that exists.
	full := regexp.MustCompile(`(?m)^ExecStart=.*$`).ReplaceAllString(string(unit), "ExecStart=/bin/true")
	settings := regexp.MustCompile(`(?m)^(#.*|\[Service\])\n`).ReplaceAllString(string(want), "")
	hardened := strings.Replace(full, "[Install]", settings+"\n[Install]", 1)

	dir := t.TempDir()
	score := func(name, content string) float64 {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(content), 0o644)
		out, _ := exec.Command("systemd-analyze", "verify", path).CombinedOutput()
		if problems := aboutUnit(string(out), dir); problems != "" {
			t.Errorf("systemd-analyze verify %s:\n%s", name, problems)
		}
		out, _ = exec.Command("systemd-analyze", "security", "--offline=yes", path).CombinedOutput()
		m := regexp.MustCompile(`Overall exposure level for \S+: ([0-9.]+)`).FindSubmatch(out)
		if m == nil {
			t.Fatalf("no exposure level for %s:\n%s", name, out)
		}
		f, _ := strconv.ParseFloat(string(m[1]), 64)
		return f
	}
	f, h := score("armada-agent.service", full), score("armada-agent-hardened.service", hardened)
	t.Logf("exposure: full profile %.1f, hardened %.1f", f, h)
	if h > 3.5 || f-h < 5 {
		t.Errorf("hardened profile exposure %.1f (full %.1f): it should be at most 3.5", h, f)
	}
}

// aboutUnit keeps the lines of systemd-analyze's output that aren't about
// some other unit file installed on the machine (e.g. a distribution's own
// unit using a setting its systemd has since dropped).
func aboutUnit(out, dir string) string {
	var keep []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		path, _, _ := strings.Cut(line, ":")
		if line == "" || strings.HasPrefix(path, "/") && !strings.HasPrefix(path, dir+"/") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "\n")
}
