package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestAgentPostinstWritesConfig runs the .deb's postinst with its paths
// moved into a temporary directory.
func TestAgentPostinstWritesConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a .deb's postinst runs only on Linux")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	root := "sha256:" + strings.Repeat("0a", 32)
	for _, tc := range []struct {
		name, releaseRoot string
		written           bool
		user, runAs       string
		hardwareKey       string
	}{
		{name: "agent user", releaseRoot: root, written: true, user: "nobody", runAs: "nobody"},
		{name: "agent user root", written: true, user: "root"},
		{name: "agent user quote", written: true, user: `a"b`},
		{name: "hardware key", releaseRoot: root, written: true, user: "nobody", runAs: "nobody", hardwareKey: "1"},
		{name: "no root", releaseRoot: "", written: true},
		{name: "root", releaseRoot: root, written: true},
		{name: "bad root", releaseRoot: "sha256:abc", written: false},
		{name: "upper case", releaseRoot: strings.ToUpper(root), written: false},
		{name: "no prefix", releaseRoot: strings.Repeat("0a", 32), written: false},
		{name: "quote", releaseRoot: root[:70] + `"`, written: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			script := strings.NewReplacer(
				"/etc/armada", filepath.Join(dir, "etc"),
				"/var/lib/armada", filepath.Join(dir, "state"),
				"/run/systemd/system", filepath.Join(dir, "no-systemd"),
			).Replace(agentPostinst)
			cmd := exec.Command("sh", "-c", script, "postinst", "configure")
			cmd.Env = append(os.Environ(), "ARMADA_SERVER_URL=https://fleet.example.com/", "ARMADA_ENROLLMENT_TOKEN=et_1",
				"ARMADA_RELEASE_ROOT="+tc.releaseRoot, "ARMADA_AGENT_USER="+tc.user, "ARMADA_HARDWARE_KEY="+tc.hardwareKey)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("postinst: %v\n%s", err, out)
			}
			b, err := os.ReadFile(filepath.Join(dir, "etc", "agent.json"))
			if !tc.written {
				if err == nil || !strings.Contains(string(out), "ARMADA_RELEASE_ROOT must look like") {
					t.Fatalf("wrote a config with release root %q:\n%s", tc.releaseRoot, out)
				}
				return
			}
			var cfg map[string]any
			if err != nil || json.Unmarshal(b, &cfg) != nil {
				t.Fatalf("config %v:\n%s\n%s", err, b, out)
			}
			if cfg["server_url"] != "https://fleet.example.com" || cfg["enrollment_token"] != "et_1" {
				t.Fatalf("config: %s", b)
			}
			if got, _ := cfg["run_as"].(string); got != tc.runAs {
				t.Fatalf("run_as %q, want %q", got, tc.runAs)
			}
			if got, _ := cfg["hardware_key"].(bool); got != (tc.hardwareKey == "1") {
				t.Fatalf("hardware_key %v with ARMADA_HARDWARE_KEY=%q", got, tc.hardwareKey)
			}
			if got, _ := cfg["release_root"].(string); got != tc.releaseRoot {
				t.Fatalf("release_root %q, want %q", got, tc.releaseRoot)
			}
		})
	}
}
