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
	}{
		{"no root", "", true},
		{"root", root, true},
		{"bad root", "sha256:abc", false},
		{"upper case", strings.ToUpper(root), false},
		{"no prefix", strings.Repeat("0a", 32), false},
		{"quote", root[:70] + `"`, false},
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
				"ARMADA_RELEASE_ROOT="+tc.releaseRoot)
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
			if got, _ := cfg["release_root"].(string); got != tc.releaseRoot {
				t.Fatalf("release_root %q, want %q", got, tc.releaseRoot)
			}
		})
	}
}
