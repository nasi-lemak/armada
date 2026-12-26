package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDependencyLicenses: every module in a released program has a licence
// that goes with Armada's, on every platform.
func TestDependencyLicenses(t *testing.T) {
	var mods []goModule
	seen := map[string]bool{}
	for _, plat := range agentPlatforms {
		goos, goarch, _ := strings.Cut(plat, "/")
		c := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}",
			"../../cmd/armada-server", "../../cmd/armada-agent", "../../cmd/armadactl")
		c.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		var stderr bytes.Buffer
		c.Stderr = &stderr // says why: a module that couldn't be fetched, for one
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%s: %v\n%s", plat, err, stderr.Bytes())
		}
		for _, l := range strings.Split(string(out), "\n") {
			if p, v, ok := strings.Cut(l, " "); ok && !seen[l] {
				seen[l] = true
				mods = append(mods, goModule{p, v})
			}
		}
	}
	text, kinds, err := notices(mods)
	if err != nil {
		t.Fatal(err)
	}
	if len(kinds) != len(mods)+1 || len(mods) < 15 {
		t.Errorf("%d licences for %d modules", len(kinds), len(mods))
	}
	for path, want := range map[string]string{
		"Go standard library": "BSD-3-Clause", "modernc.org/sqlite": "BSD-3-Clause",
		"github.com/google/go-tpm": "Apache-2.0", "github.com/google/uuid": "BSD-3-Clause",
		"github.com/golang-jwt/jwt/v5": "MIT", "github.com/godbus/dbus/v5": "BSD-2-Clause",
	} {
		if kinds[path] != want {
			t.Errorf("%s: %q, want %q", path, kinds[path], want)
		}
	}
	for _, want := range []string{"modernc.org/libc", "--- json/LICENSE", "SQLite", "Copyright 2009 The Go Authors"} {
		if !bytes.Contains(text, []byte(want)) {
			t.Errorf("the notices lack %q", want)
		}
	}
}

func TestModuleLicenseRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ file, text, want string }{
		"none":    {"README.md", "MIT", "has no licence file"},
		"GPL":     {"LICENSE", "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\nThe Apache License Version 2.0", "isn't one of those known"},
		"unknown": {"COPYING", "All rights reserved.", "isn't one of those known"},
		"folder":  {"sub/LICENSE", "All rights reserved.", "the licence in sub/LICENSE isn't one of those known"},
		"old BSD": {"LICENSE", "Redistribution and use in source and binary\nforms. All advertising materials must", "isn't one of those known"},
	} {
		dir := t.TempDir()
		if tc.file == "sub/LICENSE" {
			os.Mkdir(filepath.Join(dir, "sub"), 0o755)
			os.WriteFile(filepath.Join(dir, "LICENSE"), read("../../pkg/license/LICENSE"), 0o644)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, kind, err := moduleLicense(dir, true); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q, %v", name, kind, err)
		}
	}
}

func TestModuleLicenseThroughLink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "go")
	target, err := filepath.Abs("../../pkg/license")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err) // Windows without the privilege; the runner's GOROOT covers it
	}
	if _, kind, err := moduleLicense(link, false); err != nil || kind != "Apache-2.0" {
		t.Errorf("%q, %v", kind, err)
	}
}

// TestRepositoryLicenses: the parts meant to be built into other people's
// software carry the permissive licence, everything else the AGPL.
func TestRepositoryLicenses(t *testing.T) {
	for file, want := range map[string]string{
		"LICENSE":                "GNU AFFERO GENERAL PUBLIC LICENSE",
		"pkg/license/LICENSE":    "Apache License",
		"android/client/LICENSE": "Apache License",
		"examples/LICENSE":       "Apache License",
	} {
		b, err := os.ReadFile(filepath.Join("../..", file))
		if err != nil || !strings.HasPrefix(strings.TrimSpace(string(b)), want) {
			t.Errorf("%s: %v, want %s", file, err, want)
		}
	}
	// It must not pull in AGPL code: a backend imports it.
	out, err := exec.Command("go", "list", "-deps", "../../pkg/license").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(out)) {
		if strings.HasPrefix(p, module) && p != module+"/pkg/license" {
			t.Errorf("pkg/license uses %s, which is under the AGPL", p)
		}
	}
}
