package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

const (
	// armadaLicense is the SPDX identifier of the licence in LICENSE.
	armadaLicense = "AGPL-3.0-only"
	noticesFile   = "THIRD_PARTY_LICENSES.txt"
)

// licenseFiles matches the files whose text goes with a module.
var licenseFiles = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents|copyright)([.-].*)?$|^[a-z]+-licen[cs]e(\..*)?$`)

type goModule struct{ Path, Version string }

// notices returns the licence texts of the Go toolchain and the modules, and
// each module's licence as an SPDX identifier. It fails for a module without
// a licence, or with one that isn't known to be compatible with Armada's.
func notices(mods []goModule) ([]byte, map[string]string, error) {
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	var b bytes.Buffer
	b.WriteString("Armada's programs contain the Go standard library and the modules below.\nThese are their licences.\n")
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, nil, err
	}
	std := goModule{"Go standard library", strings.TrimPrefix(runtime.Version(), "go")}
	kinds := map[string]string{}
	var errs []error
	add := func(m goModule, dir string, nested bool) {
		texts, kind, err := moduleLicense(dir, nested)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", m.Path, m.Version, err))
			return
		}
		kinds[m.Path] = kind
		fmt.Fprintf(&b, "\n%s\n%s %s (%s)\n%s\n", strings.Repeat("=", 78), m.Path, m.Version, kind, strings.Repeat("=", 78))
		for _, t := range texts {
			fmt.Fprintf(&b, "\n%s\n", bytes.TrimSpace(t))
		}
	}
	add(std, strings.TrimSpace(string(root)), false) // its folders hold the toolchain, which isn't in the programs
	for _, m := range mods {
		if _, done := kinds[m.Path]; done {
			continue
		}
		c := exec.Command("go", "mod", "download", "-json", m.Path+"@"+m.Version)
		out, err := c.Output()
		var info struct{ Dir, Error string }
		if jerr := json.Unmarshal(out, &info); jerr != nil || info.Dir == "" {
			errs = append(errs, fmt.Errorf("%s %s: go mod download: %v %s", m.Path, m.Version, err, info.Error))
			continue
		}
		add(m, info.Dir, true)
	}
	return b.Bytes(), kinds, errors.Join(errs...)
}

// moduleLicense reads the licence files of the module in dir. The first one,
// by name, that is a known licence says what the module's licence is. A
// folder with code from elsewhere can have its own, which must be known too;
// nested says whether to look for those.
func moduleLicense(dir string, nested bool) (texts [][]byte, kind string, err error) {
	const unknown = "isn't one of those known to be compatible with Armada's: check it, then add it to licenseKind"
	// Through DirFS, as dir itself may be a link: GOROOT is one on GitHub's
	// Windows machines, and filepath.WalkDir doesn't follow it.
	fsys := os.DirFS(dir)
	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); rel != "." && (!nested || strings.HasPrefix(n, ".") || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !licenseFiles.MatchString(d.Name()) || strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		t, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		k := licenseKind(t)
		if !strings.Contains(rel, "/") {
			if kind == "" {
				kind = k
			}
		} else {
			if k == "" {
				return fmt.Errorf("the licence in %s %s", rel, unknown)
			}
			t = append([]byte("--- "+rel+"\n\n"), t...)
		}
		texts = append(texts, t)
		return nil
	})
	switch {
	case err != nil:
		return nil, "", err
	case len(texts) == 0:
		return nil, "", errors.New("has no licence file")
	case kind == "":
		return nil, "", errors.New("its licence " + unknown)
	}
	return texts, kind, nil
}

// licenseKind recognises the licences that code in Armada may have.
func licenseKind(text []byte) string {
	t := strings.Join(strings.Fields(string(text)), " ")
	has := func(s string) bool { return strings.Contains(t, s) }
	switch {
	case has("GENERAL PUBLIC LICENSE"):
		return "" // some versions are compatible, some aren't
	case has("Apache License Version 2.0"):
		return "Apache-2.0"
	case has("Redistribution and use in source and binary forms") && has("endorse or promote"):
		return "BSD-3-Clause"
	case has("Redistribution and use in source and binary forms") && !has("advertising materials"):
		return "BSD-2-Clause"
	case has("Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted"):
		return "ISC"
	case has("Permission is hereby granted, free of charge, to any person obtaining a copy"):
		return "MIT"
	}
	return ""
}

// binaryModules lists the modules compiled into the programs.
func binaryModules(paths []string) ([]goModule, error) {
	seen := map[goModule]bool{}
	var mods []goModule
	for _, p := range paths {
		bi, err := buildinfo.ReadFile(p)
		if err != nil {
			return nil, err
		}
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			if m := (goModule{d.Path, d.Version}); !seen[m] {
				seen[m] = true
				mods = append(mods, m)
			}
		}
	}
	return mods, nil
}

// writeLicenses puts LICENSE and the third-party notices for the programs in
// dir, and returns the modules' licences.
func writeLicenses(dir string, programs []string) (map[string]string, error) {
	mods, err := binaryModules(programs)
	if err != nil {
		return nil, err
	}
	text, kinds, err := notices(mods)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), read("LICENSE"), 0o644); err != nil {
		return nil, err
	}
	return kinds, os.WriteFile(filepath.Join(dir, noticesFile), text, 0o644)
}
