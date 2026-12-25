package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSBOM(t *testing.T) {
	out := t.TempDir()
	bin := filepath.Join(out, binName("armada-server", "1.2.3", "linux/amd64"))
	c := exec.Command("go", "build", "-o", bin, "../../cmd/armada-server")
	c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	os.WriteFile(filepath.Join(out, "dependencies.txt"), []byte("not a binary"), 0o644)
	if err := sbom("1.2.3", out, time.Unix(1700000000, 0), map[string]string{"modernc.org/sqlite": "BSD-3-Clause"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "armada-1.2.3.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc spdxDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.CreationInfo.Created != "2023-11-14T22:13:20Z" {
		t.Errorf("header: %+v", doc)
	}
	byName := map[string]spdxPackage{}
	ids := map[string]bool{"SPDXRef-DOCUMENT": true}
	for _, p := range doc.Packages {
		byName[p.Name] = p
		if ids[p.SPDXID] {
			t.Errorf("duplicate id %s", p.SPDXID)
		}
		ids[p.SPDXID] = true
		if strings.ContainsAny(strings.TrimPrefix(p.SPDXID, "SPDXRef-"), "/@_ ") {
			t.Errorf("invalid SPDX id %s", p.SPDXID)
		}
	}
	main := byName[filepath.Base(bin)]
	if len(main.Checksums) != 1 || len(main.Checksums[0].Value) != 64 || main.PrimaryPurpose != "APPLICATION" {
		t.Errorf("binary package: %+v", main)
	}
	if p := byName["stdlib"]; len(p.ExternalRefs) != 1 || !strings.HasPrefix(p.ExternalRefs[0].Locator, "pkg:golang/stdlib@") {
		t.Errorf("stdlib: %+v", p)
	}
	if l := byName["modernc.org/sqlite"].LicenseDeclared; l != "BSD-3-Clause" || main.LicenseDeclared != armadaLicense {
		t.Errorf("licences: SQLite %q, the server %q", l, main.LicenseDeclared)
	}
	// The server uses modules (SQLite, age, ...): each must be there with a purl.
	deps := 0
	for _, p := range doc.Packages {
		if strings.Contains(p.Name, ".") && p.PrimaryPurpose == "LIBRARY" {
			deps++
			if !strings.HasPrefix(p.ExternalRefs[0].Locator, "pkg:golang/"+p.Name+"@") {
				t.Errorf("purl of %s: %v", p.Name, p.ExternalRefs)
			}
		}
	}
	if deps == 0 {
		t.Error("no module dependencies listed")
	}
	for _, r := range doc.Relationships {
		if !ids[r.Element] || !ids[r.Related] {
			t.Errorf("relationship to an unknown element: %+v", r)
		}
	}
	if _, ok := byName["dependencies.txt"]; ok {
		t.Error("a non-binary file is listed")
	}
}
