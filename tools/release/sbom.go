package main

import (
	"cmp"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// An SPDX 2.3 document (the JSON subset Armada writes): each binary of the
// release, the Go modules and standard library compiled into it, and
// CONTAINS relationships between them. It is built from the binaries' own
// build information, so it lists exactly what was compiled in.

type spdxDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreation       `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID           string    `json:"SPDXID"`
	Name             string    `json:"name"`
	VersionInfo      string    `json:"versionInfo,omitempty"`
	DownloadLocation string    `json:"downloadLocation"`
	FilesAnalyzed    bool      `json:"filesAnalyzed"`
	Checksums        []spdxSum `json:"checksums,omitempty"`
	ExternalRefs     []spdxRef `json:"externalRefs,omitempty"`
	PrimaryPurpose   string    `json:"primaryPackagePurpose,omitempty"`
	Supplier         string    `json:"supplier,omitempty"`
	Comment          string    `json:"comment,omitempty"`
	LicenseConcluded string    `json:"licenseConcluded"`
	LicenseDeclared  string    `json:"licenseDeclared"`
	CopyrightText    string    `json:"copyrightText"`
}

type spdxSum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

// spdxID makes a valid SPDX identifier (letters, digits, . and -).
func spdxID(parts ...string) string {
	s := strings.Join(parts, "-")
	return "SPDXRef-" + strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, s)
}

// sbom writes armada-<version>.spdx.json for the binaries of the release.
// licenses holds the SPDX identifier of each module's licence.
func sbom(v, out string, created time.Time, licenses map[string]string) error {
	doc := spdxDoc{
		SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT",
		Name:              "armada-" + v,
		DocumentNamespace: "https://" + module + "/releases/" + v + "/sbom",
		CreationInfo:      spdxCreation{Created: created.UTC().Format(time.RFC3339), Creators: []string{"Tool: armada tools/release"}},
	}
	seen := map[string]bool{}
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	var bins []string
	for _, e := range entries {
		if !e.IsDir() && (strings.HasPrefix(e.Name(), "armada-") || strings.HasPrefix(e.Name(), "armadactl")) &&
			!strings.HasSuffix(e.Name(), ".deb") && !strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".txt") {
			bins = append(bins, e.Name())
		}
	}
	sort.Strings(bins)
	for _, name := range bins {
		path := filepath.Join(out, name)
		bi, err := buildinfo.ReadFile(path)
		if err != nil {
			continue // not a Go binary
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		binID := spdxID("File", name)
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID: binID, Name: name, VersionInfo: v, DownloadLocation: "NOASSERTION", PrimaryPurpose: "APPLICATION",
			Checksums: []spdxSum{{"SHA256", hex.EncodeToString(sum[:])}}, Comment: "built from " + bi.Main.Path + " with " + bi.GoVersion,
			LicenseConcluded: "NOASSERTION", LicenseDeclared: armadaLicense, CopyrightText: "NOASSERTION",
		})
		doc.Relationships = append(doc.Relationships, spdxRelationship{"SPDXRef-DOCUMENT", "DESCRIBES", binID})
		std := spdxID("Package", "golang-stdlib", bi.GoVersion)
		if !seen[std] {
			seen[std] = true
			doc.Packages = append(doc.Packages, spdxPackage{
				SPDXID: std, Name: "stdlib", VersionInfo: strings.TrimPrefix(bi.GoVersion, "go"), DownloadLocation: "https://go.dev/dl/",
				ExternalRefs:     []spdxRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/stdlib@" + strings.TrimPrefix(bi.GoVersion, "go")}},
				PrimaryPurpose:   "LIBRARY",
				LicenseConcluded: "NOASSERTION", LicenseDeclared: "BSD-3-Clause", CopyrightText: "NOASSERTION",
			})
		}
		doc.Relationships = append(doc.Relationships, spdxRelationship{binID, "CONTAINS", std})
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			id := spdxID("Package", d.Path, d.Version)
			if !seen[id] {
				seen[id] = true
				p := spdxPackage{
					SPDXID: id, Name: d.Path, VersionInfo: d.Version, DownloadLocation: "https://proxy.golang.org/" + d.Path + "/@v/" + d.Version + ".zip",
					ExternalRefs:     []spdxRef{{"PACKAGE-MANAGER", "purl", fmt.Sprintf("pkg:golang/%s@%s", d.Path, d.Version)}},
					PrimaryPurpose:   "LIBRARY",
					LicenseConcluded: "NOASSERTION", LicenseDeclared: cmp.Or(licenses[d.Path], "NOASSERTION"), CopyrightText: "NOASSERTION",
				}
				if d.Sum != "" {
					p.Comment = "go.sum " + d.Sum
				}
				doc.Packages = append(doc.Packages, p)
			}
			doc.Relationships = append(doc.Relationships, spdxRelationship{binID, "CONTAINS", id})
		}
	}
	if len(bins) == 0 {
		return fmt.Errorf("no binaries in %s", out)
	}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "armada-"+v+".spdx.json"), append(b, '\n'), 0o644)
}
