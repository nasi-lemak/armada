package main

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

// An offline bundle carries releases to a server that can't reach the one
// they were uploaded to (an air-gapped site). It is a tar file:
//
//	bundle.json            what is in it (bundleIndex), first
//	artifacts/<sha256>     each artifact, named by its SHA-256
//
// Nothing in it is trusted for being in it. Every release must have a
// manifest signed by a key its release root delegates, and the bundle
// carries the root chain and the delegations, so it is checked against a
// root hash the importer already trusts (pinned, or the importing server's
// own), offline, before anything is uploaded. The importing server checks
// each manifest again, and its devices check them once more. What the
// manifests don't sign (channel, notes) is description only.
const bundleFormat = 1

type bundleIndex struct {
	Format   int             `json:"format"`
	Created  time.Time       `json:"created"`
	Trust    trust.Bundle    `json:"trust"`
	Releases []bundleRelease `json:"releases"`
}

type bundleRelease struct {
	Package         string          `json:"package"`
	Version         string          `json:"version"`
	Channel         string          `json:"channel,omitempty"`
	OS              string          `json:"os,omitempty"`
	Arch            string          `json:"arch,omitempty"`
	Notes           string          `json:"notes,omitempty"`
	SecurityVersion int64           `json:"security_version,omitempty"`
	VersionCode     int64           `json:"version_code,omitempty"`
	Size            int64           `json:"size"`
	SHA256          string          `json:"sha256"`
	Manifest        json.RawMessage `json:"manifest"`
}

func (r bundleRelease) name() string {
	s := r.Package + " " + r.Version
	if r.OS != "" || r.Arch != "" {
		s += " (" + dash(r.OS) + "/" + dash(r.Arch) + ")"
	}
	return s
}

const (
	bundleIndexName = "bundle.json"
	maxBundleIndex  = 64 << 20
	// maxBundleArtifact bounds one artifact (the server's own default
	// limit is lower; the server refuses what it won't take anyway).
	maxBundleArtifact = 16 << 30
)

var (
	bundleArtifactName = regexp.MustCompile(`^artifacts/([0-9a-f]{64})$`)
	sha256Hex          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (c *cli) bundle(verb string, args []string) error {
	switch verb {
	case "export":
		return c.bundleExport(args)
	case "verify", "check":
		fs := flag.NewFlagSet("bundle verify", flag.ContinueOnError)
		pin := fs.String("release-root", "", "")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "bundle file"); err != nil {
			return err
		}
		if *pin == "" {
			return errors.New("--release-root sha256:... is required: the root hash you trust (armadactl trust on the server the bundle came from)")
		}
		b, err := openBundle(pos[0], *pin, time.Now())
		if err != nil {
			return err
		}
		defer b.close()
		return c.bundleSummary(b, "verified")
	case "import":
		return c.bundleImport(args)
	}
	return fmt.Errorf("unknown bundle command %q (export, verify, import)", verb)
}

// bundleExport writes the chosen releases, their manifests and the release
// trust into a bundle file.
func (c *cli) bundleExport(args []string) error {
	fs := flag.NewFlagSet("bundle export", flag.ContinueOnError)
	var ids, pkgs multiFlag
	fs.Var(&ids, "release", "")
	fs.Var(&pkgs, "package", "")
	channel := fs.String("channel", "", "")
	out := fs.String("o", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-o FILE is required")
	}
	if len(ids) == 0 && len(pkgs) == 0 {
		return errors.New("say what to export: --release ID or --package P (repeatable)")
	}
	var st api.TrustStatus
	if err := c.do("GET", "/api/v1/trust", nil, &st); err != nil {
		return err
	}
	if st.RootVersion == 0 || len(st.Delegations) == 0 {
		return errors.New("this server has no release root and delegated keys: bundles carry signed releases only (see armadactl trust)")
	}
	idx := bundleIndex{Format: bundleFormat, Created: time.Now().UTC()}
	for _, r := range st.Roots {
		var e trust.Envelope
		if err := json.Unmarshal(r, &e); err != nil {
			return fmt.Errorf("the server's release root: %w", err)
		}
		idx.Trust.Roots = append(idx.Trust.Roots, &e)
	}
	idx.Trust.Delegations = &trust.Envelope{}
	if err := json.Unmarshal(st.Delegations, idx.Trust.Delegations); err != nil {
		return fmt.Errorf("the server's delegations: %w", err)
	}

	var rels []api.Release
	if err := c.do("GET", "/api/v1/releases", nil, &rels); err != nil {
		return err
	}
	var chosen []api.Release
	found := map[string]bool{}
	for _, r := range rels {
		if (slices.Contains(ids, r.ID) || slices.Contains(pkgs, r.Package)) && (*channel == "" || r.Channel == *channel || slices.Contains(ids, r.ID)) {
			chosen = append(chosen, r)
			found[r.ID], found[r.Package] = true, true
		}
	}
	for _, x := range append(slices.Clone([]string(ids)), pkgs...) {
		if !found[x] {
			return fmt.Errorf("nothing to export for %q: no such release or package on the server (in that channel)", x)
		}
	}
	var unsigned []string
	for _, r := range chosen {
		if len(r.Manifest) == 0 {
			unsigned = append(unsigned, r.ID+" ("+r.Package+" "+r.Version+")")
		}
		idx.Releases = append(idx.Releases, bundleRelease{Package: r.Package, Version: r.Version, Channel: r.Channel, OS: r.OS, Arch: r.Arch,
			Notes: r.Notes, SecurityVersion: r.SecurityVersion, VersionCode: r.VersionCode, Size: r.Size, SHA256: r.SHA256, Manifest: r.Manifest})
	}
	if len(unsigned) > 0 {
		return fmt.Errorf("these releases have no signed manifest, so a site couldn't check them: %s (upload them again with --signing-key)", strings.Join(unsigned, ", "))
	}
	// Check what goes in now, as the importer will: against this server's
	// first root.
	if _, err := checkBundleIndex(&idx, st.FirstRootHash, time.Now()); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(*out), ".bundle-*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	tw := tar.NewWriter(tmp)
	ib, err := json.Marshal(&idx) // manifests are re-encoded compactly; their layout isn't signed, so they verify the same
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: bundleIndexName, Mode: 0o644, Size: int64(len(ib)), ModTime: idx.Created, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := tw.Write(ib); err != nil {
		return err
	}
	written := map[string]bool{}
	for _, r := range chosen {
		if written[r.SHA256] {
			continue // the same file for another release
		}
		written[r.SHA256] = true
		if err := tw.WriteHeader(&tar.Header{Name: "artifacts/" + r.SHA256, Mode: 0o644, Size: r.Size, ModTime: idx.Created, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		h := sha256.New()
		cw := &countWriter{w: io.MultiWriter(tw, h)}
		if err := c.download("/api/v1/releases/"+url.PathEscape(r.ID)+"/artifact", cw); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if cw.n != r.Size || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
			return fmt.Errorf("%s: the server sent a file that doesn't match the release (%d bytes)", r.ID, cw.n)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), *out); err != nil {
		return err
	}
	done = true
	if c.json {
		return c.printJSON(map[string]any{"file": *out, "releases": len(idx.Releases), "release_root": st.FirstRootHash})
	}
	fmt.Fprintf(c.out, "%s: %d releases, %d files\n", *out, len(idx.Releases), len(written))
	for _, r := range idx.Releases {
		fmt.Fprintf(c.out, "  %s\n", r.name())
	}
	fmt.Fprintf(c.out, "check it at the site against the release root %s:\n  armadactl bundle verify --release-root %s %s\n", st.FirstRootHash, st.FirstRootHash, filepath.Base(*out))
	return nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.n += int64(n)
	return n, err
}

// checkBundleIndex checks the bundle's trust from the root whose hash is
// pin and every release's manifest against it, and that the manifests
// describe the releases as listed. It returns the trust state reached.
func checkBundleIndex(idx *bundleIndex, pin string, now time.Time) (*trust.State, error) {
	if idx.Format != bundleFormat {
		return nil, fmt.Errorf("bundle format %d; this armadactl reads format %d", idx.Format, bundleFormat)
	}
	if !slices.ContainsFunc(idx.Trust.Roots, func(e *trust.Envelope) bool { return e != nil && e.Hash() == pin }) {
		return nil, fmt.Errorf("release trust: the bundle doesn't include the release root %s (it was made under another root, or before this one)", pin)
	}
	var st trust.State
	if _, err := st.Update(&idx.Trust, pin, now); err != nil {
		return nil, fmt.Errorf("release trust: %w", err)
	}
	if st.Delegations == nil {
		return nil, errors.New("release trust: the bundle has no delegated release keys")
	}
	if len(idx.Releases) == 0 {
		return nil, errors.New("the bundle has no releases")
	}
	seen := map[string]bool{}
	for _, r := range idx.Releases {
		key := r.Package + "\x00" + r.Version + "\x00" + r.OS + "\x00" + r.Arch
		if seen[key] {
			return nil, fmt.Errorf("%s is in the bundle twice", r.name())
		}
		seen[key] = true
		if !sha256Hex.MatchString(r.SHA256) || r.Size < 0 || r.Size > maxBundleArtifact {
			return nil, fmt.Errorf("%s: bad size or checksum in the bundle", r.name())
		}
		var e trust.Envelope
		if err := json.Unmarshal(r.Manifest, &e); err != nil || len(r.Manifest) == 0 {
			return nil, fmt.Errorf("%s: no signed manifest", r.name())
		}
		m, err := st.Verify(&e, now)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.name(), err)
		}
		if msg := m.Matches(r.Package, r.Version, r.SHA256, r.Size); msg != "" {
			return nil, fmt.Errorf("%s: %s", r.name(), msg)
		}
		if m.OS != r.OS || m.Arch != r.Arch || m.VersionCode != r.VersionCode || m.SecurityVersion != r.SecurityVersion {
			return nil, fmt.Errorf("%s: the signed manifest gives another platform, version code or security version", r.name())
		}
	}
	return &st, nil
}

// openedBundle is a checked bundle, its artifacts unpacked in dir.
type openedBundle struct {
	path  string
	idx   bundleIndex
	dir   string
	trust *trust.State
}

func (b *openedBundle) close() { os.RemoveAll(b.dir) }

func (b *openedBundle) artifact(sha string) string { return filepath.Join(b.dir, sha) }

// openBundle reads a bundle, checks it against the root whose hash is pin,
// and unpacks its artifacts into a temporary folder, checking each against
// its signed checksum. Anything else in the file is refused.
func openBundle(path, pin string, now time.Time) (*openedBundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	hdr, err := tr.Next()
	if err != nil || hdr.Name != bundleIndexName || hdr.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("%s: not an Armada bundle (no %s first)", path, bundleIndexName)
	}
	if hdr.Size > maxBundleIndex {
		return nil, fmt.Errorf("%s: %s is too large", path, bundleIndexName)
	}
	b := &openedBundle{path: path}
	dec := json.NewDecoder(io.LimitReader(tr, maxBundleIndex))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b.idx); err != nil {
		return nil, fmt.Errorf("%s: %s: %w", path, bundleIndexName, err)
	}
	if b.trust, err = checkBundleIndex(&b.idx, pin, now); err != nil {
		return nil, err
	}
	want := map[string]int64{}
	for _, r := range b.idx.Releases {
		want[r.SHA256] = r.Size
	}
	if b.dir, err = os.MkdirTemp("", "armada-bundle-"); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			b.close()
		}
	}()
	got := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m := bundleArtifactName.FindStringSubmatch(hdr.Name)
		if m == nil || hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%s: unexpected entry %q", path, hdr.Name)
		}
		sha := m[1]
		size, listed := want[sha]
		switch {
		case !listed:
			return nil, fmt.Errorf("%s: %s belongs to no release in the bundle", path, hdr.Name)
		case got[sha]:
			return nil, fmt.Errorf("%s: %s is in the bundle twice", path, hdr.Name)
		case hdr.Size != size:
			return nil, fmt.Errorf("%s: %s is %d bytes, its manifest says %d", path, hdr.Name, hdr.Size, size)
		}
		out, err := os.OpenFile(b.artifact(sha), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(tr, size+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		if n != size || hex.EncodeToString(h.Sum(nil)) != sha {
			return nil, fmt.Errorf("%s: %s doesn't match its signed checksum", path, hdr.Name)
		}
		got[sha] = true
	}
	for sha := range want {
		if !got[sha] {
			return nil, fmt.Errorf("%s: the file for %s is missing", path, releaseWithSHA(b.idx.Releases, sha))
		}
	}
	ok = true
	return b, nil
}

func releaseWithSHA(rels []bundleRelease, sha string) string {
	for _, r := range rels {
		if r.SHA256 == sha {
			return r.name()
		}
	}
	return sha
}

func (c *cli) bundleSummary(b *openedBundle, what string) error {
	if c.json {
		return c.printJSON(map[string]any{"status": what, "created": b.idx.Created, "releases": b.idx.Releases, "release_root": b.trust.Root.Hash()})
	}
	fmt.Fprintf(c.out, "%s: %s, made %s, %d releases, release root %s\n", b.path, what, b.idx.Created.Format("2006-01-02 15:04 MST"), len(b.idx.Releases), b.trust.Root.Hash())
	for _, r := range b.idx.Releases {
		fmt.Fprintf(c.out, "  %s  %s\n", r.name(), bytesH(uint64(r.Size)))
	}
	return nil
}

// bundleImport checks a bundle and brings its releases (and, when newer,
// its release root and delegations) into the server.
func (c *cli) bundleImport(args []string) error {
	fs := flag.NewFlagSet("bundle import", flag.ContinueOnError)
	pin := fs.String("release-root", "", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "bundle file"); err != nil {
		return err
	}
	var st api.TrustStatus
	if err := c.do("GET", "/api/v1/trust", nil, &st); err != nil {
		return err
	}
	// Start from what this server already trusts; a server without a root
	// takes the one pinned here, never simply the bundle's.
	from := st.RootHash
	switch {
	case from == "" && *pin == "":
		return errors.New("this server has no release root yet: pass --release-root sha256:... (the root hash you trust) to take the bundle's")
	case from == "":
		from = *pin
	case *pin != "" && *pin != st.RootHash && *pin != st.FirstRootHash:
		return fmt.Errorf("--release-root %s isn't this server's release root (%s)", *pin, st.RootHash)
	}
	b, err := openBundle(pos[0], from, time.Now())
	if err != nil {
		return err
	}
	defer b.close()

	// Release trust first: roots after the server's, then newer delegations.
	pushed := 0
	for _, e := range b.idx.Trust.Roots {
		var head struct{ Version int }
		if err := json.Unmarshal(e.Signed, &head); err != nil {
			return err
		}
		if head.Version <= st.RootVersion {
			continue
		}
		if err := c.do("PUT", "/api/v1/trust/root", e, &st); err != nil {
			return fmt.Errorf("release root version %d: %w", head.Version, err)
		}
		pushed++
	}
	if b.trust.DelegationsVersion > st.DelegationsVersion {
		if err := c.do("PUT", "/api/v1/trust/delegations", b.idx.Trust.Delegations, &st); err != nil {
			return fmt.Errorf("delegations: %w", err)
		}
		pushed++
	}

	var have []api.Release
	if err := c.do("GET", "/api/v1/releases", nil, &have); err != nil {
		return err
	}
	type result struct{ name, outcome string }
	var results []result
	var failed int
	for _, r := range b.idx.Releases {
		i := slices.IndexFunc(have, func(h api.Release) bool {
			return h.Package == r.Package && h.Version == r.Version && h.OS == r.OS && h.Arch == r.Arch
		})
		if i >= 0 {
			if have[i].SHA256 == r.SHA256 {
				results = append(results, result{r.name(), "already here"})
			} else {
				results = append(results, result{r.name(), "NOT IMPORTED: this server has a different file for it (" + have[i].ID + ")"})
				failed++
			}
			continue
		}
		manifest := string(r.Manifest)
		fields := map[string]*string{"package": &r.Package, "version": &r.Version, "channel": &r.Channel, "os": &r.OS, "arch": &r.Arch,
			"notes": &r.Notes, "manifest": &manifest}
		if r.SecurityVersion != 0 {
			fields["security-version"] = ptr(strconv.FormatInt(r.SecurityVersion, 10))
		}
		if r.VersionCode != 0 {
			fields["version-code"] = ptr(strconv.FormatInt(r.VersionCode, 10))
		}
		quiet := *c
		quiet.out, quiet.json = io.Discard, false
		if err := quiet.upload(fields, false, b.artifact(r.SHA256)); err != nil {
			results = append(results, result{r.name(), "NOT IMPORTED: " + err.Error()})
			failed++
			continue
		}
		results = append(results, result{r.name(), "imported"})
	}
	if c.json {
		out := map[string]any{"trust_documents": pushed, "release_root": st.RootHash}
		var rs []map[string]string
		for _, r := range results {
			rs = append(rs, map[string]string{"release": r.name, "outcome": r.outcome})
		}
		out["releases"] = rs
		if err := c.printJSON(out); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(c.out, "%s: checked against release root %s\n", pos[0], b.trust.Root.Hash())
		if pushed > 0 {
			fmt.Fprintf(c.out, "release trust brought up to date (root version %d, delegations version %d)\n", st.RootVersion, st.DelegationsVersion)
		}
		for _, r := range results {
			fmt.Fprintf(c.out, "  %s: %s\n", r.name, r.outcome)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d releases not imported", failed, len(results))
	}
	return nil
}
