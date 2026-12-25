package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/trust"
)

// bundleServer is a real server driven through armadactl.
type bundleServer struct {
	t   *testing.T
	url string
}

func newBundleServer(t *testing.T) *bundleServer {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{"cli-admin"}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	return &bundleServer{t: t, url: ts.URL}
}

func (s *bundleServer) cli(out io.Writer) *cli {
	return &cli{server: s.url, token: "cli-admin", out: out, errOut: io.Discard}
}

func (s *bundleServer) run(args ...string) string {
	s.t.Helper()
	var out bytes.Buffer
	if err := s.cli(&out).run(args); err != nil {
		s.t.Fatalf("armadactl %s: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	return out.String()
}

func (s *bundleServer) fail(want string, args ...string) string {
	s.t.Helper()
	var out bytes.Buffer
	err := s.cli(&out).run(args)
	if err == nil || !strings.Contains(err.Error(), want) {
		s.t.Fatalf("armadactl %s: %v, want an error with %q\n%s", strings.Join(args, " "), err, want, out.String())
	}
	return out.String()
}

func (s *bundleServer) trust() api.TrustStatus {
	s.t.Helper()
	var st api.TrustStatus
	if err := s.cli(io.Discard).do("GET", "/api/v1/trust", nil, &st); err != nil {
		s.t.Fatal(err)
	}
	return st
}

func (s *bundleServer) releases() []api.Release {
	s.t.Helper()
	var rels []api.Release
	if err := s.cli(io.Discard).do("GET", "/api/v1/releases", nil, &rels); err != nil {
		s.t.Fatal(err)
	}
	return rels
}

func (s *bundleServer) upload(args ...string) api.Release {
	s.t.Helper()
	var out bytes.Buffer
	c := s.cli(&out)
	c.json = true
	if err := c.run(append([]string{"releases", "upload"}, args...)); err != nil {
		s.t.Fatalf("upload %v: %v", args, err)
	}
	var res struct{ Release api.Release }
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		s.t.Fatal(err)
	}
	return res.Release
}

func findRelease(rels []api.Release, pkg, version, arch string) *api.Release {
	for i := range rels {
		if rels[i].Package == pkg && rels[i].Version == version && rels[i].Arch == arch {
			return &rels[i]
		}
	}
	return nil
}

// TestOfflineBundle carries signed releases from a vendor's server to an
// air-gapped site's server through a bundle file: export, offline check,
// import onto a server without a root and onto one with an older root,
// re-import, and the ways a bundle is refused.
func TestOfflineBundle(t *testing.T) {
	vendor, site := newBundleServer(t), newBundleServer(t)
	dir := t.TempDir()
	root, root2, ci := filepath.Join(dir, "root.key"), filepath.Join(dir, "root2.key"), filepath.Join(dir, "ci.key")
	for _, k := range []string{root, root2, ci} {
		vendor.run("trust", "keygen", "--out", k)
	}
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		return p
	}
	bundlePath := filepath.Join(dir, "site.bundle")

	// No release trust yet: nothing can be exported.
	unsigned := vendor.upload("--package", "app", "--version", "0.9.0", file("app-0.9", "app 0.9"))
	vendor.fail("no release root", "bundle", "export", "--package", "app", "-o", bundlePath)

	vendor.run("trust", "init", "--root-key", root)
	vendor.run("trust", "delegate", "--root-key", root, "--server", "--server-packages", "kiosk-config", "--key", "ci="+ci+":app")
	first := vendor.trust().FirstRootHash
	amd := vendor.upload("--package", "app", "--version", "1.0.0", "--os", "linux", "--arch", "amd64", "--security-version", "2",
		"--notes", "fixes the printer", "--signing-key", ci, file("app-amd64", "app 1.0.0 amd64"))
	arm := vendor.upload("--package", "app", "--version", "1.0.0", "--os", "linux", "--arch", "arm64", "--security-version", "2",
		"--signing-key", ci, file("app-arm64", "app 1.0.0 arm64"))
	cfgRel := vendor.upload("--package", "kiosk-config", "--version", "7", "--channel", "beta", file("cfg", "config 7")) // signed by the vendor's server key

	// An unsigned release can't go in a bundle.
	vendor.fail(unsigned.ID, "bundle", "export", "--package", "app", "-o", bundlePath)
	vendor.fail("nothing to export", "bundle", "export", "--package", "nosuch", "-o", bundlePath)
	vendor.fail("say what to export", "bundle", "export", "-o", bundlePath)
	if _, err := os.Stat(bundlePath); err == nil {
		t.Fatal("a refused export left a file")
	}
	out := vendor.run("bundle", "export", "--release", amd.ID, "--release", arm.ID, "--package", "kiosk-config", "-o", bundlePath)
	if !strings.Contains(out, "3 releases") || !strings.Contains(out, "--release-root "+first) {
		t.Fatalf("export: %s", out)
	}

	// Checked offline, against the root the site trusts.
	vendor.fail("--release-root", "bundle", "verify", bundlePath)
	vendor.fail("doesn't include the release root", "bundle", "verify", "--release-root", "sha256:"+strings.Repeat("0", 64), bundlePath)
	if out := (&bundleServer{t: t}).run("bundle", "verify", "--release-root", first, bundlePath); !strings.Contains(out, "verified") ||
		!strings.Contains(out, "app 1.0.0 (linux/arm64)") || !strings.Contains(out, "kiosk-config 7") {
		t.Fatalf("verify: %s", out)
	}

	// A server without a root takes the bundle's only when told which root to trust.
	site.fail("no release root yet", "bundle", "import", bundlePath)
	out = site.run("bundle", "import", "--release-root", first, bundlePath)
	if !strings.Contains(out, "app 1.0.0 (linux/amd64): imported") || !strings.Contains(out, "kiosk-config 7: imported") || !strings.Contains(out, "release trust brought up to date") {
		t.Fatalf("import: %s", out)
	}
	sst, vst := site.trust(), vendor.trust()
	if sst.RootHash != vst.RootHash || sst.DelegationsVersion != vst.DelegationsVersion || len(sst.Delegated) != len(vst.Delegated) {
		t.Fatalf("site trust %+v, vendor %+v", sst, vst)
	}
	rels := site.releases()
	for _, want := range []api.Release{amd, arm, cfgRel} {
		got := findRelease(rels, want.Package, want.Version, want.Arch)
		if got == nil || got.SHA256 != want.SHA256 || got.Size != want.Size || got.SecurityVersion != want.SecurityVersion ||
			got.Channel != want.Channel || got.Notes != want.Notes || !sameManifest(got.Manifest, want.Manifest) || got.SignedBy == "" {
			t.Fatalf("imported %s %s: %+v, want %+v", want.Package, want.Version, got, want)
		}
		var art bytes.Buffer
		if err := site.cli(io.Discard).download("/api/v1/releases/"+got.ID+"/artifact", &art); err != nil {
			t.Fatal(err)
		}
		if int64(art.Len()) != want.Size {
			t.Fatalf("artifact of %s: %d bytes", want.Package, art.Len())
		}
	}

	// Importing again changes nothing.
	if out := site.run("bundle", "import", bundlePath); !strings.Contains(out, "already here") || strings.Contains(out, "imported\n") || strings.Contains(out, "brought up to date") {
		t.Fatalf("re-import: %s", out)
	}

	// The vendor rotates its root and ships a new version: the site, on the
	// old root, follows the rotation from the bundle.
	vendor.run("trust", "rotate-root", "--root-key", root, "--new-root-key", root2)
	v11 := vendor.upload("--package", "app", "--version", "1.1.0", "--os", "linux", "--arch", "amd64", "--security-version", "3",
		"--signing-key", ci, file("app-1.1", "app 1.1.0"))
	bundle2 := filepath.Join(dir, "site2.bundle")
	vendor.run("bundle", "export", "--release", v11.ID, "-o", bundle2)
	out = site.run("bundle", "import", bundle2)
	if sst := site.trust(); sst.RootVersion != 2 || sst.RootHash != vendor.trust().RootHash || !strings.Contains(out, "app 1.1.0 (linux/amd64): imported") {
		t.Fatalf("import after rotation: %s / %+v", out, sst)
	}
	// Pinning a root other than the server's own is refused.
	site.fail("isn't this server's release root", "bundle", "import", "--release-root", "sha256:"+strings.Repeat("1", 64), bundle2)

	// A bundle made under the old root no longer goes in once the site has
	// followed the rotation (its delegations were signed by the old root):
	// export again.
	site.fail("doesn't include the release root", "bundle", "import", bundlePath)

	// A site with a different file under the same name keeps its own, and
	// the rest goes in.
	clash := newBundleServer(t)
	clash.upload("--package", "kiosk-config", "--version", "7", "--channel", "beta", file("cfg-other", "another config 7"))
	out = clash.fail("1 of 3 releases not imported", "bundle", "import", "--release-root", first, bundlePath)
	if !strings.Contains(out, "kiosk-config 7: NOT IMPORTED: this server has a different file") || !strings.Contains(out, "app 1.0.0 (linux/arm64): imported") {
		t.Fatalf("clash: %s", out)
	}

	// A server with its own root refuses a bundle made under another.
	own := newBundleServer(t)
	ownRoot := filepath.Join(dir, "own.key")
	own.run("trust", "keygen", "--out", ownRoot)
	own.run("trust", "init", "--root-key", ownRoot)
	own.fail("doesn't include the release root", "bundle", "import", bundlePath)
	if n := len(own.releases()); n != 0 {
		t.Fatalf("a refused import uploaded %d releases", n)
	}
}

// readBundle returns a bundle's entries in order.
func readBundle(t *testing.T, path string) (names []string, data map[string][]byte) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data = map[string][]byte{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		names = append(names, h.Name)
		data[h.Name] = b
	}
}

func writeBundle(t *testing.T, path string, names []string, data map[string][]byte, edit ...func(*tar.Header)) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, n := range names {
		h := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(data[n])), Typeflag: tar.TypeReg}
		for _, e := range edit {
			e(h)
		}
		tw.WriteHeader(h)
		if h.Typeflag == tar.TypeReg {
			tw.Write(data[n])
		}
	}
	tw.Close()
	f.Close()
}

// A bundle changed after it was made is refused before anything is
// imported, whatever was changed.
func TestOfflineBundleTampering(t *testing.T) {
	vendor := newBundleServer(t)
	dir := t.TempDir()
	root, ci := filepath.Join(dir, "root.key"), filepath.Join(dir, "ci.key")
	vendor.run("trust", "keygen", "--out", root)
	vendor.run("trust", "keygen", "--out", ci)
	vendor.run("trust", "init", "--root-key", root)
	vendor.run("trust", "delegate", "--root-key", root, "--key", "ci="+ci)
	pin := vendor.trust().FirstRootHash
	art := filepath.Join(dir, "app.bin")
	os.WriteFile(art, []byte("the real app"), 0o644)
	rel := vendor.upload("--package", "app", "--version", "1.0.0", "--signing-key", ci, art)
	good := filepath.Join(dir, "good.bundle")
	vendor.run("bundle", "export", "--release", rel.ID, "-o", good)
	names, data := readBundle(t, good)
	if len(names) != 2 || names[0] != bundleIndexName || names[1] != "artifacts/"+rel.SHA256 {
		t.Fatalf("bundle entries: %v", names)
	}
	index := func() bundleIndex {
		var idx bundleIndex
		if err := json.Unmarshal(data[bundleIndexName], &idx); err != nil {
			t.Fatal(err)
		}
		return idx
	}
	clone := func() ([]string, map[string][]byte) {
		d := map[string][]byte{}
		for k, v := range data {
			d[k] = bytes.Clone(v)
		}
		return append([]string(nil), names...), d
	}
	withIndex := func(idx bundleIndex) ([]string, map[string][]byte) {
		n, d := clone()
		b, _ := json.Marshal(idx)
		d[bundleIndexName] = b
		return n, d
	}

	// An outsider's own root, delegations and manifest for a file of theirs.
	_, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	_, relKey, _ := ed25519.GenerateKey(rand.Reader)
	evil := []byte("not the real app")
	evilSum := sha256.Sum256(evil)
	evilSHA := hex.EncodeToString(evilSum[:])
	evilRoot, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{trust.KeyFor(rootKey.Public().(ed25519.PublicKey))}, Threshold: 1, Created: time.Now()}, rootKey)
	evilDel, _ := trust.Sign(trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: 1, Expires: time.Now().Add(time.Hour),
		Keys: []trust.Delegation{{Name: "ci", Key: trust.KeyFor(relKey.Public().(ed25519.PublicKey))}}}, rootKey)
	evilMan, _ := trust.Sign(trust.TypeRelease, trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: "1.0.0", SHA256: evilSHA, Size: int64(len(evil))}, relKey)
	evilManJSON, _ := json.Marshal(evilMan)

	cases := []struct {
		name, want string
		make       func() ([]string, map[string][]byte)
		hdr        func(*tar.Header)
	}{
		{"artifact changed", "doesn't match its signed checksum", func() ([]string, map[string][]byte) {
			n, d := clone()
			a := d[n[1]]
			a[0] ^= 1
			return n, d
		}, nil},
		{"version changed in the index", "manifest is for version", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].Version = "9.9.9"
			return withIndex(idx)
		}, nil},
		{"security version changed", "security version", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].SecurityVersion = 5 // the manifest says 0
			return withIndex(idx)
		}, nil},
		{"os changed", "another platform", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].OS = "windows"
			return withIndex(idx)
		}, nil},
		{"arch changed", "another platform", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].Arch = "riscv64"
			return withIndex(idx)
		}, nil},
		{"version code changed", "version code", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].VersionCode = 99
			return withIndex(idx)
		}, nil},
		{"release listed twice", "is in the bundle twice", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases = append(idx.Releases, idx.Releases[0])
			return withIndex(idx)
		}, nil},
		{"artifact cut short", "its manifest says", func() ([]string, map[string][]byte) {
			n, d := clone()
			d[n[1]] = d[n[1]][:len(d[n[1]])-1]
			return n, d
		}, nil},
		{"artifact as a symlink", "unexpected entry", clone, func(h *tar.Header) {
			if strings.HasPrefix(h.Name, "artifacts/") {
				h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, "/etc/shadow", 0
			}
		}},
		{"a manifest of the outsider's, same root", "signature", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Releases[0].SHA256, idx.Releases[0].Size, idx.Releases[0].Manifest = evilSHA, int64(len(evil)), evilManJSON
			n, d := withIndex(idx)
			delete(d, n[1])
			n[1] = "artifacts/" + evilSHA
			d[n[1]] = evil
			return n, d
		}, nil},
		{"the outsider's whole trust", "doesn't include the release root", func() ([]string, map[string][]byte) {
			idx := index()
			idx.Trust = trust.Bundle{Roots: []*trust.Envelope{evilRoot}, Delegations: evilDel}
			idx.Releases[0].SHA256, idx.Releases[0].Size, idx.Releases[0].Manifest = evilSHA, int64(len(evil)), evilManJSON
			n, d := withIndex(idx)
			delete(d, n[1])
			n[1] = "artifacts/" + evilSHA
			d[n[1]] = evil
			return n, d
		}, nil},
		{"artifact missing", "is missing", func() ([]string, map[string][]byte) {
			n, d := clone()
			return n[:1], d
		}, nil},
		{"extra file", "unexpected entry", func() ([]string, map[string][]byte) {
			n, d := clone()
			d["../../etc/cron.d/x"] = []byte("* * * * * root sh")
			return append(n, "../../etc/cron.d/x"), d
		}, nil},
		{"unlisted artifact", "belongs to no release", func() ([]string, map[string][]byte) {
			n, d := clone()
			x := "artifacts/" + strings.Repeat("ab", 32)
			d[x] = []byte("x")
			return append(n, x), d
		}, nil},
		{"artifact twice", "twice", func() ([]string, map[string][]byte) {
			n, d := clone()
			return append(n, n[1]), d
		}, nil},
		{"index not first", "not an Armada bundle", func() ([]string, map[string][]byte) {
			n, d := clone()
			return []string{n[1], n[0]}, d
		}, nil},
		{"unknown field", "unknown field", func() ([]string, map[string][]byte) {
			n, d := clone()
			d[bundleIndexName] = bytes.Replace(d[bundleIndexName], []byte(`"format"`), []byte(`"install_hook": "rm -rf /", "format"`), 1)
			return n, d
		}, nil},
	}
	site := newBundleServer(t)
	for _, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".bundle")
		n, d := c.make()
		if c.hdr != nil {
			writeBundle(t, p, n, d, c.hdr)
		} else {
			writeBundle(t, p, n, d)
		}
		site.fail(c.want, "bundle", "verify", "--release-root", pin, p)
		site.fail(c.want, "bundle", "import", "--release-root", pin, p)
		if st := site.trust(); st.RootVersion != 0 || len(site.releases()) != 0 {
			t.Fatalf("%s: a refused bundle changed the site: root %d, %d releases", c.name, st.RootVersion, len(site.releases()))
		}
	}
	// And the untouched bundle goes in.
	site.run("bundle", "import", "--release-root", pin, good)
	if rels := site.releases(); len(rels) != 1 || rels[0].SHA256 != rel.SHA256 {
		t.Fatalf("good bundle: %+v", rels)
	}
}

// sameManifest compares two manifests by what is signed and the signatures
// (not by layout, which isn't signed).
func sameManifest(a, b json.RawMessage) bool {
	var ea, eb trust.Envelope
	if json.Unmarshal(a, &ea) != nil || json.Unmarshal(b, &eb) != nil {
		return false
	}
	return ea.Hash() == eb.Hash() && len(ea.Signatures) > 0 && slices.Equal(ea.Signatures, eb.Signatures)
}

// The index checks hold even for a bundle that is signed all the way up to
// the pinned root: a manifest's checksum must be a SHA-256, as it names a file.
func TestBundleIndexChecksumIsAChecksum(t *testing.T) {
	_, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	_, relKey, _ := ed25519.GenerateKey(rand.Reader)
	root, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{trust.KeyFor(rootKey.Public().(ed25519.PublicKey))}, Threshold: 1, Created: time.Now()}, rootKey)
	del, _ := trust.Sign(trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: 1, Expires: time.Now().Add(time.Hour),
		Keys: []trust.Delegation{{Name: "ci", Key: trust.KeyFor(relKey.Public().(ed25519.PublicKey))}}}, rootKey)
	for _, c := range []struct {
		sha  string
		size int64
	}{{"../../../etc/passwd", 1}, {strings.Repeat("AB", 32), 1}, {strings.Repeat("ab", 32), -1}} {
		man, _ := trust.Sign(trust.TypeRelease, trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: "1.0.0", SHA256: c.sha, Size: c.size}, relKey)
		mj, _ := json.Marshal(man)
		idx := &bundleIndex{Format: bundleFormat, Trust: trust.Bundle{Roots: []*trust.Envelope{root}, Delegations: del},
			Releases: []bundleRelease{{Package: "app", Version: "1.0.0", SHA256: c.sha, Size: c.size, Manifest: mj}}}
		if _, err := checkBundleIndex(idx, root.Hash(), time.Now()); err == nil || !strings.Contains(err.Error(), "bad size or checksum") {
			t.Errorf("sha %q size %d: %v", c.sha, c.size, err)
		}
	}
	// And the same index with a real checksum is accepted, so the refusals above are about the checksum.
	sum := strings.Repeat("ab", 32)
	man, _ := trust.Sign(trust.TypeRelease, trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: "1.0.0", SHA256: sum, Size: 1}, relKey)
	mj, _ := json.Marshal(man)
	idx := &bundleIndex{Format: bundleFormat, Trust: trust.Bundle{Roots: []*trust.Envelope{root}, Delegations: del},
		Releases: []bundleRelease{{Package: "app", Version: "1.0.0", SHA256: sum, Size: 1, Manifest: mj}}}
	if _, err := checkBundleIndex(idx, root.Hash(), time.Now()); err != nil {
		t.Fatalf("a good index: %v", err)
	}
}
