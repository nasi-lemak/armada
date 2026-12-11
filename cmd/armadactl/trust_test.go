package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/trust"
)

// TestTrustWorkflow runs the owner's release-trust workflow with armadactl
// against a real server: keys, root, delegations, signed uploads, root
// rotation and renewal.
func TestTrustWorkflow(t *testing.T) {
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
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "cli-admin", out: &out}
		if err := c.run(args); err != nil {
			t.Fatalf("armadactl %s: %v", strings.Join(args, " "), err)
		}
		return out.String()
	}
	fail := func(want string, args ...string) {
		t.Helper()
		c := &cli{server: ts.URL, token: "cli-admin", out: io.Discard}
		if err := c.run(args); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("armadactl %s: %v, want an error with %q", strings.Join(args, " "), err, want)
		}
	}
	status := func() api.TrustStatus {
		t.Helper()
		var st api.TrustStatus
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "cli-admin", out: &out, json: true}
		if err := c.run([]string{"trust", "status"}); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	root, ci, root2 := filepath.Join(dir, "root.key"), filepath.Join(dir, "ci.key"), filepath.Join(dir, "root2.key")

	if out := run("trust"); !strings.Contains(out, "release root: none") {
		t.Fatalf("status before: %s", out)
	}
	for _, k := range []string{root, ci, root2} {
		if out := run("trust", "keygen", "--out", k); !strings.Contains(out, "public key:") {
			t.Fatalf("keygen: %s", out)
		}
		if fi, _ := os.Stat(k); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix modes
			t.Fatalf("%s mode %v", k, fi.Mode())
		}
	}
	fail("file exists", "trust", "keygen", "--out", root) // never overwrites a key
	fail("no release root", "trust", "delegate", "--root-key", root, "--server")

	out := run("trust", "init", "--root-key", root)
	st := status()
	if st.RootVersion != 1 || !strings.Contains(out, st.FirstRootHash) {
		t.Fatalf("init: %s / %+v", out, st)
	}
	fail("at least one key", "trust", "delegate", "--root-key", root)
	fail("no such key file", "trust", "delegate", "--root-key", ci+".missing", "--server")
	notKey := filepath.Join(dir, "notes.txt")
	os.WriteFile(notKey, []byte("hello"), 0o600)
	fail("not a key file", "trust", "delegate", "--root-key", notKey, "--server")
	// A key other than the root's can't delegate.
	fail("signature", "trust", "delegate", "--root-key", ci, "--server")

	run("trust", "delegate", "--root-key", root, "--server", "--server-packages", "kiosk-config", "--key", "ci="+ci+":app+agent", "--expires", "90d")
	st = status()
	if st.DelegationsVersion != 1 || len(st.Delegated) != 2 || !st.ServerKeyDelegated || st.ServerKeyPackages[0] != "kiosk-config" {
		t.Fatalf("delegate: %+v", st)
	}

	art := filepath.Join(dir, "app.bin")
	os.WriteFile(art, []byte("app v1"), 0o644)
	out = run("releases", "upload", "--package", "app", "--version", "1.0.0", "--security-version", "4", "--signing-key", ci, art)
	if !strings.Contains(out, "manifest signed by ci") {
		t.Fatalf("signed upload: %s", out)
	}
	// Signed offline into a file, uploaded later.
	manifest := run("trust", "sign", "--signing-key", ci, "--package", "app", "--version", "1.0.1", "--security-version", "4", art)
	mf := filepath.Join(dir, "manifest.json")
	os.WriteFile(mf, []byte(manifest), 0o644)
	if out := run("releases", "upload", "--package", "app", "--version", "1.0.1", "--security-version", "4", "--manifest", mf, art); !strings.Contains(out, "signed by ci") {
		t.Fatalf("upload with manifest: %s", out)
	}
	// The manifest is for 1.0.1; reusing it for another version fails.
	fail("manifest", "releases", "upload", "--package", "app", "--version", "1.0.2", "--security-version", "4", "--manifest", mf, art)
	// The server key only signs its package; "app" from it stays unsigned.
	if out := run("releases", "upload", "--package", "app", "--version", "1.0.3", art); strings.Contains(out, "signed by") {
		t.Fatalf("server signed outside its packages: %s", out)
	}
	if out := run("releases", "upload", "--package", "kiosk-config", "--version", "1", art); !strings.Contains(out, "signed by server") {
		t.Fatalf("server didn't sign its package: %s", out)
	}

	// Rotation keeps release keys working (re-signed by the new root).
	out = run("trust", "rotate-root", "--root-key", root, "--new-root-key", root2)
	st = status()
	if st.RootVersion != 2 || st.DelegationsVersion != 2 || len(st.Delegated) != 2 || !strings.Contains(out, "signed again") {
		t.Fatalf("rotate: %s / %+v", out, st)
	}
	for _, w := range st.Warnings {
		if strings.Contains(w, "can't be used") {
			t.Fatalf("delegations unusable after rotation: %v", st.Warnings)
		}
	}
	// The old root key no longer works; renewal with the new one does.
	fail("signature", "trust", "delegate", "--root-key", root, "--renew")
	run("trust", "delegate", "--root-key", root2, "--renew", "--expires", "2099-01-01")
	st = status()
	if st.DelegationsVersion != 3 || len(st.Delegated) != 2 || st.DelegationsExpire.Year() != 2099 {
		t.Fatalf("renew: %+v", st)
	}
	// The pin printed at init still identifies the chain's start.
	var e trust.Envelope
	json.Unmarshal(st.Roots[0], &e)
	if e.Hash() != st.FirstRootHash {
		t.Fatal("first root hash")
	}
}

// A key file's path may hold a colon (a Windows drive, C:\keys\ci.key), so
// the package list is what follows the last colon.
func TestKeyAndPackages(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "C:ci.key") // a drive-like colon, on any system
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(priv.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}
	want := trust.KeyFor(priv.Public().(ed25519.PublicKey))
	pubB64 := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	for _, c := range []struct {
		in   string
		pkgs []string
	}{
		{file, nil},
		{file + ":app", []string{"app"}},
		{file + ":app+kiosk-config", []string{"app", "kiosk-config"}},
		{file + ":", nil},
		{pubB64, nil},
		{pubB64 + ":app", []string{"app"}},
	} {
		got, pkgs, err := keyAndPackages(c.in)
		if err != nil || got != want || !slices.Equal(pkgs, c.pkgs) {
			t.Errorf("%q: %v %v %v, want %v", c.in, got, pkgs, err, c.pkgs)
		}
	}
	for _, bad := range []string{filepath.Join(dir, "missing.key") + ":app", "C:" + filepath.Join(dir, "x", "ci.key"), "nope"} {
		if _, _, err := keyAndPackages(bad); err == nil || !strings.Contains(err.Error(), "neither") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
