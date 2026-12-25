package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/web/installer"
)

// scriptArch is the name install.sh gives this machine's architecture.
func scriptArch(t *testing.T) string {
	switch runtime.GOARCH {
	case "amd64", "arm64", "386", "riscv64", "arm":
		return runtime.GOARCH
	}
	t.Skipf("install.sh doesn't support %s", runtime.GOARCH)
	return ""
}

// runInstaller runs an install script with ARMADA_DOWNLOAD_ONLY, so it
// downloads and verifies the agent without installing anything.
func runInstaller(t *testing.T, script []byte, env ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "install.sh")
	if err := os.WriteFile(path, script, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", path)
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasSuffix(strings.ToLower(k), "_proxy") || strings.HasPrefix(k, "ARMADA_") {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestPinnedInstaller makes an installer with armadactl and runs it
// against the real server and against a server that swaps the agent.
func TestPinnedInstaller(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("install.sh is for Linux and macOS")
	}
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	arch := scriptArch(t)
	goos := runtime.GOOS
	otherArch := "riscv64" // a second build, for another architecture
	if arch == otherArch {
		otherArch = "arm64"
	}

	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{"cli-admin"}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	real := srv.Handler()
	ts := httptest.NewServer(real)
	t.Cleanup(func() { ts.Close(); srv.Close() })

	// A compromised server: it sends its own agent (with a matching
	// checksum header) and, when asked, lies about releases.
	evilAgent := []byte("#!/bin/sh\necho evil\n")
	evilSum := sha256.Sum256(evilAgent)
	var lie atomic.Value // "", "sha", "manifest"
	lie.Store("")
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/download" {
			w.Header().Set("X-Armada-SHA256", hex.EncodeToString(evilSum[:]))
			w.Write(evilAgent)
			return
		}
		mode := lie.Load().(string)
		if mode == "arch" && r.URL.Path == "/api/v1/releases" { // relabel builds as each other's
			rec := httptest.NewRecorder()
			r.Header.Del("Accept-Encoding")
			real.ServeHTTP(rec, r)
			var rels []*api.Release
			if err := json.Unmarshal(rec.Body.Bytes(), &rels); err != nil {
				t.Errorf("evil server: %v", err)
			}
			for _, rel := range rels {
				switch {
				case rel.OS != goos:
				case rel.Arch == arch:
					rel.Arch = otherArch
				case rel.Arch == otherArch:
					rel.Arch = arch
				}
			}
			writeJSONTest(w, rels)
			return
		}
		if mode == "" || mode == "arch" || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/api/v1/releases/") {
			real.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		r.Header.Del("Accept-Encoding") // plain JSON to edit
		real.ServeHTTP(rec, r)
		var rel api.Release
		if err := json.Unmarshal(rec.Body.Bytes(), &rel); err != nil {
			t.Errorf("evil server: %v", err)
		}
		bad := hex.EncodeToString(evilSum[:])
		switch mode {
		case "sha":
			rel.SHA256 = bad
		case "manifest": // change the digest inside the signed manifest too
			rel.SHA256 = bad
			var env map[string]any
			if err := json.Unmarshal(rel.Manifest, &env); err != nil {
				t.Errorf("evil server: %v", err)
			}
			env["signed"].(map[string]any)["sha256"] = bad
			rel.Manifest, _ = json.Marshal(env)
		}
		writeJSONTest(w, rel)
	}))
	t.Cleanup(evil.Close)

	dir := t.TempDir()
	run := func(server string, args ...string) (string, error) {
		var out bytes.Buffer
		c := &cli{server: server, token: "cli-admin", out: &out}
		err := c.run(args)
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(ts.URL, args...)
		if err != nil {
			t.Fatalf("armadactl %s: %v", strings.Join(args, " "), err)
		}
		return out
	}
	fails := func(server, want string, args ...string) {
		t.Helper()
		if _, err := run(server, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("armadactl %s: %v, want an error with %q", strings.Join(args, " "), err, want)
		}
	}
	agent := func(version string) (string, []byte) {
		body := []byte("#!/bin/sh\necho armada-agent " + version + "\n")
		p := filepath.Join(dir, "agent-"+version)
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
		return p, body
	}

	rootKey, ciKey := filepath.Join(dir, "root.key"), filepath.Join(dir, "ci.key")
	must("trust", "keygen", "--out", rootKey)
	must("trust", "keygen", "--out", ciKey)

	// Before release trust: only --trust-server works.
	p100, body100 := agent("1.0.0")
	must("releases", "upload", "--package", "armada-agent", "--version", "1.0.0", "--os", goos, "--arch", arch, p100)
	fails(ts.URL, "--release-root", "installer")
	out := must("installer", "--trust-server", "-o", filepath.Join(dir, "unverified.sh"))
	if !strings.Contains(out, "not verified against a release root") {
		t.Fatalf("--trust-server: %s", out)
	}

	initOut := must("trust", "init", "--root-key", rootKey)
	st, err := (&cli{server: ts.URL, token: "cli-admin", out: io.Discard}).trustStatus()
	if err != nil {
		t.Fatal(err)
	}
	rootPin := st.FirstRootHash
	if !strings.Contains(initOut, rootPin) {
		t.Fatalf("trust init doesn't print the pin %s: %s", rootPin, initOut)
	}
	fails(ts.URL, "no release keys are delegated", "installer", "--release-root", rootPin)
	must("trust", "delegate", "--root-key", rootKey, "--key", "ci="+ciKey)

	// 1.0.0 was uploaded before the root: no manifest, and the server's key
	// isn't delegated, so it can't sign one now.
	fails(ts.URL, "has no signed manifest", "installer", "--release-root", rootPin, "--version", "1.0.0")
	fails(ts.URL, "roots don't include the pinned root", "installer", "--release-root", "sha256:"+strings.Repeat("ab", 32))

	p110, body110 := agent("1.1.0")
	must("releases", "upload", "--package", "armada-agent", "--version", "1.1.0", "--os", goos, "--arch", arch, "--signing-key", ciKey, p110)
	pOther, _ := agent("1.1.0-other")
	other := otherArch
	must("releases", "upload", "--package", "armada-agent", "--version", "1.1.0", "--os", goos, "--arch", other, "--signing-key", ciKey, pOther)
	pWin, _ := agent("1.1.0-win")
	must("releases", "upload", "--package", "armada-agent", "--version", "1.1.0", "--os", "windows", "--arch", "amd64", "--signing-key", ciKey, pWin)

	// A server that lies about a release is caught by the manifest check.
	lie.Store("sha")
	fails(evil.URL, "digest doesn't match", "installer", "--release-root", rootPin)
	lie.Store("manifest")
	fails(evil.URL, "signature", "installer", "--release-root", rootPin)
	lie.Store("arch")
	fails(evil.URL, "the signed manifest is for", "installer", "--release-root", rootPin)
	lie.Store("")

	scriptPath := filepath.Join(dir, "install.sh")
	out = must("installer", "--release-root", rootPin, "-o", scriptPath)
	if !strings.Contains(out, "armada-agent 1.1.0 for "+goos+"/"+arch) || !strings.Contains(out, "verified against release root") {
		t.Fatalf("installer: %s", out)
	}
	pinned, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	sum110 := sha256.Sum256(body110)
	for _, want := range []string{
		"ARMADA_AGENT_VERSION='1.1.0'",
		"ARMADA_RELEASE_ROOT='" + rootPin + "'",
		"ARMADA_AGENT_SHA256_" + goos + "_" + arch + "='" + hex.EncodeToString(sum110[:]) + "'",
		"ARMADA_AGENT_SHA256_" + goos + "_" + other + "=",
	} {
		if !strings.Contains(string(pinned), want) {
			t.Fatalf("pinned installer lacks %q:\n%s", want, pinned[:600])
		}
	}
	if strings.Contains(string(pinned), "windows_amd64") {
		t.Fatal("the shell installer pins a Windows build")
	}
	win := must("installer", "--release-root", rootPin, "--windows")
	if !strings.Contains(win, "$env:ARMADA_AGENT_SHA256_windows_amd64 = '") || !strings.Contains(win, "$env:ARMADA_RELEASE_ROOT = '"+rootPin+"'") {
		t.Fatalf("Windows installer: %s", win[:500])
	}

	// A newer release doesn't break the pinned installer: it asks for 1.1.0.
	p120, _ := agent("1.2.0")
	must("releases", "upload", "--package", "armada-agent", "--version", "1.2.0", "--os", goos, "--arch", arch, "--signing-key", ciKey, p120)

	saved := filepath.Join(dir, "saved-agent")
	got, err := runInstaller(t, pinned, "ARMADA_DOWNLOAD_ONLY="+saved)
	if err != nil {
		t.Fatalf("pinned installer against the real server: %v\n%s", err, got)
	}
	if b, _ := os.ReadFile(saved); !bytes.Equal(b, body110) || !strings.Contains(got, "against the pinned SHA-256") {
		t.Fatalf("pinned installer saved %q:\n%s", b, got)
	}
	os.Remove(saved)

	// The server's own install.sh trusts whatever that server sends...
	got, err = runInstaller(t, installer.Shell, "ARMADA_SERVER_URL="+evil.URL, "ARMADA_DOWNLOAD_ONLY="+saved)
	if err != nil {
		t.Fatalf("stock installer: %v\n%s", err, got)
	}
	if b, _ := os.ReadFile(saved); !bytes.Equal(b, evilAgent) {
		t.Fatalf("expected the stock installer to take the swapped agent, got %q", b)
	}
	os.Remove(saved)
	// ...the pinned one refuses it, and so does the stock one given a pin.
	for name, run := range map[string]func() (string, error){
		"pinned": func() (string, error) {
			return runInstaller(t, pinned, "ARMADA_SERVER_URL="+evil.URL, "ARMADA_DOWNLOAD_ONLY="+saved)
		},
		"stock with ARMADA_AGENT_SHA256": func() (string, error) {
			return runInstaller(t, installer.Shell, "ARMADA_SERVER_URL="+evil.URL, "ARMADA_DOWNLOAD_ONLY="+saved,
				"ARMADA_AGENT_SHA256="+strings.ToUpper(hex.EncodeToString(sum110[:])))
		},
	} {
		got, err := run()
		if err == nil || !strings.Contains(got, "checksum mismatch") || !strings.Contains(got, "pinned SHA-256") {
			t.Fatalf("%s installer against the swapping server: %v\n%s", name, err, got)
		}
		if _, err := os.Stat(saved); !os.IsNotExist(err) {
			t.Fatalf("%s installer saved the swapped agent", name)
		}
	}

	// The stock installer asks for a version when told to.
	got, err = runInstaller(t, installer.Shell, "ARMADA_SERVER_URL="+ts.URL, "ARMADA_DOWNLOAD_ONLY="+saved, "ARMADA_AGENT_VERSION=1.0.0")
	if b, _ := os.ReadFile(saved); err != nil || !bytes.Equal(b, body100) {
		t.Fatalf("ARMADA_AGENT_VERSION=1.0.0: %v saved %q\n%s", err, b, got)
	}

	// A pinned installer has nothing for a platform it wasn't made for.
	noBuild, err := installer.PinnedShell(installer.Pins{ServerURL: ts.URL, Version: "1.1.0",
		SHA256: map[string]string{"freebsd_amd64": hex.EncodeToString(sum110[:])}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := runInstaller(t, noBuild, "ARMADA_DOWNLOAD_ONLY="+saved+"-x"); err == nil || !strings.Contains(got, "no verified armada-agent for "+goos+"/"+arch) {
		t.Fatalf("pinned installer without this platform: %v\n%s", err, got)
	}

	// Plain HTTP only to this machine, or when allowed.
	for _, url := range []string{"http://fleet.example.invalid", "http://127.0.0.1.example.invalid", "http://localhost.example.invalid:80", "ftp://fleet.example.invalid"} {
		got, err := runInstaller(t, installer.Shell, "ARMADA_SERVER_URL="+url, "ARMADA_DOWNLOAD_ONLY="+saved+"-x")
		if err == nil || !strings.Contains(got, "must start with https://") {
			t.Fatalf("%s: %v\n%s", url, err, got)
		}
	}
	got, _ = runInstaller(t, installer.Shell, "ARMADA_SERVER_URL=http://fleet.example.invalid", "ARMADA_ALLOW_HTTP=1", "ARMADA_DOWNLOAD_ONLY="+saved+"-x")
	if strings.Contains(got, "must start with https://") {
		t.Fatalf("ARMADA_ALLOW_HTTP=1 ignored:\n%s", got)
	}
	for _, bad := range []string{"ARMADA_RELEASE_ROOT=sha256:abc", "ARMADA_RELEASE_ROOT=" + strings.ToUpper(rootPin), "ARMADA_AGENT_VERSION=1.0&os=windows"} {
		got, err := runInstaller(t, installer.Shell, "ARMADA_SERVER_URL="+ts.URL, "ARMADA_DOWNLOAD_ONLY="+saved+"-x", bad)
		if err == nil || !strings.Contains(got, strings.SplitN(strings.TrimPrefix(bad, "ARMADA_"), "=", 2)[0]) {
			t.Fatalf("%s: %v\n%s", bad, err, got)
		}
	}
	if _, err := os.Stat(saved + "-x"); !os.IsNotExist(err) {
		t.Fatal("a refused installer saved something")
	}
}

func writeJSONTest(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
