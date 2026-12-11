package agent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

type tarEntry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func makeTarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.body))}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newDeploy(t *testing.T, d DeployConfig) *DeployConfig {
	t.Helper()
	if d.Dir == "" {
		d.Dir = filepath.Join(t.TempDir(), "app")
	}
	if err := d.validate("app"); err != nil {
		t.Fatal(err)
	}
	return &d
}

func TestDeployUnpack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("deploy isn't supported on Windows")
	}
	d := newDeploy(t, DeployConfig{})
	art := writeTemp(t, makeTarGz(t,
		tarEntry{name: "./bin/", typ: tar.TypeDir, mode: 0o755},
		tarEntry{name: "./bin/app", body: "#!/bin/sh\necho hi\n", mode: 0o755},
		tarEntry{name: "conf/app.conf", body: "port=8000\n"},
		tarEntry{name: "bin/shared", body: "x", mode: 0o775}, // kept as is, not narrowed by the umask
		tarEntry{name: "app", typ: tar.TypeSymlink, link: "bin/app"},
	))
	if err := d.unpack(art, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join(d.releases(), "1.0.0")
	if b, err := os.ReadFile(filepath.Join(rel, "conf", "app.conf")); err != nil || string(b) != "port=8000\n" {
		t.Errorf("conf: %q %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(rel, "bin", "app")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("bin/app mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(rel, "bin", "shared")); err != nil || fi.Mode().Perm() != 0o775 {
		t.Errorf("bin/shared mode: %v %v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(rel, "app")); err != nil || target != "bin/app" {
		t.Errorf("link: %q %v", target, err)
	}
	if err := d.switchTo("1.0.0"); err != nil || d.currentVersion() != "1.0.0" {
		t.Fatalf("switch: %v %q", err, d.currentVersion())
	}
	if b, err := os.ReadFile(filepath.Join(d.current(), "app")); err != nil || !strings.Contains(string(b), "echo hi") {
		t.Errorf("through current: %q %v", b, err)
	}

	// A zip, found by its first bytes.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("web/index.html")
	w.Write([]byte("<h1>2</h1>"))
	zw.Close()
	if err := d.unpack(writeTemp(t, zb.Bytes()), "2.0.0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d.releases(), "2.0.0", "web", "index.html")); string(b) != "<h1>2</h1>" {
		t.Errorf("zip: %q", b)
	}
	// Anything else is one file, named and made executable.
	if err := d.unpack(writeTemp(t, []byte("\x7fELF binary")), "3.0.0"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(d.releases(), "3.0.0", "app")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("single file: %v %v", fi, err)
	}
	// Unpacking the same version again replaces it whole.
	if err := d.unpack(writeTemp(t, makeTarGz(t, tarEntry{name: "only", body: "x"})), "2.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d.releases(), "2.0.0", "web")); err == nil {
		t.Error("old content left in a re-unpacked release")
	}
	if got := d.deployFolders(); strings.Join(got, ",") != "1.0.0,2.0.0,3.0.0" {
		t.Errorf("folders (no leftovers): %v", got)
	}
}

func TestDeployUnpackRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("deploy isn't supported on Windows")
	}
	outside := t.TempDir()
	for _, tc := range []struct {
		what    string
		entries []tarEntry
		want    string
	}{
		{"parent path", []tarEntry{{name: "../evil", body: "x"}}, "outside the release folder"},
		{"absolute path", []tarEntry{{name: outside + "/evil", body: "x"}}, "outside the release folder"},
		{"absolute link", []tarEntry{{name: "l", typ: tar.TypeSymlink, link: outside}}, "outside the release folder"},
		{"link up", []tarEntry{{name: "a/l", typ: tar.TypeSymlink, link: "../../x"}}, "outside the release folder"},
		{"hard link", []tarEntry{{name: "h", typ: tar.TypeLink, link: "x"}}, "only files, folders and links"},
		{"device", []tarEntry{{name: "d", typ: tar.TypeChar}}, "only files, folders and links"},
		{"too big", []tarEntry{{name: "big", body: strings.Repeat("x", 2<<20)}}, "max_unpacked_mb"},
	} {
		d := newDeploy(t, DeployConfig{MaxUnpackedMB: 1})
		err := d.unpack(writeTemp(t, makeTarGz(t, tc.entries...)), "1.0.0")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.what, err)
		}
		if got := d.deployFolders(); len(got) != 0 {
			t.Errorf("%s: left %v", tc.what, got)
		}
		if entries, _ := os.ReadDir(d.releases()); len(entries) != 0 {
			t.Errorf("%s: temporary folder left: %v", tc.what, entries)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("wrote outside: %v", entries)
	}

	// A link inside the archive can't carry a later file out either.
	d := newDeploy(t, DeployConfig{})
	err := d.unpack(writeTemp(t, makeTarGz(t,
		tarEntry{name: "sub/", typ: tar.TypeDir},
		tarEntry{name: "up", typ: tar.TypeSymlink, link: "sub/.."},
		tarEntry{name: "up/../../escape", body: "x"},
	)), "1.0.0")
	if err == nil {
		t.Error("escape through a link was unpacked")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(d.Dir), "escape")); err == nil {
		t.Error("file written outside")
	}

	// A real folder where current should be is not replaced.
	d = newDeploy(t, DeployConfig{})
	os.MkdirAll(d.current(), 0o755)
	if err := d.switchTo("1.0.0"); err == nil || !strings.Contains(err.Error(), "isn't a link") {
		t.Errorf("current is a folder: %v", err)
	}
}

func TestDeployConfigValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("deploy isn't supported on Windows")
	}
	base := func() *Config {
		return &Config{ServerURL: "http://x", StateDir: t.TempDir(), Packages: map[string]PackageConfig{}}
	}
	for _, tc := range []struct {
		p    PackageConfig
		want string
	}{
		{PackageConfig{Deploy: &DeployConfig{Dir: "relative"}}, "absolute"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/"}}, "absolute folder other than /"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a", Unpack: "rar"}}, "deploy.unpack"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a", Keep: 1}}, "at least 2"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a", FileName: "../x"}}, "plain file name"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a", HealthURL: "ftp://x"}}, "health_url"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a", HealthTCP: "nohost"}}, "health_tcp"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a"}, InstallCommand: []string{"x"}}, "leave out install_command"},
		{PackageConfig{Deploy: &DeployConfig{Dir: "/opt/a"}, RebootRequired: true}, "leave out"},
	} {
		c := base()
		c.Packages["app"] = tc.p
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.p.Deploy, err)
		}
	}
	c := base()
	c.Packages["app"] = PackageConfig{Deploy: &DeployConfig{Dir: "/opt/app/"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := c.Packages["app"].Deploy; d.Dir != "/opt/app" || d.Keep != 3 || d.Unpack != "auto" || d.FileName != "app" || d.MaxUnpackedMB != 4096 {
		t.Errorf("defaults: %+v", d)
	}
	// The example in examples/myapp is a valid configuration.
	b, err := os.ReadFile("../../examples/myapp/deploy.json")
	if err != nil {
		t.Fatal(err)
	}
	ex := base()
	if err := json.Unmarshal(b, ex); err != nil {
		t.Fatal(err)
	}
	if err := ex.Validate(); err != nil || ex.Packages["myapp"].Deploy.Service != "myapp" || ex.Packages["myapp"].HealthRetries != 5 {
		t.Errorf("example: %v %+v", err, ex.Packages["myapp"])
	}
}

// A real agent and server: a release that passes its health check, one
// that fails it (switched back), one that can't be unpacked (nothing
// changes), and old releases cleaned up.
func TestDeployEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("deploy isn't supported on Windows")
	}
	h := newHarness(t)
	appDir := filepath.Join(t.TempDir(), "myapp")
	// The service's health is what the current release says it is, so the
	// check passes only if current really points at a good release.
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile(filepath.Join(appDir, "current", "health.txt"))
		if strings.TrimSpace(string(b)) != "ok" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(health.Close)
	restarts := filepath.Join(t.TempDir(), "restarts")
	f := false
	cfg := &Config{
		EnrollmentToken: h.token(),
		StateDir:        t.TempDir(),
		AllowReboot:     &f,
		Packages: map[string]PackageConfig{"myapp": withFastHealth(PackageConfig{
			HealthRetries: 2,
			Deploy: &DeployConfig{Dir: appDir, Keep: 3, HealthURL: health.URL + "/healthz",
				RestartCommand: []string{"/bin/sh", "-c", `echo "$ARMADA_RELEASE_VERSION $ARMADA_RELEASE_DIR" >> "` + restarts + `"`}},
		})},
	}
	a := newTestAgent(t, h, cfg)
	ctx := context.Background()
	if err := a.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	devID := a.state.get().DeviceID
	release := func(version, healthTxt string, extra ...tarEntry) []byte {
		return makeTarGz(t, append([]tarEntry{
			{name: "bin/myapp", body: "#!/bin/sh\n# " + version + "\n", mode: 0o755},
			{name: "health.txt", body: healthTxt},
		}, extra...)...)
	}
	lastUpdate := func(relID string) *api.DeviceUpdate {
		for _, u := range h.deviceUpdates(devID) {
			if u.ReleaseID == relID {
				return u
			}
		}
		t.Fatalf("no update for %s", relID)
		return nil
	}
	d := cfg.Packages["myapp"].Deploy

	// 1. Installs, restarts, passes; the version comes from the link.
	r1 := h.upload("myapp", "1.0.0", release("1.0.0", "ok"))
	h.deploy(r1)
	checkIn(t, a)
	checkIn(t, a)
	if u := lastUpdate(r1.ID); u.Status != api.UpdateSucceeded || !strings.Contains(u.Message, "releases/1.0.0") {
		t.Fatalf("1.0.0: %+v", u)
	}
	if d.currentVersion() != "1.0.0" || a.packageVersions(ctx)["myapp"] != "1.0.0" {
		t.Errorf("current %q, reported %q", d.currentVersion(), a.packageVersions(ctx)["myapp"])
	}
	if got := readFile(t, restarts); got != "1.0.0 "+filepath.Join(appDir, "releases", "1.0.0") {
		t.Errorf("restarts: %q", got)
	}

	// 2. Fails its health check: switched back to 1.0.0 and restarted.
	r2 := h.upload("myapp", "1.1.0", release("1.1.0", "broken"))
	h.deploy(r2)
	checkIn(t, a)
	u := lastUpdate(r2.ID)
	if u.Status != api.UpdateRolledBack || !strings.Contains(u.Message, "HTTP 503") || !strings.Contains(u.Message, "rolled back to 1.0.0") {
		t.Fatalf("1.1.0: %+v", u)
	}
	if d.currentVersion() != "1.0.0" {
		t.Errorf("after rollback current = %q", d.currentVersion())
	}
	if got := strings.Fields(readFile(t, restarts)); len(got) != 6 || got[2] != "1.1.0" || got[4] != "1.0.0" {
		t.Errorf("restarts after rollback: %q", got)
	}

	// 3. Can't be unpacked: nothing changes, nothing restarts.
	r3 := h.upload("myapp", "1.2.0", release("1.2.0", "ok", tarEntry{name: "../../escape", body: "x"}))
	h.deploy(r3)
	checkIn(t, a)
	u = lastUpdate(r3.ID)
	if u.Status != api.UpdateFailed || !strings.Contains(u.Message, "install failed at unpack") || !strings.Contains(u.Message, "nothing was changed: 1.0.0 still runs") {
		t.Fatalf("1.2.0: %+v", u)
	}
	if d.currentVersion() != "1.0.0" || len(strings.Fields(readFile(t, restarts))) != 6 {
		t.Errorf("unpack failure changed something: current %q", d.currentVersion())
	}

	// 4. More good releases: at most three folders stay, always the
	// current one and the one before it.
	var prev string = "1.0.0"
	for _, v := range []string{"2.0.0", "3.0.0", "4.0.0"} {
		r := h.upload("myapp", v, release(v, "ok"))
		h.deploy(r)
		checkIn(t, a)
		if u := lastUpdate(r.ID); u.Status != api.UpdateSucceeded {
			t.Fatalf("%s: %+v", v, u)
		}
		got := d.deployFolders()
		if len(got) > 3 || !slices.Contains(got, v) || !slices.Contains(got, prev) {
			t.Errorf("after %s: %v", v, got)
		}
		prev = v
	}
	if fi, err := os.Lstat(filepath.Join(appDir, "current")); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("current isn't a link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(appDir), "escape")); err == nil {
		t.Error("the bad archive wrote outside")
	}
	// Someone switches back by hand: the device reports what the link says.
	if err := d.switchTo("3.0.0"); err != nil {
		t.Fatal(err)
	}
	if v := a.packageVersions(ctx)["myapp"]; v != "3.0.0" {
		t.Errorf("after a manual switch the device reports %q", v)
	}
}
