//go:build !windows

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// A folder someone else can write to, and a file of root's outside it.
func plantedLink(t *testing.T) (dir, secret string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "app")
	os.MkdirAll(dir, 0o777)
	secret = filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("root:secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, secret
}

func TestWriteFileSafe(t *testing.T) {
	dir, secret := plantedLink(t)
	target := filepath.Join(dir, "app.conf")
	// A link where the file goes is replaced, not followed.
	os.Symlink(secret, target)
	if err := writeFileSafe(target, []byte("new\n"), 0o640, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "root:secret\n" {
		t.Fatalf("followed the link: %q", b)
	}
	fi, err := os.Lstat(target)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("target: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new\n" {
		t.Fatalf("content %q", b)
	}
	// No temporary files left behind, and a fixed temporary name (the old
	// ".name.armada-tmp") planted as a link isn't used.
	os.Symlink(secret, filepath.Join(dir, ".app.conf.armada-tmp"))
	if err := writeFileSafe(target, []byte("again\n"), 0o644, -1, -1); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "root:secret\n" {
		t.Fatalf("followed the temporary link: %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Errorf("left behind: %v", ents)
	}

	// Reading: a link (to a file outside, or inside) is refused; a file
	// is read; a missing one isn't an error.
	link := filepath.Join(dir, "key.pem")
	os.Symlink(secret, link)
	if _, _, _, err := readFileSafe(link); !errors.Is(err, errNotRegular) {
		t.Errorf("read through a link: %v", err)
	}
	os.Remove(link)
	os.Symlink("app.conf", link)
	if _, _, _, err := readFileSafe(link); !errors.Is(err, errNotRegular) {
		t.Errorf("read through a link inside: %v", err)
	}
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	if _, _, _, err := readFileSafe(filepath.Join(dir, "sub")); !errors.Is(err, errNotRegular) {
		t.Errorf("read a folder: %v", err)
	}
	if b, mode, ok, err := readFileSafe(target); err != nil || !ok || string(b) != "again\n" || mode != 0o644 {
		t.Errorf("read: %q %v %v %v", b, mode, ok, err)
	}
	if _, _, ok, err := readFileSafe(filepath.Join(dir, "none")); ok || err != nil {
		t.Errorf("missing: %v %v", ok, err)
	}
	if _, _, ok, err := readFileSafe(filepath.Join(dir, "nofolder", "x")); ok || err != nil {
		t.Errorf("missing folder: %v %v", ok, err)
	}
	big := filepath.Join(dir, "big")
	os.WriteFile(big, make([]byte, maxManagedFile+1), 0o644)
	if _, _, _, err := readFileSafe(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("big file: %v", err)
	}
}

// TestConfigSyncRefusesPlantedLink: a user who can write to an
// application's config folder links one of its files to a root-only file;
// the agent (root) neither reads nor overwrites it.
func TestConfigSyncRefusesPlantedLink(t *testing.T) {
	h := newHarness(t)
	dir, secret := plantedLink(t)
	cfg := &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(),
		ManagedConfig: map[string]ManagedConfigTarget{"myapp": {Dir: dir}}}
	a := newTestAgent(t, h, cfg)
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	os.Symlink(secret, filepath.Join(dir, "app.conf"))
	prof := api.ConfigProfile{Name: "myapp", Kind: api.ConfigFiles, Target: "myapp", Enabled: true,
		Selector: api.Selector{DeviceIDs: []string{a.DeviceID()}}, Files: []api.ConfigFile{{Name: "app.conf", Content: "owned\n"}}}
	h.admin("POST", "/api/v1/config-profiles", prof, &prof)
	checkIn(t, a)
	checkIn(t, a)
	if b, _ := os.ReadFile(secret); string(b) != "root:secret\n" {
		t.Fatalf("the agent wrote through the link: %q", b)
	}
	var det struct{ Config []server.DeviceConfigView }
	h.admin("GET", "/api/v1/devices/"+a.DeviceID(), nil, &det)
	if len(det.Config) != 1 || det.Config[0].Status != api.ConfigFailed || !strings.Contains(det.Config[0].Message, "not a regular file") {
		t.Fatalf("config status: %+v", det.Config)
	}
	// Once the link is gone, the next change applies.
	os.Remove(filepath.Join(dir, "app.conf"))
	prof.Files[0].Content = "owned\n# v2\n"
	h.admin("PUT", "/api/v1/config-profiles/"+prof.ID, prof, nil)
	checkIn(t, a)
	checkIn(t, a)
	if b, _ := os.ReadFile(filepath.Join(dir, "app.conf")); string(b) != "owned\n# v2\n" {
		t.Fatalf("not applied after the link was removed: %q", b)
	}
}

// TestManagedFileModeAndSize: the mode asked for is the mode written, even
// under a strict umask, and the agent won't read back a huge managed file.
func TestManagedFileModeAndSize(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := writeFileSafe(path, []byte("x"), 0o644, -1, -1); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode under umask 077: %v %v", fi.Mode(), err)
	}
	big := filepath.Join(t.TempDir(), "big.conf")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(maxManagedFile + 1)
	f.Close()
	if _, _, _, err := readFileSafe(big); err == nil || !strings.Contains(err.Error(), "larger than 16 MB") {
		t.Errorf("oversized managed file: %v", err)
	}
}
