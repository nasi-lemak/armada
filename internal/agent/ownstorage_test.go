package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// A download that fills the disk fails the update with the reason, and
// doesn't leave the disk full of half a file. (/dev/full takes no byte.)
func TestDownloadFillsTheDisk(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses /dev/full")
	}
	h, _, a, dep := updateRig(t, 1<<20)
	part := a.partPath(api.UpdateInstruction{ReleaseID: dep.ReleaseID})
	os.MkdirAll(filepath.Dir(part), 0o700)
	if err := os.Symlink("/dev/full", part); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	if u := h.update(dep.ID); u.Status != api.UpdateFailed || !strings.Contains(u.Message, "no space left") {
		t.Errorf("%s %q", u.Status, u.Message)
	}
	if _, err := os.Lstat(part); err == nil {
		t.Error("the partial download is still there")
	}
}

// One that can't fit isn't started.
func TestRoomFor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.part")
	if err := roomFor(p, 1<<62); err == nil || !strings.Contains(err.Error(), "not enough disk space") {
		t.Errorf("4 million TB: %v", err)
	}
	if err := roomFor(p, 10); err != nil {
		t.Error(err)
	}
}

func TestOwnStorageCheck(t *testing.T) {
	_, _, a, _ := updateRig(t, 10)
	check := func() api.CheckResult { return a.checkOwnStorage(context.Background(), nil)[0] }
	if c := check(); c.Status != api.HealthOK {
		t.Errorf("%+v", c)
	}
	if left, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, ".write-test*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	a.cfg.StateDir = filepath.Join(a.cfg.StateDir, "gone")
	if c := check(); c.Status != api.HealthCritical || !strings.Contains(c.Message, "no updates and no actions") {
		t.Errorf("%+v", c)
	}
}
