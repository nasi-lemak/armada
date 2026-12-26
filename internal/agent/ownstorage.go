package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// checkOwnStorage reports whether the agent can still save its state. When
// it can't (a full disk, a file system gone read-only), it goes on checking
// in, but does nothing that it couldn't keep a record of: no updates, no
// actions. From the outside the device would look healthy.
func (a *Agent) checkOwnStorage(context.Context, *HealthConfig) []api.CheckResult {
	r := api.CheckResult{Name: "agent-storage", Kind: "storage", Status: api.HealthOK, Message: "the agent can save its state"}
	if err := probeWrite(a.cfg.StateDir); err != nil {
		r.Status = api.HealthCritical
		r.Message = "the agent can't save its state, so it runs no updates and no actions until it can: " + err.Error()
	}
	return []api.CheckResult{r}
}

// probeWrite writes a small file in dir and removes it.
func probeWrite(dir string) error {
	p := filepath.Join(dir, ".write-test")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(p)
	_, err = f.Write(make([]byte, 8192))
	return errors.Join(err, f.Close())
}

// roomFor says so before a download starts that can't fit. What the
// installer needs on top isn't known.
func roomFor(path string, size int64) error {
	free, _, err := disk.Space(filepath.Dir(path))
	if err != nil {
		return nil // unknown: try
	}
	need := size
	if st, err := os.Stat(path); err == nil {
		need -= st.Size()
	}
	if need > 0 && uint64(need) > free {
		return fmt.Errorf("not enough disk space: the download needs %s and %s has %s free", humanSize(need), filepath.Dir(path), humanSize(int64(free)))
	}
	return nil
}
