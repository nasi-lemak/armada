package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// configMu serialises configuration changes (they may run reload commands).
var configMu sync.Mutex

// configReport lists every configuration key for the heartbeat. It is never
// nil, which tells the server this agent supports configuration profiles.
func (a *Agent) configReport() []api.ConfigState {
	a.checkDrift()
	st := a.state.get()
	out := make([]api.ConfigState, 0, len(st.Config))
	for k, c := range st.Config {
		hash := c.Hash
		if unverified(c) {
			hash = "" // ask for the content again, to check the files against it
		}
		out = append(out, api.ConfigState{Key: k, Hash: hash, Status: c.Status, Message: c.Message, ProfileID: c.ProfileID, UpdatedAt: c.UpdatedAt})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// applyConfig brings local configuration in line with the server's.
func (a *Agent) applyConfig(ctx context.Context, sync *api.ConfigSync) {
	configMu.Lock()
	defer configMu.Unlock()
	changed := false
	for key, ac := range a.state.get().Config {
		if _, ok := sync.Desired[key]; !ok {
			a.log.Info("removing configuration", "key", key)
			if err := a.removeConfig(ctx, key, ac); err != nil {
				a.log.Warn("removing configuration failed", "key", key, "err", err)
			}
			a.saveState("forget removed configuration", func(s *State) { delete(s.Config, key) })
			changed = true
		}
	}
	for _, it := range sync.Items {
		if sync.Desired[it.Key] != it.Hash {
			continue // stale item
		}
		prev, had := a.state.get().Config[it.Key]
		if had && prev.Hash == it.Hash && prev.Status == api.ConfigApplied && unverified(prev) {
			if hashes, ok := a.filesMatch(it); ok {
				a.saveState("record configuration hashes", func(s *State) {
					c := s.Config[it.Key]
					c.FileHashes = hashes
					s.Config[it.Key] = c
				})
				changed = true
				continue
			}
			a.log.Warn("managed configuration changed on the device; restoring it", "key", it.Key)
		} else if had && prev.Hash == it.Hash && prev.Status == api.ConfigApplied {
			continue
		}
		// A drifted item is applied again: the server wants it restored.
		next := AppliedConfig{Hash: it.Hash, ProfileID: it.ProfileID, Status: api.ConfigApplied, UpdatedAt: a.now().UTC()}
		var err error
		switch it.Kind {
		case api.ConfigFiles:
			next.Files, err = a.root().applyFiles(ctx, it, prev.Files)
			if err != nil {
				next.Files, next.FileHashes = prev.Files, prev.FileHashes // the previous files were restored
			} else {
				next.FileHashes = map[string]string{}
				for _, f := range it.Files {
					next.FileHashes[f.Name] = sha256Hex([]byte(f.Content))
				}
			}
		case api.ConfigAgent:
			if !*a.cfg.AllowRemoteSettings {
				err = errors.New("remote settings are disabled on this device (allow_remote_settings=false)")
			} else {
				next.Agent = it.Agent
			}
		default:
			err = fmt.Errorf("configuration kind %q is not supported by this agent", it.Kind)
		}
		if err != nil {
			next.Status, next.Message = api.ConfigFailed, err.Error()
			a.log.Warn("configuration failed", "key", it.Key, "err", err)
		} else {
			a.log.Info("configuration applied", "key", it.Key)
		}
		a.saveState("record configuration", func(s *State) {
			if s.Config == nil {
				s.Config = map[string]AppliedConfig{}
			}
			s.Config[it.Key] = next
		})
		changed = true
	}
	if changed {
		select { // report the outcome now, not at the next heartbeat
		case a.wake <- struct{}{}:
		default:
		}
	}
}

func (a *Agent) removeConfig(ctx context.Context, key string, ac AppliedConfig) error {
	kind, target, _ := strings.Cut(key, ":")
	if kind != api.ConfigFiles {
		return nil // settings overrides simply stop applying
	}
	return a.root().removeFiles(ctx, key, target, ac.Files)
}

func (o *localOps) removeFiles(ctx context.Context, key, target string, files []string) error {
	mc, ok := o.cfg.ManagedConfig[target]
	if !ok {
		return nil
	}
	for _, name := range files {
		if !plainFileName(name) {
			return fmt.Errorf("invalid file name %q", name)
		}
		if err := os.Remove(filepath.Join(mc.Dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return o.reloadConfig(ctx, mc, key)
}

type fileBackup struct {
	existed bool
	content []byte
	mode    fs.FileMode
}

// applyFiles writes a files item, removes files the profile no longer has,
// and runs the reload command. On any failure the previous files are put
// back (and reloaded), so a bad configuration doesn't stick.
func (o *localOps) applyFiles(ctx context.Context, it api.ConfigItem, prevFiles []string) ([]string, error) {
	mc, ok := o.cfg.ManagedConfig[it.Target]
	if !ok {
		return nil, fmt.Errorf("no managed_config entry named %q on this device (configured: %s)", it.Target, strings.Join(sortedKeysOf(o.cfg.ManagedConfig), ", "))
	}
	if err := os.MkdirAll(mc.Dir, 0o755); err != nil {
		return nil, err
	}
	backups := map[string]fileBackup{}
	backup := func(name string) error {
		if _, done := backups[name]; done {
			return nil
		}
		b, mode, exists, err := readFileSafe(filepath.Join(mc.Dir, name))
		if err != nil {
			return err
		}
		backups[name] = fileBackup{existed: exists, content: b, mode: mode}
		return nil
	}
	restore := func() {
		for name, b := range backups {
			p := filepath.Join(mc.Dir, name)
			if b.existed {
				_ = writeFileSafe(p, b.content, b.mode, -1, -1)
			} else {
				_ = os.Remove(p)
			}
		}
	}
	var names []string
	want := map[string]bool{}
	for _, f := range it.Files {
		if !plainFileName(f.Name) {
			restore()
			return nil, fmt.Errorf("invalid file name %q", f.Name)
		}
		mode, err := strconv.ParseUint(f.Mode, 8, 32)
		if err != nil || f.Mode == "" {
			mode = 0o644
		}
		if err := backup(f.Name); err != nil {
			restore()
			return nil, err
		}
		if err := writeFileSafe(filepath.Join(mc.Dir, f.Name), []byte(f.Content), fs.FileMode(mode)&0o777, -1, -1); err != nil {
			restore()
			return nil, err
		}
		names = append(names, f.Name)
		want[f.Name] = true
	}
	for _, old := range prevFiles {
		if want[old] || !plainFileName(old) {
			continue
		}
		if err := backup(old); err != nil {
			restore()
			return nil, err
		}
		if err := os.Remove(filepath.Join(mc.Dir, old)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			restore()
			return nil, err
		}
	}
	if err := o.reloadConfig(ctx, mc, it.Key); err != nil {
		restore()
		if rerr := o.reloadConfig(ctx, mc, it.Key); rerr != nil {
			return nil, fmt.Errorf("%v; previous files restored, but reloading them also failed: %v", err, rerr)
		}
		return nil, fmt.Errorf("%v; previous files restored", err)
	}
	sort.Strings(names)
	return names, nil
}

func (o *localOps) reloadConfig(ctx context.Context, mc ManagedConfigTarget, key string) error {
	if len(mc.ReloadCommand) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, code, err := runCommand(cctx, mc.ReloadCommand, []string{"ARMADA_CONFIG_DIR=" + mc.Dir, "ARMADA_CONFIG_KEY=" + key})
	if err != nil || code != 0 {
		return fmt.Errorf("reload command failed: %s", describeRun(out, code, err))
	}
	return nil
}

// settingsOverride returns the server's agent-settings override, if any.
func (a *Agent) settingsOverride() *api.AgentSettings {
	if !*a.cfg.AllowRemoteSettings {
		return nil
	}
	if ac, ok := a.state.get().Config[api.ConfigAgent]; ok && ac.Status == api.ConfigApplied {
		return ac.Agent
	}
	return nil
}

// autoUpdate is the effective auto_update setting.
func (a *Agent) autoUpdate() bool {
	if o := a.settingsOverride(); o != nil && o.AutoUpdate != nil {
		return *o.AutoUpdate
	}
	return *a.cfg.AutoUpdate
}

// maintenanceWindow is the effective window, as text and parsed.
func (a *Agent) maintenanceWindow() (string, []Window) {
	if o := a.settingsOverride(); o != nil && o.MaintenanceWindow != nil {
		ws, err := ParseWindows(*o.MaintenanceWindow)
		if err == nil {
			return *o.MaintenanceWindow, ws
		}
	}
	return a.cfg.MaintenanceWindow, a.windows
}

// driftCheckEvery is how often managed files are compared with what the
// agent wrote.
const driftCheckEvery = 5 * time.Minute

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// checkDrift notices managed files changed, replaced or deleted on the
// device since the agent wrote them, and marks their configuration
// drifted (with the files named) until it is applied again or the files
// are put back.
func (a *Agent) checkDrift() {
	configMu.Lock()
	defer configMu.Unlock()
	now := a.now()
	if since := now.Sub(a.lastDriftCheck); !a.lastDriftCheck.IsZero() && since >= 0 && since < driftCheckEvery { // (a clock set back checks now)
		return
	}
	a.lastDriftCheck = now
	for key, ac := range a.state.get().Config {
		if (ac.Status != api.ConfigApplied && ac.Status != api.ConfigDrifted) || len(ac.FileHashes) == 0 {
			continue
		}
		kind, target, _ := strings.Cut(key, ":")
		if _, ok := a.cfg.ManagedConfig[target]; kind != api.ConfigFiles || !ok {
			continue
		}
		have, err := a.root().hashFiles(context.Background(), target, sortedKeysOf(ac.FileHashes))
		if err != nil {
			a.log.Warn("could not check managed configuration for changes", "key", key, "err", err)
			continue
		}
		var changed []string
		for name, want := range ac.FileHashes {
			switch h := have[name]; {
			case h.Missing:
				changed = append(changed, name+" (deleted)")
			case h.Error != "":
				changed = append(changed, name+" (unreadable: "+h.Error+")")
			case h.SHA256 != want:
				changed = append(changed, name)
			}
		}
		sort.Strings(changed)
		status, msg := api.ConfigApplied, ""
		if len(changed) > 0 {
			status, msg = api.ConfigDrifted, "changed on the device: "+strings.Join(changed, ", ")
		}
		if status == ac.Status && msg == ac.Message {
			continue
		}
		if status == api.ConfigDrifted {
			a.log.Warn("managed configuration changed on the device", "key", key, "files", strings.Join(changed, ", "))
		}
		a.saveState("record configuration drift", func(s *State) {
			c := s.Config[key]
			c.Status, c.Message, c.UpdatedAt = status, msg, now.UTC()
			s.Config[key] = c
		})
	}
}

// unverified: files applied by an agent that didn't record their hashes
// (before drift checks). The agent checks them once against the content.
func unverified(c AppliedConfig) bool {
	return c.Status == api.ConfigApplied && len(c.Files) > 0 && len(c.FileHashes) == 0
}

// filesMatch reports whether the files on disk are exactly the item's,
// with their hashes; nothing is written or reloaded.
func (a *Agent) filesMatch(it api.ConfigItem) (map[string]string, bool) {
	if _, ok := a.cfg.ManagedConfig[it.Target]; !ok || it.Kind != api.ConfigFiles {
		return nil, false
	}
	hashes, names := map[string]string{}, []string{}
	for _, f := range it.Files {
		hashes[f.Name] = sha256Hex([]byte(f.Content))
		names = append(names, f.Name)
	}
	have, err := a.root().hashFiles(context.Background(), it.Target, names)
	if err != nil {
		return nil, false
	}
	for name, want := range hashes {
		if have[name].SHA256 != want {
			return nil, false
		}
	}
	return hashes, true
}

func (o *localOps) hashFiles(_ context.Context, target string, names []string) (map[string]managedHash, error) {
	mc, ok := o.cfg.ManagedConfig[target]
	if !ok {
		return nil, fmt.Errorf("no managed_config entry named %q on this device", target)
	}
	out := map[string]managedHash{}
	for _, name := range names {
		if !plainFileName(name) {
			return nil, fmt.Errorf("invalid file name %q", name)
		}
		b, err := os.ReadFile(filepath.Join(mc.Dir, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			out[name] = managedHash{Missing: true}
		case err != nil:
			out[name] = managedHash{Error: err.Error()}
		default:
			out[name] = managedHash{SHA256: sha256Hex(b)}
		}
	}
	return out, nil
}
