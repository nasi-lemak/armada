package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// PendingSelfUpdate survives the restart into a new agent binary so the new
// process can confirm the update (or the old one can report that it failed).
type PendingSelfUpdate struct {
	DeploymentID string    `json:"deployment_id"`
	ReleaseID    string    `json:"release_id"`
	Version      string    `json:"version"`
	FromVersion  string    `json:"from_version"`
	BackupPath   string    `json:"backup_path,omitempty"` // without a supervisor
	Slot         string    `json:"slot,omitempty"`        // with one
	Starts       int       `json:"starts"`
	StartedAt    time.Time `json:"started_at"`
}

// PendingRebootUpdate is a package update waiting for the reboot that activates it.
type PendingRebootUpdate struct {
	DeploymentID     string    `json:"deployment_id"`
	ReleaseID        string    `json:"release_id"`
	Package          string    `json:"package"`
	Version          string    `json:"version"`
	PreviousVersion  string    `json:"previous_version"`
	Artifact         string    `json:"artifact"`
	PreviousArtifact string    `json:"previous_artifact"`
	At               time.Time `json:"at"`
}

// InstalledPackage records what the agent last installed for a package.
type InstalledPackage struct {
	Version          string `json:"version"`
	Artifact         string `json:"artifact,omitempty"`
	PreviousVersion  string `json:"previous_version,omitempty"`
	PreviousArtifact string `json:"previous_artifact,omitempty"`
}

// stateSchema is the version of State this agent writes. Older agents
// (after a rollback) keep fields they don't know (see stateFile.extra).
const stateSchema = 1

// State is persisted to <state_dir>/state.json.
type State struct {
	Schema           int                         `json:"schema"`
	DeviceID         string                      `json:"device_id"`
	DeviceKey        string                      `json:"device_key"`
	SigningPublicKey string                      `json:"signing_public_key"`
	Installed        map[string]InstalledPackage `json:"installed"`
	SelfUpdate       *PendingSelfUpdate          `json:"self_update,omitempty"`
	PendingReboot    *PendingRebootUpdate        `json:"pending_reboot,omitempty"`
	// Outbox holds update reports that could not be delivered yet.
	Outbox []api.UpdateReport `json:"outbox,omitempty"`
	// Config is the configuration applied from server profiles, by key.
	Config map[string]AppliedConfig `json:"config,omitempty"`
	// Epoch goes up each time the agent starts checking in; with a counter
	// it numbers heartbeats so the server can tell when two copies of this
	// state check in (api.CheckInNumber).
	Epoch int64 `json:"epoch,omitempty"`
	// EnrollAttempt names an enrollment under way (api.EnrollRequest).
	EnrollAttempt string `json:"enroll_attempt,omitempty"`
}

// AppliedConfig records one applied (or failed) configuration key.
type AppliedConfig struct {
	Hash      string    `json:"hash"`
	Status    string    `json:"status"`
	Message   string    `json:"message,omitempty"`
	ProfileID string    `json:"profile_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	// Files are the names written into the target directory, so files a
	// profile no longer has can be removed.
	Files []string `json:"files,omitempty"`
	// FileHashes are the SHA-256 of each file as written, to notice files
	// changed on the device afterwards (drift).
	FileHashes map[string]string `json:"file_hashes,omitempty"`
	// Agent holds the settings override in force (kind "agent").
	Agent *api.AgentSettings `json:"agent,omitempty"`
}

// stateFile is the agent's durable state. Updates are transactional: the
// change is made to a copy, written durably (file fsync, atomic rename,
// directory fsync), and only then becomes the state everyone sees. A failed
// write leaves memory as it was and returns the error.
//
// Beside state.json, state.json.bak holds a copy of the last good state; a
// corrupt primary falls back to it. A missing primary is a fresh start
// (removing state.json is how an operator makes a device enroll again). If both are unusable the
// agent starts fresh, keeping the damaged files as state.json.corrupt-* for
// diagnosis, and salvages the device identity from them if it can (so it
// doesn't have to enroll again).
type stateFile struct {
	mu   sync.Mutex
	path string
	s    State
	// extra holds top-level fields written by a newer agent, kept as they
	// are so a rolled-back agent doesn't erase them.
	extra map[string]json.RawMessage
	log   *slog.Logger
	// writeFile is the durable write (tests inject failures).
	writeFile func(path string, b []byte) error
}

func loadState(dir string, log *slog.Logger) (*stateFile, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	sf := &stateFile{path: filepath.Join(dir, "state.json"), log: log, writeFile: writeFileDurable}
	primary, perr := sf.read(sf.path)
	switch {
	case perr == nil:
		sf.s, sf.extra = primary.s, primary.extra
		return sf.finishLoad()
	case errors.Is(perr, os.ErrNotExist):
		// First start, or removed on purpose to enroll again: the backup
		// is not used (it is replaced by the first save).
		return sf.finishLoad()
	case !errors.As(perr, new(*corruptError)):
		return nil, perr // unreadable (permissions, I/O): don't guess
	}
	bak, berr := sf.read(sf.path + ".bak")
	switch {
	case berr == nil:
		log.Error("state.json is corrupt; restored from state.json.bak", "err", perr, "kept", sf.quarantine(sf.path))
		sf.s, sf.extra = bak.s, bak.extra
		if err := sf.saveLocked(sf.s); err != nil {
			return nil, fmt.Errorf("restore state from backup: %w", err)
		}
		return sf.finishLoad()
	case !errors.Is(berr, os.ErrNotExist) && !errors.As(berr, new(*corruptError)):
		return nil, berr
	}
	// Neither is usable. Keep them, salvage the identity, start over.
	var salvaged State
	for _, p := range []string{sf.path, sf.path + ".bak"} {
		if b, err := os.ReadFile(p); err == nil {
			salvage(b, &salvaged)
		}
	}
	kept := []string{sf.quarantine(sf.path), sf.quarantine(sf.path + ".bak")}
	sf.s = State{DeviceID: salvaged.DeviceID, DeviceKey: salvaged.DeviceKey, SigningPublicKey: salvaged.SigningPublicKey}
	log.Error("agent state is corrupt and its backup unusable; starting with a fresh state",
		"kept", kept, "identity_recovered", sf.s.DeviceKey != "")
	if err := sf.saveLocked(sf.s); err != nil {
		return nil, fmt.Errorf("write fresh state: %w", err)
	}
	return sf.finishLoad()
}

func (sf *stateFile) finishLoad() (*stateFile, error) {
	if sf.s.Installed == nil {
		sf.s.Installed = map[string]InstalledPackage{}
	}
	if sf.s.Schema > stateSchema {
		sf.log.Warn("state was written by a newer agent; keeping the fields this version doesn't know", "schema", sf.s.Schema, "known", stateSchema)
	}
	return sf, nil
}

type corruptError struct{ err error }

func (e *corruptError) Error() string { return "corrupt: " + e.err.Error() }
func (e *corruptError) Unwrap() error { return e.err }

type loaded struct {
	s     State
	extra map[string]json.RawMessage
}

// read parses a state file. Syntax errors, empty files and files that are
// not a JSON object are corruptError.
func (sf *stateFile) read(path string) (loaded, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return loaded{}, err
	}
	var l loaded
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		if err == nil {
			err = errors.New("not a JSON object")
		}
		return loaded{}, &corruptError{err}
	}
	if err := json.Unmarshal(b, &l.s); err != nil {
		return loaded{}, &corruptError{err}
	}
	for _, k := range knownStateFields {
		delete(raw, k)
	}
	if len(raw) > 0 {
		l.extra = raw
	}
	return l, nil
}

// knownStateFields are State's JSON names, read from its struct tags (so
// a new field, empty or not, is never mistaken for one from a newer agent).
var knownStateFields = func() []string {
	t := reflect.TypeFor[State]()
	out := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			out = append(out, name)
		}
	}
	return out
}()

// quarantine renames a damaged state file aside, returning its new name.
func (sf *stateFile) quarantine(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	to := fmt.Sprintf("%s.corrupt-%s", path, time.Now().UTC().Format("20060102T150405Z"))
	if err := disk.Rename(path, to); err != nil {
		sf.log.Warn("could not keep the damaged state file", "file", path, "err", err)
		return ""
	}
	return to
}

var salvageRe = regexp.MustCompile(`"(device_id|device_key|signing_public_key)"\s*:\s*"([^"\\]*)"`)

// salvage recovers the device identity from a damaged state file.
func salvage(b []byte, s *State) {
	for _, m := range salvageRe.FindAllSubmatch(b, -1) {
		v := string(m[2])
		switch string(m[1]) {
		case "device_id":
			if s.DeviceID == "" {
				s.DeviceID = v
			}
		case "device_key":
			if s.DeviceKey == "" {
				s.DeviceKey = v
			}
		case "signing_public_key":
			if s.SigningPublicKey == "" {
				s.SigningPublicKey = v
			}
		}
	}
}

// update applies fn to a copy of the state and commits it durably. If the
// write fails, the state is unchanged and the error is returned: fn must
// not have side effects outside the State it is given (do those after
// update returns nil).
func (sf *stateFile) update(fn func(*State)) error {
	sf.mu.Lock()
	defer sf.mu.Unlock()
	next := cloneState(sf.s)
	fn(&next)
	if err := sf.saveLocked(next); err != nil {
		return err
	}
	sf.s = next
	return nil
}

func (sf *stateFile) get() State {
	sf.mu.Lock()
	defer sf.mu.Unlock()
	return cloneState(sf.s)
}

// cloneState deep-copies a State (through JSON: every field is persisted,
// so a field missed here would be missed on disk too).
func cloneState(s State) State {
	b, err := json.Marshal(s)
	if err != nil {
		panic("agent state does not marshal: " + err.Error())
	}
	var c State
	if err := json.Unmarshal(b, &c); err != nil {
		panic("agent state does not unmarshal: " + err.Error())
	}
	if c.Installed == nil {
		c.Installed = map[string]InstalledPackage{}
	}
	return c
}

func (sf *stateFile) saveLocked(s State) error {
	s.Schema = max(s.Schema, stateSchema)
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(sf.extra) > 0 {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		for k, v := range sf.extra {
			m[k] = v
		}
		if b, err = json.Marshal(m); err != nil {
			return err
		}
	}
	var out bytes.Buffer
	json.Indent(&out, b, "", "  ")
	if err := sf.writeFile(sf.path, out.Bytes()); err != nil {
		return fmt.Errorf("save agent state: %w", err)
	}
	// The known-good copy. Best effort: the primary is already durable.
	if err := sf.writeFile(sf.path+".bak", out.Bytes()); err != nil {
		sf.log.Warn("could not refresh state.json.bak", "err", err)
	}
	return nil
}

// writeFileDurable replaces path with b so that after a crash it holds
// either the old or the new content: write a temporary file, fsync it,
// rename it over path, fsync the directory.
func writeFileDurable(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := disk.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// flushFile has a file that is already written on disk. It is opened for
// writing because Windows only flushes such a handle.
func flushFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrPermission) {
		f, err = os.Open(path) // a read-only file; Unix flushes it all the same
	}
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir makes a rename in dir durable. Windows has no directory fsync
// (NTFS journals the rename); there it is a no-op.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) {
		return err // some filesystems can't sync a directory; the rename stands
	}
	return nil
}
