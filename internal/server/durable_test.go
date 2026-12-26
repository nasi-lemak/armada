package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// A change is only reported done once it is on disk; reads and refusals
// don't wait for it.
func TestAnswersWaitForTheDisk(t *testing.T) {
	srv, ts := setup(t)
	flushes, broken := 0, error(nil)
	srv.flush = func() error { flushes++; return broken }
	var tok api.EnrollmentToken
	if code := call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &tok); code != 201 || flushes != 1 {
		t.Fatalf("status %d, %d flushes", code, flushes)
	}
	call(t, ts, admin, "GET", "/api/v1/devices", nil, nil)
	if code := call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "nobody"}, nil); code < 400 || flushes != 1 {
		t.Errorf("a read and a refused change flushed (%d, status %d)", flushes, code)
	}
	broken = errors.New("input/output error")
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/tokens", strings.NewReader(`{"max_uses":1}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 500 || !strings.Contains(string(b), "power cut") || strings.Contains(string(b), "et_") {
		t.Errorf("a change the disk didn't take: %d %s", resp.StatusCode, b)
	}
}

// An agent that is handed a new key moves to it: the server must not
// forget that key.
func TestRotatedKeyWaitsForTheDisk(t *testing.T) {
	srv, ts := setup(t)
	dev := joined(t, ts, "till-1")
	flushes, broken := 0, error(nil)
	srv.flush = func() error { flushes++; return broken }
	beat := func() (int, api.HeartbeatResponse) {
		var hb api.HeartbeatResponse
		code := call(t, ts, dev.DeviceKey, "POST", "/api/v1/agent/heartbeat", api.HeartbeatRequest{}, &hb)
		return code, hb
	}
	if code, _ := beat(); code != 200 || flushes != 0 {
		t.Fatalf("a plain check-in: status %d, %d flushes", code, flushes)
	}
	if code := call(t, ts, admin, "POST", "/api/v1/devices/"+dev.DeviceID+"/rotate-key", nil, nil); code >= 300 {
		t.Fatalf("rotate: %d", code)
	}
	flushes, broken = 0, errors.New("input/output error")
	if code, hb := beat(); code != 500 || hb.NewDeviceKey != "" {
		t.Errorf("handed out a key the disk didn't take: %d %q", code, hb.NewDeviceKey)
	}
	broken = nil
	if code, hb := beat(); code != 200 || hb.NewDeviceKey == "" || flushes != 2 {
		t.Errorf("status %d, key %q, %d flushes", code, hb.NewDeviceKey, flushes)
	}
}

func joined(t *testing.T, ts *httptest.Server, name string) (dev api.EnrollResponse) {
	t.Helper()
	var tok api.EnrollmentToken
	call(t, ts, admin, "POST", "/api/v1/tokens", api.CreateTokenRequest{}, &tok)
	call(t, ts, "", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tok.Token, Name: name, Info: api.DeviceInfo{OS: "linux"}}, &dev)
	if dev.DeviceKey == "" {
		t.Fatal("not enrolled")
	}
	return dev
}

func dirConfig(dir string) Config {
	cfg := DefaultConfig()
	cfg.DataDir, cfg.AdminTokens = dir, []string{admin}
	return cfg
}

// A key file that is gone is never quietly replaced once there is data
// that depends on it.
func TestMissingServerKeyIsRefused(t *testing.T) {
	for _, key := range []string{"signing.key", "license.key", "secrets.key"} {
		dir := t.TempDir()
		s, err := New(dirConfig(dir))
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		moved := filepath.Join(t.TempDir(), key)
		if err := os.Rename(filepath.Join(dir, key), moved); err != nil {
			t.Fatal(err)
		}
		if s, err := New(dirConfig(dir)); err == nil {
			s.Close()
			t.Errorf("started without its %s", key)
		} else if !strings.Contains(err.Error(), key+" is missing") {
			t.Errorf("%s: %v", key, err)
		}
		if _, err := os.Stat(filepath.Join(dir, key)); err == nil {
			t.Errorf("made a new %s", key)
		}
		os.Rename(moved, filepath.Join(dir, key))
		if s, err = New(dirConfig(dir)); err != nil {
			t.Errorf("with %s back: %v", key, err)
		} else {
			s.Close()
		}
	}
}

// What a killed server was in the middle of is cleaned up, and nothing else.
func TestLeftoversAreRemoved(t *testing.T) {
	dir, backups := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(dir, "artifacts"), 0o700)
	gone := []string{"artifacts/upload-123", "artifacts/rel_1.chunks.json.tmp", "backup-9.db", "backup-9.db-journal", ".backup-7.tmp", ".signing.key-5.tmp"}
	kept := []string{"artifacts/rel_1", "artifacts/rel_1.chunks.json", "armada.db.before-v9-20260101T000000Z", "notes.tmp"}
	for _, f := range append(append([]string{}, gone...), kept...) {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(backups, ".backup-1.tmp"), nil, 0o600)
	os.WriteFile(filepath.Join(backups, "armada-backup-20260101-000000.tar.gz"), nil, 0o600)
	cfg := dirConfig(dir)
	cfg.Backup.Dir = backups
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, f := range gone {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s is still there", f)
		}
	}
	for _, f := range kept {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if fs, _ := os.ReadDir(backups); len(fs) != 1 || strings.HasPrefix(fs[0].Name(), ".") {
		t.Errorf("backup folder: %v", fs)
	}
}

// stopReader ends the process's part of a restore in the middle: the
// caller never gets to clean up.
type stopReader struct {
	r    io.Reader
	left int
}

func (s *stopReader) Read(b []byte) (int, error) {
	if s.left <= 0 {
		panic("power cut")
	}
	n, err := s.r.Read(b[:min(len(b), s.left)])
	s.left -= n
	return n, err
}

// A restore cut short leaves a folder no server starts on, and the same
// command again finishes the job.
func TestRestoreInterrupted(t *testing.T) {
	_, ts := setup(t)
	joined(t, ts, "till-1")
	req := httptest.NewRequest("GET", ts.URL+"/api/v1/backup", nil)
	req.RequestURI = ""
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	archive, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, part := range []int{0, 10, 50, 99} {
		dir := filepath.Join(t.TempDir(), "data")
		func() {
			defer func() { recover() }()
			RestoreBackup(&stopReader{bytes.NewReader(archive), len(archive) * part / 100}, dir)
			t.Errorf("%d%%: not interrupted", part)
		}()
		if s, err := New(dirConfig(dir)); err == nil {
			s.Close()
			t.Fatalf("%d%%: a server started on a partial restore", part)
		} else if !strings.Contains(err.Error(), "run the restore again") {
			t.Errorf("%d%%: %v", part, err)
		}
		if _, err := RestoreBackup(bytes.NewReader(archive), dir); err != nil {
			t.Fatalf("%d%%: again: %v", part, err)
		}
		s, err := New(dirConfig(dir))
		if err != nil {
			t.Fatalf("%d%%: %v", part, err)
		}
		s.Close()
	}
}

// Two servers never run on one data directory.
func TestSecondServerIsRefused(t *testing.T) {
	defer func(d time.Duration) { dirLockWait = d }(dirLockWait)
	dirLockWait = 200 * time.Millisecond
	dir := t.TempDir()
	s, err := New(dirConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	if s2, err := New(dirConfig(dir)); err == nil {
		s2.Close()
		t.Error("a second server started")
	} else if !strings.Contains(err.Error(), "another armada-server is running") {
		t.Error(err)
	}
	// One that is about to end is waited for.
	dirLockWait = 5 * time.Second
	time.AfterFunc(300*time.Millisecond, func() { s.Close() })
	s, err = New(dirConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	// A start that fails doesn't keep the lock.
	bad := dirConfig(dir)
	bad.Profile = "nonsense"
	if _, err := New(bad); err == nil {
		t.Fatal("started with a bad profile")
	}
	dirLockWait = 200 * time.Millisecond
	if s, err = New(dirConfig(dir)); err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// Another program (a backup tool, sqlite3) holds the database locked for
// longer than the server waits: the request is refused with the reason,
// and works again once the lock is gone. Nothing is half done.
func TestDatabaseLockedByAnother(t *testing.T) {
	dir := t.TempDir()
	s, ts := bulkServer(t, dir)
	if _, err := s.store.DB().Exec(`PRAGMA busy_timeout=100`); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "armada.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err := other.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	var e api.ErrorResponse
	body := `{"name":"g","labels":{"a":"b"}}`
	post := func() int {
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/groups", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		e = api.ErrorResponse{}
		json.NewDecoder(resp.Body).Decode(&e)
		return resp.StatusCode
	}
	if code := post(); code != http.StatusInsufficientStorage || !strings.Contains(e.Error, "locked") {
		t.Errorf("while locked: %d %q", code, e.Error)
	}
	if _, err := other.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if code := post(); code != 201 {
		t.Errorf("afterwards: %d %q", code, e.Error)
	}
	var gs []api.DeviceGroup
	if call(t, ts, admin, "GET", "/api/v1/groups", nil, &gs); len(gs) != 1 {
		t.Errorf("%d groups", len(gs))
	}
}
