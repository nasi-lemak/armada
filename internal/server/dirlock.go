package server

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// Two servers on one data directory would both run rollouts, send every
// alert twice and hand out actions twice. The system releases the lock when
// the process ends, however it ends.

// dirLockWait lets a server that is still shutting down finish first.
var dirLockWait = 5 * time.Second

// errLocked: another process holds the lock.
var errLocked = errors.New("locked")

type dirLock struct{ f *os.File }

func lockDataDir(dir string, log *slog.Logger) (*dirLock, error) {
	path := filepath.Join(dir, "server.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(dirLockWait); ; time.Sleep(100 * time.Millisecond) {
		switch err := tryLock(f); {
		case err == nil:
			return &dirLock{f}, nil
		case !errors.Is(err, errLocked):
			// A file system without locks: say so, and go on as before.
			log.Warn("can't lock the data directory; make sure only one server uses it", "file", path, "err", err)
			return &dirLock{f}, nil
		case time.Now().After(end):
			f.Close()
			return nil, fmt.Errorf("another armada-server is running on %s: stop it first (two on one data directory would run every rollout, action and alert twice)", dir)
		}
	}
}

func (l *dirLock) release() {
	if l != nil && l.f != nil {
		l.f.Close() // which releases the lock
		l.f = nil
	}
}
