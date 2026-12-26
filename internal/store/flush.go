package store

import (
	"errors"
	"os"
	"sync"
)

// The database commits to its write-ahead log without waiting for the disk
// (synchronous=NORMAL): waiting on every check-in of a large fleet would
// cost far more than a lost check-in, which the next one replaces. A power
// cut can therefore undo the last commits, though never damage the
// database. Flush is for what mustn't be undone once someone has been told
// it is done: a device's new identity or key, an operator's order to stop.

// flusher shares one disk flush among everybody waiting for one.
type flusher struct {
	path string // the write-ahead log; "" for an in-memory database

	mu   sync.Mutex
	cur  *flushRun // running
	next *flushRun // starts when cur is done; joined until then
}

type flushRun struct {
	done chan struct{}
	err  error
}

// testFlushHook, set by tests, runs before each flush.
var testFlushHook func() error

// Flush returns once every commit made before it was called survives a
// power cut.
func (s *Store) Flush() error { return s.flush.do() }

func (f *flusher) do() error {
	if f.path == "" {
		return nil
	}
	f.mu.Lock()
	if f.cur != nil {
		// The one running may have started before our commit: take the next.
		r := f.next
		if r == nil {
			r = &flushRun{done: make(chan struct{})}
			f.next = r
		}
		f.mu.Unlock()
		<-r.done
		return r.err
	}
	r := &flushRun{done: make(chan struct{})}
	f.cur = r
	f.mu.Unlock()
	f.run(r)
	return r.err
}

// run does r, and hands any waiting run to a goroutine of its own.
func (f *flusher) run(r *flushRun) {
	r.err = syncFile(f.path)
	f.mu.Lock()
	f.cur, f.next = f.next, nil
	next := f.cur
	f.mu.Unlock()
	close(r.done)
	if next != nil {
		go f.run(next)
	}
}

// syncFile flushes a file by way of a handle of its own. SQLite takes its
// locks on other files, so closing this handle releases none of them.
func syncFile(path string) error {
	if testFlushHook != nil {
		if err := testFlushHook(); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil // no log yet: nothing was committed since the last checkpoint
	} else if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
