package store

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Whoever asks for a flush gets one that began after they asked, and a
// crowd shares them.
func TestFlushIsShared(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var begun atomic.Int64
	testFlushHook = func() error { begun.Add(1); time.Sleep(5 * time.Millisecond); return nil }
	defer func() { testFlushHook = nil }()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				before := begun.Load()
				if err := st.Flush(); err != nil {
					t.Error(err)
				}
				if begun.Load() == before {
					t.Error("returned without a flush that began after it was asked for")
				}
			}
		}()
	}
	wg.Wait()
	if n := begun.Load(); n > 60 {
		t.Errorf("%d flushes for 500 requests in 10 rounds", n)
	}
	testFlushHook = func() error { return errors.New("input/output error") }
	if err := st.Flush(); err == nil {
		t.Error("a failed flush reads as done")
	}
}

func BenchmarkFlush(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "a.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	for b.Loop() {
		if err := st.SetMeta(b.Context(), "k", "v"); err != nil {
			b.Fatal(err)
		}
		if err := st.Flush(); err != nil {
			b.Fatal(err)
		}
	}
}
