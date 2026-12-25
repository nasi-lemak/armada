package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// authAs checks that keyHash authenticates as device want ("" for refused).
func authAs(t *testing.T, s *Store, keyHash, want, step string) {
	t.Helper()
	d, err := s.GetDeviceByKeyHash(context.Background(), keyHash)
	switch {
	case want == "" && !errors.Is(err, ErrNotFound):
		t.Fatalf("%s: key %s: got device %v, err %v; want refused", step, keyHash, d, err)
	case want != "" && err != nil:
		t.Fatalf("%s: key %s refused: %v; want %s", step, keyHash, err, want)
	case want != "" && d.ID != want:
		t.Fatalf("%s: key %s is device %s, want %s", step, keyHash, d.ID, want)
	}
}

// indexed reports what the key index holds for keyHash, without the database.
func indexed(s *Store, keyHash string) (string, bool) {
	s.keys.mu.RLock()
	defer s.keys.mu.RUnlock()
	id, ok := s.keys.byHash[keyHash]
	return id, ok
}

func rotate(t *testing.T, s *Store, id, newKey string) {
	t.Helper()
	ctx := context.Background()
	if err := s.RequestKeyRotation(ctx, id, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.IssueRotatedKey(ctx, id, newKey, time.Now()); err != nil || !ok {
		t.Fatalf("issue rotated key: %v %v", ok, err)
	}
}

func TestKeyIndexFollowsKeyChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "armada.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	enrollTest(t, s, "a", "A")
	enrollTest(t, s, "b", "B")

	authAs(t, s, "key-a", "a", "first lookup")
	if id, ok := indexed(s, "key-b"); !ok || id != "b" {
		t.Fatalf("the first lookup should load every key; key-b is %q %v", id, ok)
	}
	authAs(t, s, "nobody", "", "unknown key")

	// Enrolled after the index was loaded: found in the database, then kept.
	enrollTest(t, s, "c", "C")
	authAs(t, s, "key-c", "c", "enrolled after load")
	if id, ok := indexed(s, "key-c"); !ok || id != "c" {
		t.Fatalf("key-c should be indexed once found; got %q %v", id, ok)
	}

	// Rotation: the issued key does nothing until the device uses it; then
	// it is the only key.
	rotate(t, s, "a", "new-a")
	authAs(t, s, "key-a", "a", "rotation issued")
	authAs(t, s, "new-a", "", "issued key before completion")
	if d, err := s.CompleteKeyRotation(ctx, "new-a", time.Now()); err != nil || d.ID != "a" {
		t.Fatalf("complete rotation: %v %v", d, err)
	}
	if _, ok := indexed(s, "key-a"); ok {
		t.Fatal("the rotated-out key is still indexed")
	}
	if id, ok := indexed(s, "new-a"); !ok || id != "a" {
		t.Fatalf("the new key should be indexed at once; got %q %v", id, ok)
	}
	authAs(t, s, "key-a", "", "old key after rotation")
	authAs(t, s, "new-a", "a", "new key after rotation")
	if _, err := s.CompleteKeyRotation(ctx, "new-a", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("completing twice: %v", err)
	}
	authAs(t, s, "new-a", "a", "after a repeated completion")

	// Retirement destroys the key.
	b, err := s.GetDevice(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	b.Lifecycle = api.LifecycleRetired
	if err := s.SetDeviceLifecycle(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, ok := indexed(s, "key-b"); ok {
		t.Fatal("a retired device's key is still indexed")
	}
	authAs(t, s, "key-b", "", "retired")

	// A rotation issued to a device that is then retired can't revive it.
	rotate(t, s, "c", "new-c")
	c, err := s.GetDevice(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	c.Lifecycle = api.LifecycleRetired
	if err := s.SetDeviceLifecycle(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteKeyRotation(ctx, "new-c", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("completing a retired device's rotation: %v", err)
	}
	authAs(t, s, "new-c", "", "retired device's issued key")
	authAs(t, s, "key-c", "", "retired device's old key")

	// Deletion.
	if err := s.DeleteDevice(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	authAs(t, s, "new-a", "", "deleted")
	if _, ok := indexed(s, "new-a"); ok {
		t.Fatal("a deleted device's key is still indexed")
	}
	if err := s.DeleteDevice(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}

	// A store opened afresh (the index starts empty) agrees.
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for _, k := range []string{"key-a", "new-a", "key-b", "key-c", "new-c"} {
		authAs(t, s2, k, "", "reopened")
	}
}

// A failed write leaves the index not knowing what changed, so it is dropped
// and read again; a write that found nothing to change keeps it.
func TestKeyIndexDroppedOnFailedWrite(t *testing.T) {
	s := openTest(t)
	enrollTest(t, s, "a", "A")
	authAs(t, s, "key-a", "a", "load")
	if err := s.changeKeys(func() ([]string, string, error) { return nil, "", ErrNotFound }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, ok := indexed(s, "key-a"); !ok {
		t.Fatal("a write that changed nothing dropped the index")
	}
	boom := errors.New("disk on fire")
	if err := s.changeKeys(func() ([]string, string, error) { return []string{"a"}, "", boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if s.keys.byHash != nil {
		t.Fatal("a failed write kept the index")
	}
	authAs(t, s, "key-a", "a", "reload after a failed write")
}

// Lookups racing with key changes: once a change has returned, no lookup
// that starts afterwards may accept the removed key, whether it was loaded
// with the index or added to it by a lookup that found it in the database.
func TestKeyIndexRacingLookups(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	const n = 12
	for i := 0; i < n; i++ {
		enrollTest(t, s, fmt.Sprintf("d%d", i), fmt.Sprintf("D%d", i))
	}
	authAs(t, s, "key-d0", "d0", "load")
	// Enrolled after the load: only lookups add them.
	for i := n; i < 2*n; i++ {
		enrollTest(t, s, fmt.Sprintf("d%d", i), fmt.Sprintf("D%d", i))
	}

	var removed sync.Map // key hash → true once its change returned
	var stop atomic.Bool
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; !stop.Load(); i++ {
				k := fmt.Sprintf("key-d%d", (i*7+g)%(2*n))
				_, gone := removed.Load(k)
				d, err := s.GetDeviceByKeyHash(ctx, k)
				if gone && err == nil {
					errs <- fmt.Errorf("removed key %s accepted as %s", k, d.ID)
					return
				}
				if err != nil && !errors.Is(err, ErrNotFound) {
					errs <- err
					return
				}
			}
		}(g)
	}
	for i := 0; i < 2*n; i++ {
		id, k := fmt.Sprintf("d%d", i), fmt.Sprintf("key-d%d", i)
		switch i % 3 {
		case 0:
			rotate(t, s, id, "new-"+id)
			if _, err := s.CompleteKeyRotation(ctx, "new-"+id, time.Now()); err != nil {
				t.Fatal(err)
			}
		case 1:
			d, err := s.GetDevice(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			d.Lifecycle = api.LifecycleRetired
			if err := s.SetDeviceLifecycle(ctx, d); err != nil {
				t.Fatal(err)
			}
		case 2:
			if err := s.DeleteDevice(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		removed.Store(k, true)
		time.Sleep(2 * time.Millisecond)
	}
	stop.Store(true)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for i := 0; i < 2*n; i++ {
		authAs(t, s, fmt.Sprintf("key-d%d", i), "", "after the race")
		if i%3 == 0 {
			authAs(t, s, fmt.Sprintf("new-d%d", i), fmt.Sprintf("d%d", i), "rotated")
		}
	}
}

// A key change that lands between a lookup reading the database and it
// keeping what it read: what was read is stale, and must not be kept.
func TestKeyIndexDiscardsStaleReads(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { testKeyRead = nil })
	once := func(f func()) func() {
		done := false
		return func() {
			if !done {
				done = true
				f()
			}
		}
	}

	// Loading the whole index while a key is rotated.
	s := openTest(t)
	enrollTest(t, s, "a", "A")
	enrollTest(t, s, "b", "B")
	rotate(t, s, "a", "new-a")
	testKeyRead = once(func() {
		if _, err := s.CompleteKeyRotation(ctx, "new-a", time.Now()); err != nil {
			t.Error(err)
		}
	})
	authAs(t, s, "key-b", "b", "load racing a rotation")
	testKeyRead = nil
	authAs(t, s, "key-a", "", "rotated out during the load")
	authAs(t, s, "new-a", "a", "rotated in during the load")

	// A lookup that finds a key in the database while it is rotated out.
	enrollTest(t, s, "c", "C") // after the load: found by lookup
	rotate(t, s, "c", "new-c")
	testKeyRead = once(func() {
		if _, err := s.CompleteKeyRotation(ctx, "new-c", time.Now()); err != nil {
			t.Error(err)
		}
	})
	authAs(t, s, "key-c", "c", "found as it is rotated out") // valid when read
	testKeyRead = nil
	if _, ok := indexed(s, "key-c"); ok {
		t.Fatal("a key read before it was rotated out was kept")
	}
	authAs(t, s, "key-c", "", "rotated out during a lookup")

	// And while the device is deleted.
	enrollTest(t, s, "d", "D")
	testKeyRead = once(func() {
		if err := s.DeleteDevice(ctx, "d"); err != nil {
			t.Error(err)
		}
	})
	authAs(t, s, "key-d", "", "deleted during a lookup") // the device is gone when fetched
	testKeyRead = nil
	if _, ok := indexed(s, "key-d"); ok {
		t.Fatal("a key read before its device was deleted was kept")
	}
}
