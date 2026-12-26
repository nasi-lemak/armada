package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// Another program writing to the same database makes a change wait its turn.
// A transaction that looks something up before it writes used to fail at once
// ("database is locked") if the other one wrote in between.
func TestTwoWritersTakeTurns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	const writers, each = 2, 150
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	enrollTest(t, first, "d", "a device")
	errs := make(chan error, writers)
	for w := range writers {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		go func() {
			v := 1.0
			for i := range each {
				at := time.Unix(int64(i*writers+w), 0)
				if err := st.AddSamples(context.Background(), []Sample{{DeviceID: "d", Name: "disk", Kind: "k", At: at, Value: &v, Status: api.HealthOK}}); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}()
	}
	for range writers {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		return
	}
	var n int
	if err := first.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM samples`).Scan(&n); err != nil || n != writers*each {
		t.Errorf("%d of %d readings kept (%v)", n, writers*each, err)
	}
}
