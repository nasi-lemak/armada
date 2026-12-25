package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// cacheState reads the connection's statement cache.
func cacheState(t *testing.T, db *sql.DB, query string) (forQuery, total int) {
	t.Helper()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Raw(func(dc any) error {
		c := dc.(*cachedConn)
		c.mu.Lock()
		defer c.mu.Unlock()
		forQuery, total = len(c.idle[query]), c.n
		return nil
	})
	return
}

func TestStatementCache(t *testing.T) {
	s := openTest(t)
	db, ctx := s.db.DB, context.Background() // the writer: the cache itself is under test
	if _, err := db.ExecContext(ctx, `CREATE TABLE t (k INTEGER PRIMARY KEY, v TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	const ins = `INSERT INTO t (k, v) VALUES (?, ?)`
	for i := range 50 {
		if _, err := db.ExecContext(ctx, ins, i, fmt.Sprint("v", i)); err != nil {
			t.Fatal(err)
		}
	}
	// Run 50 times, prepared once and kept.
	if n, _ := cacheState(t, db, ins); n != 1 {
		t.Errorf("%d cached statements for the insert, want 1", n)
	}

	// The arguments are the new ones each time.
	const sel = `SELECT v FROM t WHERE k = ?`
	for _, k := range []int{3, 7, 3, 49} {
		var v string
		if err := db.QueryRowContext(ctx, sel, k).Scan(&v); err != nil || v != fmt.Sprint("v", k) {
			t.Fatalf("k=%d: %q %v", k, v, err)
		}
	}
	// No row: still an answer, and the statement is still good after.
	if err := db.QueryRowContext(ctx, sel, 999).Scan(new(string)); err != sql.ErrNoRows {
		t.Fatalf("missing row: %v", err)
	}

	// A failed statement is closed, not kept, and the next run is fine.
	if _, err := db.ExecContext(ctx, ins, 1, "dup"); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := db.ExecContext(ctx, ins, 100, "v100"); err != nil {
		t.Fatalf("after a failure: %v", err)
	}

	// The same query while its rows are still open (in a transaction, on
	// the one connection): it gets its own statement.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	const all = `SELECT k FROM t WHERE k < ? ORDER BY k`
	rows, err := tx.QueryContext(ctx, all, 5)
	if err != nil {
		t.Fatal(err)
	}
	var outer, inner int
	for rows.Next() {
		var k int
		rows.Scan(&k)
		outer++
		in, err := tx.QueryContext(ctx, all, 3)
		if err != nil {
			t.Fatal(err)
		}
		for in.Next() {
			inner++
		}
		in.Close()
		if _, err := tx.ExecContext(ctx, `UPDATE t SET v = ? WHERE k = ?`, "changed", k); err != nil {
			t.Fatal(err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if outer != 5 || inner != 15 {
		t.Fatalf("nested: %d outer rows, %d inner", outer, inner)
	}
	var v string
	db.QueryRowContext(ctx, sel, 0).Scan(&v)
	if v != "v0" {
		t.Fatalf("rolled-back update visible: %q", v)
	}
	if n, _ := cacheState(t, db, all); n != 2 {
		t.Errorf("%d cached statements for the nested query, want 2", n)
	}

	// Rows abandoned early still hand their statement back, reset.
	rows, _ = db.QueryContext(ctx, all, 50)
	rows.Next()
	rows.Close()
	var k int
	if err := db.QueryRowContext(ctx, all, 50).Scan(&k); err != nil || k != 0 {
		t.Fatalf("after an abandoned read: %d %v", k, err)
	}

	// Bounded: many distinct queries don't grow the cache past its limit.
	for i := range maxCachedStatements + 50 {
		if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT %d`, i)).Scan(&k); err != nil || k != i {
			t.Fatalf("select %d: %d %v", i, k, err)
		}
	}
	if _, total := cacheState(t, db, ""); total > maxCachedStatements {
		t.Errorf("%d cached statements, limit %d", total, maxCachedStatements)
	}
}

// Close returns only once every connection is closed, also one still in
// use when it was called, so nothing touches the files afterwards.
func TestCloseWaitsForConnectionsInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "armada.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := st.db.Begin() // holds the only connection
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS close_test (x)"); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { st.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a connection was in use")
	case <-time.After(200 * time.Millisecond):
	}
	tx.Rollback()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close didn't return after the connection came back")
	}
	if n := st.db.Stats().OpenConnections + st.db.read.Stats().OpenConnections; n != 0 {
		t.Errorf("%d connections open after Close", n)
	}
	// The WAL files are gone: the last connection really closed.
	for _, f := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s left after Close", filepath.Base(f))
		}
	}
}

func TestIsRead(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT 1":                       true,
		"\n\t  select id FROM devices":   true,
		"SELECT\nid FROM devices":        true,
		"SELECTED":                       false,
		"INSERT INTO t SELECT * FROM u":  false,
		"PRAGMA integrity_check":         false,
		"WITH x AS (SELECT 1) SELECT 1":  false,
		"UPDATE t SET v = 1 RETURNING v": false,
		"":                               false,
	} {
		if got := isRead(q); got != want {
			t.Errorf("isRead(%q) = %v, want %v", q, got, want)
		}
	}
}

// Reads run on their own connections: they see every committed write, never
// an uncommitted one, and don't wait for the writer.
func TestReadPool(t *testing.T) {
	path := filepath.Join(t.TempDir(), "armada.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	db := st.db
	if _, err := db.ExecContext(ctx, `CREATE TABLE t (k INTEGER PRIMARY KEY, v INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO t VALUES (1, 0)`); err != nil {
		t.Fatal(err)
	}
	// A read straight after a write sees it, every time (the cached
	// statements on the read connections don't keep an old snapshot).
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				want := g*1000 + i
				if _, err := db.ExecContext(ctx, `INSERT INTO t VALUES (?, ?)`, want+10, want); err != nil {
					t.Error(err)
					return
				}
				var v int
				if err := db.QueryRowContext(ctx, `SELECT v FROM t WHERE k = ?`, want+10).Scan(&v); err != nil || v != want {
					t.Errorf("read after write: %d %v, want %d", v, err, want)
					return
				}
			}
		}()
	}
	wg.Wait()
	if n := db.read.Stats().OpenConnections; n == 0 || n > readConns {
		t.Errorf("%d read connections open, want 1..%d", n, readConns)
	}

	// A write transaction holds the writer: reads still answer, without
	// what it hasn't committed.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE t SET v = 42 WHERE k = 1`); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var v int
	err = db.QueryRowContext(rctx, `SELECT v FROM t WHERE k = 1`).Scan(&v)
	cancel()
	if err != nil || v != 0 {
		t.Fatalf("read during a write transaction: %d %v, want 0", v, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT v FROM t WHERE k = 1`).Scan(&v); err != nil || v != 42 {
		t.Fatalf("read after commit: %d %v, want 42", v, err)
	}

	var limit int64
	if err := db.QueryRowContext(ctx, `PRAGMA journal_size_limit`).Scan(&limit); err != nil || limit != 16<<20 {
		t.Errorf("journal_size_limit %d %v, want %d", limit, err, 16<<20)
	}

	// The read connections can't write.
	if _, err := db.read.ExecContext(ctx, `UPDATE t SET v = 7 WHERE k = 1`); err == nil {
		t.Fatal("a read connection wrote")
	}

	// Close waits for a read still in progress.
	rows, err := db.QueryContext(ctx, `SELECT k FROM t`)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { st.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a read was in progress")
	case <-time.After(200 * time.Millisecond):
	}
	rows.Close()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close didn't return after the read finished")
	}
	for _, f := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s left after Close", filepath.Base(f))
		}
	}
}
