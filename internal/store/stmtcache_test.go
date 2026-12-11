package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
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
	db, ctx := s.db, context.Background()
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
