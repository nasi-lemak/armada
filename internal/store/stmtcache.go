package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// The SQLite driver parses a query's SQL every time it runs. Under load
// that was a fifth of the server's CPU, spent while holding the database's
// only connection, so it held up every other request. cachedDriver wraps
// the driver so a connection keeps the statements it prepared and runs
// them again: SQLite then only binds the new arguments.
//
// A statement is taken out of the cache while in use (until its rows are
// closed), so the same query can run twice at once (e.g. inside a
// transaction) on separate statements. A statement that failed is closed,
// not kept.
const cachedDriverName = "sqlite-cached"

// maxCachedStatements bounds a connection's cache; queries past it are
// prepared and closed each time, as before.
const maxCachedStatements = 512

var registerOnce sync.Once

func registerCachedDriver() {
	registerOnce.Do(func() {
		db, err := sql.Open("sqlite", "")
		if err != nil {
			panic(err)
		}
		base := db.Driver()
		db.Close()
		sql.Register(cachedDriverName, cachedDriver{base})
	})
}

type cachedDriver struct{ base driver.Driver }

func (d cachedDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &cachedConn{Conn: c, idle: map[string][]driver.Stmt{}}, nil
}

// cachedConn is a driver connection with a statement cache.
// database/sql uses a connection from one goroutine at a time; mu guards
// against a Rows closed from another.
type cachedConn struct {
	driver.Conn
	mu     sync.Mutex
	idle   map[string][]driver.Stmt
	n      int
	closed bool
}

var (
	_ driver.QueryerContext     = (*cachedConn)(nil)
	_ driver.ExecerContext      = (*cachedConn)(nil)
	_ driver.ConnBeginTx        = (*cachedConn)(nil)
	_ driver.ConnPrepareContext = (*cachedConn)(nil)
	_ driver.Pinger             = (*cachedConn)(nil)
	_ driver.SessionResetter    = (*cachedConn)(nil)
	_ driver.Validator          = (*cachedConn)(nil)
)

// take returns an idle statement for query, or prepares one.
func (c *cachedConn) take(ctx context.Context, query string) (driver.Stmt, error) {
	c.mu.Lock()
	if l := c.idle[query]; len(l) > 0 {
		s := l[len(l)-1]
		c.idle[query] = l[:len(l)-1]
		c.n--
		c.mu.Unlock()
		return s, nil
	}
	c.mu.Unlock()
	return c.PrepareContext(ctx, query)
}

// give puts a statement back once it is done with, or closes it.
func (c *cachedConn) give(query string, s driver.Stmt, failed bool) {
	c.mu.Lock()
	if failed || c.closed || c.n >= maxCachedStatements {
		c.mu.Unlock()
		s.Close()
		return
	}
	c.idle[query] = append(c.idle[query], s)
	c.n++
	c.mu.Unlock()
}

func (c *cachedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	s, err := c.take(ctx, query)
	if err != nil {
		return nil, err
	}
	r, err := s.(driver.StmtExecContext).ExecContext(ctx, args)
	c.give(query, s, err != nil)
	return r, err
}

func (c *cachedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	s, err := c.take(ctx, query)
	if err != nil {
		return nil, err
	}
	r, err := s.(driver.StmtQueryContext).QueryContext(ctx, args)
	if err != nil {
		c.give(query, s, true)
		return nil, err
	}
	return &cachedRows{Rows: r, done: func(failed bool) { c.give(query, s, failed) }}, nil
}

func (c *cachedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Prepare(query)
}

func (c *cachedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return nil, errors.New("sqlite driver lacks BeginTx")
}

func (c *cachedConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *cachedConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *cachedConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// Close finalizes the cached statements before the connection.
func (c *cachedConn) Close() error {
	c.mu.Lock()
	c.closed = true
	idle := c.idle
	c.idle, c.n = map[string][]driver.Stmt{}, 0
	c.mu.Unlock()
	for _, l := range idle {
		for _, s := range l {
			s.Close()
		}
	}
	return c.Conn.Close()
}

// cachedRows hands its statement back when closed.
type cachedRows struct {
	driver.Rows
	done   func(failed bool)
	failed bool
	once   sync.Once
}

func (r *cachedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil && err != io.EOF {
		r.failed = true
	}
	return err
}

func (r *cachedRows) Close() error {
	err := r.Rows.Close()
	r.once.Do(func() { r.done(r.failed || err != nil) })
	return err
}
