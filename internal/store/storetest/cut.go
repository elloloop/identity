package storetest

import (
	"context"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Fate is what becomes of a statement.
type Fate int

const (
	// Answered is a statement that runs as ever.
	Answered Fate = iota
	// Lost is one that never arrives: the connection breaks before it is sent.
	Lost
	// Unanswered is one that runs, and the connection breaks before its answer comes back, so nobody knows. It is for a
	// statement without values, such as "commit".
	Unanswered
)

// Cut breaks the connection to the database at a statement a test chooses, as a network or a server that goes away does.
// Every statement of the pool that has it passes by, also "begin", "commit", "rollback", those that open and end a
// savepoint, and the one that holds a connection to its project.
//
//	cut := &storetest.Cut{}
//	db, ctx := storetest.New(t, cut.Into)
//	cut.When(func(sql string) storetest.Fate { … })
type Cut struct {
	mu     sync.Mutex
	choose func(sql string) Fate
}

var _ pgx.QueryTracer = (*Cut)(nil)

// Into gives c to the pool that is made of config.
func (c *Cut) Into(config *pgxpool.Config) { config.ConnConfig.Tracer = c }

// When has choose decide about each statement from now on. It is called for one at a time. With nil all run.
func (c *Cut) When(choose func(sql string) Fate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.choose = choose
}

func (c *Cut) fate(sql string) Fate {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.choose == nil {
		return Answered
	}
	return c.choose(sql)
}

// TraceQueryStart is called by the driver before it sends a statement.
func (c *Cut) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	fate := c.fate(data.SQL)
	if fate == Answered {
		return ctx
	}
	if fate == Unanswered {
		// Its error is the one the test then sees as well, on a connection that is gone.
		_, _ = conn.PgConn().Exec(ctx, data.SQL).ReadAll()
	}
	_ = conn.PgConn().Conn().Close()
	return ctx
}

// TraceQueryEnd is called by the driver after a statement.
func (c *Cut) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
