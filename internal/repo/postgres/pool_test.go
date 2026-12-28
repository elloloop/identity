package postgres

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewLetsTheHostChangeThePool(t *testing.T) {
	t.Parallel()

	t.Run("everything else is set when it is called", func(t *testing.T) {
		t.Parallel()
		nobody := errors.New("nobody answers here")
		var most int32
		var lives, idles, connects time.Duration
		var held bool
		_, err := New(t.Context(), Config{
			DSN: "postgres://nobody@127.0.0.1/none?sslmode=disable", ProjectID: "acme", MaxConns: 7, ConnTimeout: 3 * time.Second,
			DatabasePool: func(c *pgxpool.Config) {
				most, held = c.MaxConns, c.PrepareConn != nil
				lives, idles, connects = c.MaxConnLifetime, c.MaxConnIdleTime, c.ConnConfig.ConnectTimeout
				c.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) { return nil, nobody }
			},
		})
		require.ErrorIs(t, err, nobody, "the pool is not open yet")
		assert.Equal(t, int32(7), most)
		assert.Equal(t, time.Hour, lives)
		assert.Equal(t, 30*time.Minute, idles)
		assert.Equal(t, 3*time.Second, connects)
		assert.True(t, held, "each statement is held to its project")
	})

	t.Run("what it sets is what the pool has", func(t *testing.T) {
		t.Parallel()
		dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("GATEWAY_TEST_POSTGRES_DSN is not set")
		}
		var prepared atomic.Int32
		r, err := New(t.Context(), Config{
			DSN: dsn, ProjectID: "acme",
			DatabasePool: func(c *pgxpool.Config) {
				c.MaxConns = 3
				c.ConnConfig.RuntimeParams["application_name"] = "beta"
				hold := c.PrepareConn
				c.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
					prepared.Add(1)
					return hold(ctx, conn)
				}
			},
		})
		require.NoError(t, err)
		t.Cleanup(r.Close)
		assert.Equal(t, int32(3), r.pool.inner.Config().MaxConns)

		before := prepared.Load()
		var named, project string
		require.NoError(t, r.pool.QueryRow(t.Context(),
			`SELECT current_setting('application_name'), current_setting($1)`, rlsGUC).Scan(&named, &project))
		assert.Equal(t, "beta", named)
		assert.Equal(t, "acme", project, "a statement stays held to its project")
		assert.Equal(t, before+1, prepared.Load())
	})
}
