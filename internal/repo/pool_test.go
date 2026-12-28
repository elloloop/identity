package repo

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildHandsThePoolOn(t *testing.T) {
	t.Parallel()

	t.Run("Postgres calls it", func(t *testing.T) {
		t.Parallel()
		nobody := errors.New("nobody answers here")
		var most int32
		_, err := Build(t.Context(), Config{
			ProjectID: "acme", PostgresMaxConns: 7,
			PostgresDSN: "postgres://nobody@127.0.0.1/none?sslmode=disable",
			DatabasePool: func(c *pgxpool.Config) {
				most = c.MaxConns
				c.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) { return nil, nobody }
			},
		}, nil)
		require.ErrorIs(t, err, nobody, "the pool connects as the hook says")
		assert.Equal(t, int32(7), most, "the hook finds what Build was told")
	})

	t.Run("Postgres with a database", func(t *testing.T) {
		t.Parallel()
		dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("GATEWAY_TEST_POSTGRES_DSN is not set")
		}
		var connected atomic.Int32
		built, err := Build(t.Context(), Config{
			ProjectID: "acme", PostgresDSN: dsn, PostgresAutoMigrate: true,
			DatabasePool: func(c *pgxpool.Config) {
				dial := c.ConnConfig.DialFunc
				c.MaxConns = 1
				c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					connected.Add(1)
					return dial(ctx, network, address)
				}
			},
		}, nil)
		require.NoError(t, err)
		built.Close()
		assert.Positive(t, connected.Load(), "the pool connects through the hook")
	})
}
