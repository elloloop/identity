package settings

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// KeysClock gives s the clock of a test outside this package.
func KeysClock(s *Service, now func() int64) { s.now = now }

// KeysSeals returns what stands for the server's key.
func KeysSeals() Seals { return keysSeals{} }

// KeysDatabase returns a database of t's own, for a sweep: it goes through every project there is, and would meet
// those of other tests in the one they share.
func KeysDatabase(t *testing.T) *store.DB {
	t.Helper()
	config, err := pgxpool.ParseConfig(storetest.DSN(t))
	require.NoError(t, err)
	config.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return store.New(pool)
}
