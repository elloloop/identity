package identityserver_test

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestAHostThatNamesNoProjectGetsTheDefaultOne starts the server as a host does that fills in a Config by itself, and
// so has none of the defaults that the environment gives.
func TestAHostThatNamesNoProjectGetsTheDefaultOne(t *testing.T) {
	t.Parallel()
	dsn := storetest.DSN(t)
	newTestServerWith(t, func(c *config.Config) {
		c.PostgresDSN = dsn
		c.DefaultProjectID = ""
		c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	}, func(*identityserver.Options) {})

	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close(context.WithoutCancel(t.Context()))) })
	var made bool
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, config.DefaultProjectIDFallback).Scan(&made))
	assert.True(t, made)
}
