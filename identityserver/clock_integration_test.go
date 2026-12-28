package identityserver_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAuthDomainsAreDatedByTheClockOfTheHost(t *testing.T) {
	t.Parallel()

	t.Run("the date is the one of the clock", func(t *testing.T) {
		t.Parallel()
		hostTime := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)
		dsn := storetest.DSN(t)
		newTestServerWith(t, func(c *config.Config) {
			c.PostgresDSN = dsn
			c.DefaultProjectID, c.StaffProjectID = edgeShop, "staff"
			c.DefaultProjectAuthDomains = "sign-in.example.com, login.example.com"
			c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
			c.RevocationMode = config.RevocationModeSession
		}, func(o *identityserver.Options) {
			o.Clock = func() time.Time { return hostTime }
		})

		conn, err := pgx.Connect(t.Context(), dsn)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, conn.Close(context.WithoutCancel(t.Context()))) })
		rows, err := conn.Query(t.Context(), `SELECT verified_at_ms FROM project_auth_domains WHERE project_id = $1`, edgeShop)
		require.NoError(t, err)
		dates, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		require.NoError(t, err)
		assert.Equal(t, []int64{hostTime.UnixMilli(), hostTime.UnixMilli()}, dates)
	})
}
