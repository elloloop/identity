package identityserver_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store/storetest"
)

// A server that refuses its settings has not migrated the database: the release before it can still serve it.
func TestASettingThatIsRefusedMigratesNothing(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*identityserver.Config){
		"the ways a project starts with": func(c *identityserver.Config) { c.ProjectWaysJSON = `{` },
		"the look a project starts with": func(c *identityserver.Config) { c.ProjectLookJSON = `[]` },
		"the identity verification":      func(c *identityserver.Config) { c.IDVProvider = "nobody" },
		"the proxies that are trusted":   func(c *identityserver.Config) { c.TrustedProxies = "somewhere" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dsn := storetest.DSNAt(t, older.VersionLookedAt)
			opts := settingsFirst()
			opts.Config.PostgresDSN, opts.Config.PostgresAutoMigrate = dsn, true
			change(&opts.Config)

			_, err := identityserver.New(t.Context(), opts)
			require.Error(t, err)
			require.Error(t, identityserver.CheckSettings(t.Context(), opts))

			assert.EqualValues(t, older.VersionLookedAt, schemaOf(t, dsn))
		})
	}

	t.Run("settings that are taken", func(t *testing.T) {
		t.Parallel()
		dsn := storetest.DSNAt(t, older.VersionLookedAt)
		opts := settingsFirst()
		opts.Config.PostgresDSN = dsn
		require.NoError(t, identityserver.CheckSettings(t.Context(), opts))
		assert.EqualValues(t, older.VersionLookedAt, schemaOf(t, dsn), "a check writes nothing")

		_, err := identityserver.New(t.Context(), opts)
		require.Error(t, err, "a server that does not migrate still refuses a database behind it")

		opts.Config.PostgresAutoMigrate = true
		server, err := identityserver.New(t.Context(), opts)
		require.NoError(t, err)
		require.NoError(t, server.Shutdown(t.Context()))
		assert.EqualValues(t, storetest.Newest(t), schemaOf(t, dsn))
	})
}

// settingsFirst are settings a server takes.
func settingsFirst() identityserver.Options {
	opts := identityserver.Options{Config: *config.Load()}
	opts.Config.ProjectSecretsKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return opts
}

func schemaOf(t *testing.T, dsn string) (version int64) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(t.Context()) }()
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT version FROM schema_migrations`).Scan(&version))
	return version
}
