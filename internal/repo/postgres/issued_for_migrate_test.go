package postgres

import (
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const issuedForVersion = 103

// olderToken is how the release before 0103 writes a refresh token. It names its columns.
const olderToken = `INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, device_info, device_name, ip_address, user_agent,
	expires_at_ms, created_at_ms, last_used_at_ms, consumed_at_ms, session_started_at_ms, sid) VALUES ($1, 'p', $1, 'alice', '', '', '', '', 9, 1, 0, 0, 1, 'sid')`

func TestMigrate_0103UpAndDownLeaveEverythingAsItWas(t *testing.T) {
	m := newMigration0099(t, issuedForVersion-1)
	before := m.shape() // It has one token, "refresh".

	migrateToVersion(t, m.dsn, issuedForVersion)
	up := m.shape()
	assert.NotEqual(t, before, up)
	assert.Empty(t, m.strings(`
		SELECT c.relname || '.' || a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		 WHERE a.attname IN ('issued_for', 'retired_at_ms') AND c.relname IN ('refresh_tokens', 'program_tokens', 'app_renewals')
		   AND col_description(c.oid, a.attnum) IS NULL`), "a new column without a comment")

	// Servers of both releases write side by side until the last of the older ones is gone.
	m.exec(olderToken, "meanwhile")
	assert.Equal(t, []string{"meanwhile", "refresh"},
		m.strings(`SELECT id FROM refresh_tokens WHERE issued_for IS NULL AND retired_at_ms IS NULL ORDER BY id`), "nobody knows what these were given out for")
	m.exec(`UPDATE refresh_tokens SET issued_for = 'refresh', consumed_at_ms = 5, retired_at_ms = 6 WHERE id = 'meanwhile'`)

	migrateToVersion(t, m.dsn, issuedForVersion-1)
	assert.Equal(t, before, m.shape())
	assert.Equal(t, []string{"meanwhile 5", "refresh 0"}, m.strings(`SELECT id || ' ' || consumed_at_ms FROM refresh_tokens ORDER BY id`),
		"what was taken back is a used token to the older release")

	migrateToVersion(t, m.dsn, issuedForVersion)
	assert.Equal(t, up, m.shape())
}

// One timeout counts for all three tables, so what holds the last of them is waited for no longer than what holds the
// first. Where it gives up, the way on is the one the file and the upgrade guide tell.
func TestMigrate_0103GivesUpWhereATableIsHeld(t *testing.T) {
	m := newMigration0099(t, issuedForVersion-1)
	before := m.shape()
	m.exec(`BEGIN`)
	m.exec(`LOCK TABLE app_renewals IN ACCESS SHARE MODE`)

	err := withMigrator(t, m.dsn, func(to *migrate.Migrate) error { return to.Migrate(issuedForVersion) })

	require.ErrorContains(t, err, "statement timeout")
	m.exec(`ROLLBACK`)
	assert.Equal(t, before, m.shape(), "nothing has changed")
	require.NoError(t, withMigrator(t, m.dsn, func(to *migrate.Migrate) error { return to.Force(issuedForVersion - 1) }))
	migrateToVersion(t, m.dsn, issuedForVersion)
	assert.NotEqual(t, before, m.shape())
}
