package identityserver

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/older"
	pgrepo "github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/store/storetest"
)

// checkMoveProject is a project that shows its name, checkMoveOfHost one that shows the host's.
const (
	checkMoveProject = `INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		VALUES ('shop', 'shop', 'Acme', 'active', '{"branding":{"product_name":"Acme"}}', 1, 1)`
	checkMoveOfHost = `INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		VALUES ('shop', 'shop', 'Acme', 'active', '{"branding":{"source":"host_default"}}', 1, 1)`
	checkMoveSettings = `UPDATE projects SET config_json = '{"phone":[]}' WHERE id = 'shop'`
	checkMoveUnread   = `INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms)
		SELECT 'unread', set_config('app.current_project_id', 'shop', false), 'alice@büro.example', 1, 1`
	checkMoveNothing = "Nothing found. The move has nothing to decide.\n"
	checkMoveMade    = "The move was made already. There is nothing to look at.\n"
)

func TestCheckMove(t *testing.T) {
	t.Parallel()
	for name, try := range map[string]struct {
		version uint
		done    []string
		look    string
		stop    bool
		says    string
		fails   error
	}{
		"nothing to put right": {version: older.VersionLookedAt, done: []string{checkMoveProject}, says: checkMoveNothing},
		"something to put right": {
			version: older.VersionLookedAt, done: []string{checkMoveProject, checkMoveUnread}, stop: true,
			says: "project shop: 1 address_unreadable.",
		},
		"a setting of one project, which stops nothing": {
			version: older.VersionLookedAt, done: []string{checkMoveProject, checkMoveSettings},
			says: "project shop: 1 project_setting_to_change.",
		},
		"the name of the host, which has one": {
			version: older.VersionLookedAt, done: []string{checkMoveOfHost}, look: `{"name":"Acme"}`, says: checkMoveNothing,
		},
		"the name of the host, which has none": {
			version: older.VersionLookedAt, done: []string{checkMoveOfHost}, says: "project shop: 1 project_without_a_name.",
		},
		"a move that failed half way": {
			version: older.VersionLookedAt, says: "project shop: 1 project_setting_to_change.", stop: true,
			done: []string{checkMoveProject, checkMoveSettings, checkMoveUnread, `UPDATE schema_migrations SET version = 100, dirty = true`},
		},
		"a move that was made":              {version: older.VersionMoved, says: checkMoveMade},
		"the newest version":                {version: storetest.Newest(t), says: checkMoveMade},
		"a version before the one it reads": {version: older.VersionLookedAt - 1, fails: app.ErrTooOldToLook},
		"the version it reads, half made": {
			version: older.VersionLookedAt, done: []string{`UPDATE schema_migrations SET dirty = true`}, fails: app.ErrTooOldToLook,
		},
		"the tables of a newer release": {
			version: older.VersionLookedAt, done: []string{`UPDATE schema_migrations SET version = 9999`}, fails: pgrepo.ErrSchemaVersion,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var opts Options
			opts.Config.PostgresDSN = storetest.DSNAt(t, try.version)
			opts.Config.ProjectLookJSON = try.look
			conn, err := pgx.Connect(t.Context(), opts.Config.PostgresDSN)
			require.NoError(t, err)
			for _, statement := range try.done {
				_, err := conn.Exec(t.Context(), statement)
				require.NoError(t, err, statement)
			}
			require.NoError(t, conn.Close(t.Context()))

			var out bytes.Buffer
			stop, err := CheckMove(t.Context(), opts, &out)
			require.ErrorIs(t, err, try.fails)
			assert.Equal(t, try.stop, stop)
			if try.fails != nil {
				assert.Empty(t, out.String())
				return
			}
			assert.Contains(t, out.String(), try.says)
		})
	}
}

// checkMoveFull is an output that takes nothing.
type checkMoveFull struct{}

var errCheckMoveFull = errors.New("no room left")

func (checkMoveFull) Write([]byte) (int, error) { return 0, errCheckMoveFull }

func TestCheckMoveSaysWhenItCouldNotLook(t *testing.T) {
	t.Parallel()
	stop, err := CheckMove(t.Context(), Options{}, &bytes.Buffer{})
	require.ErrorContains(t, err, "GATEWAY_POSTGRES_DSN")
	assert.False(t, stop)

	var opts Options
	opts.Config.PostgresDSN = storetest.DSNAt(t, older.VersionLookedAt)
	_, err = CheckMove(t.Context(), opts, checkMoveFull{})
	require.ErrorIs(t, err, errCheckMoveFull, "a list that nobody could read is no look")
	opts.Config.ProjectLookJSON = `{"name":`
	_, err = CheckMove(t.Context(), opts, &bytes.Buffer{})
	require.ErrorContains(t, err, "GATEWAY_PROJECT_LOOK")
	opts.Config.PostgresDSN = storetest.DSN(t)
	opts.Config.ProjectLookJSON = ""
	_, err = CheckMove(t.Context(), opts, checkMoveFull{})
	require.ErrorIs(t, err, errCheckMoveFull)
}
