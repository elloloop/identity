package older_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// The tests in this file are about the end of 0101_add_programs, which makes an app of every client that acted for
// people before.

const (
	copyClientsDone = 101
	copyClientsFile = "../repo/postgres/migrations/0101_add_programs.up.sql"
)

// copyRegistered is a registration as a server of the release before wrote it down, for a client that acts at services.
func copyRegistered(services string) string {
	return `{"name": "Editor", "redirect_uris": ["http://127.0.0.1/back", "https://editor.example/back"], "resources": ` + services + `,
		"grant_types": ["authorization_code", "refresh_token"], "disabled": false}`
}

const copyFiles = `[{"resource": "https://files.example", "scopes": ["read", "write"]}]`

// clients runs the migrations up to the one that copies the clients.
func (w *copyWorld) clients(t *testing.T) {
	t.Helper()
	require.NoError(t, w.to(copyClientsDone))
}

// copyClientsAre is every app of a project, with its client and with who may open it.
const copyClientsAre = `
	SELECT a.client_id || ' "' || c.name || '" ' || CASE WHEN c.disabled THEN 'off ' ELSE '' END || c.redirect_uris || ' at ' || a.acts_at || ' for '
		|| coalesce((SELECT string_agg(l.who_kind, ', ' ORDER BY l.position) FROM app_access l WHERE l.project_id = $1 AND l.client_id = a.client_id), 'nobody')
	FROM apps a JOIN oidc_clients c ON c.project_id = $1 AND c.id = a.client_id WHERE a.project_id = $1`

// TestCopyClients makes an app of every client that acted for people. It may ask for what it could ask for before, and
// one that could ask for nothing, or never asked a person, may ask for nothing.
func TestCopyClients(t *testing.T) {
	t.Parallel()
	const back = `["http://127.0.0.1/back", "https://editor.example/back"]`
	client := func(id, registration string) copySeed {
		return copySeed{"oauth_clients", copyRow{"id": id, "registration_json": registration, "revision": 4, "consent_revision": 2, "created_at_ms": 5, "updated_at_ms": 7}}
	}
	w := newCopyWorld(t)
	cases := []copyCase{
		{"one service", []copySeed{client("editor", copyRegistered(copyFiles))}, []string{
			`editor "Editor" ` + back + ` at [{"scopes": ["read", "write"], "resource": "https://files.example"}] for everyone`,
		}},
		{"two services, in their order, and the product of one is no part of it", []copySeed{client("editor", copyRegistered(
			`[{"resource": "urn:example:notes", "product": "notes", "scopes": ["read"]}, {"resource": "https://files.example", "scopes": ["read"]}]`))}, []string{
			`editor "Editor" ` + back + ` at [{"scopes": ["read"], "resource": "urn:example:notes"}, {"scopes": ["read"], "resource": "https://files.example"}] for everyone`,
		}},
		{"one that is switched off stays off", []copySeed{client("editor", `{"name": "Editor", "redirect_uris": [], "resources": `+copyFiles+
			`, "grant_types": ["authorization_code"], "disabled": true}`)}, []string{
			`editor "Editor" off [] at [{"scopes": ["read", "write"], "resource": "https://files.example"}] for everyone`,
		}},
		{
			"a service without a scope is not all of the service",
			[]copySeed{client("editor", copyRegistered(
				`[{"resource": "https://files.example", "scopes": []}, {"resource": "https://notes.example"}, {"resource": "https://mail.example", "scopes": null}]`))},
			[]string{`editor "Editor" ` + back + ` at [] for everyone`},
		},
		{
			"nor one whose scopes are no list of words",
			[]copySeed{client("editor", copyRegistered(
				`[{"resource": "https://files.example", "scopes": "read"}, {"resource": "https://notes.example", "scopes": ["read", 1]},
			{"resource": "https://mail.example", "scopes": ["read", ""]}, {"resource": "https://a.example", "scopes": [["read"]]}]`))},
			[]string{`editor "Editor" ` + back + ` at [] for everyone`},
		},
		{
			"nor scopes of no service",
			[]copySeed{client("editor", copyRegistered(`[{"scopes": ["read"]}, {"resource": "", "scopes": ["read"]}, {"resource": 7, "scopes": ["read"]}]`))},
			[]string{`editor "Editor" ` + back + ` at [] for everyone`},
		},
		{"one that never asked a person", []copySeed{client("editor", `{"name": "Editor", "redirect_uris": [], "resources": `+copyFiles+
			`, "grant_types": ["refresh_token"], "disabled": false}`)}, []string{`editor "Editor" [] at [] for everyone`}},
		{"one that says nothing", []copySeed{client("editor", `{}`)}, []string{`editor "editor" [] at [] for everyone`}},
		{"one whose registration is nothing", []copySeed{client("editor", `null`)}, []string{`editor "editor" [] at [] for everyone`}},
		{"one that says no yes or no to being off", []copySeed{client("editor", `{"disabled": "no"}`)}, []string{`editor "editor" off [] at [] for everyone`}},
		{"an app has the id already, and stays what it is", []copySeed{
			{"oidc_clients", copyRow{"id": "editor", "name": "Wiki"}}, client("editor", copyRegistered(copyFiles)), client("second", copyRegistered(copyFiles)),
		}, []string{
			`editor "Wiki" [] at [] for everyone`,
			`second "Editor" ` + back + ` at [{"scopes": ["read", "write"], "resource": "https://files.example"}] for everyone`,
		}},
		{"none", nil, nil},
	}
	of := make([]context.Context, len(cases))
	for i, c := range cases {
		of[i] = w.project(t, "shop"+strconv.Itoa(i), c.seeds...)
	}
	w.clients(t)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, c.want, w.lines(of[i], t, copyClientsAre))
			assert.Zero(t, w.count(of[i], t, `
				SELECT count(*) FROM oauth_clients o JOIN oidc_clients c ON c.project_id = $1 AND c.id = o.id JOIN apps a ON a.project_id = $1 AND a.client_id = o.id
				WHERE o.project_id = $1 AND c.name <> 'Wiki' AND NOT (c.type = 'public' AND c.secret_hash = '' AND c.scopes = '[]' AND c.require_pkce AND c.require_consent
					AND c.post_logout_redirect_uris = '[]' AND c.revision = 4 AND c.created_at_ms = 5 AND c.updated_at_ms = 7 AND a.updated_at_ms = 7
					AND a.updated_by = '' AND a.tenant_id = '' AND a.kind = 'oidc')`), "it holds no secret, signs nobody in and always asks")
			assert.Equal(t, len(slices.DeleteFunc(slices.Clone(c.seeds), func(s copySeed) bool { return s.table != "oauth_clients" })),
				w.count(of[i], t, `SELECT count(*) FROM oauth_clients WHERE project_id = $1 AND updated_at_ms = 7`), "the older rows stay as they were")
		})
	}

	t.Run("the server reads them", func(t *testing.T) {
		t.Parallel()
		app, err := store.NewApps(w.db).Get(of[1], "shop1-editor")
		require.NoError(t, err)
		require.NotNil(t, app)
		var reach []identity.ProgramReach
		strict := json.NewDecoder(bytes.NewReader(app.ActsAt))
		strict.DisallowUnknownFields()
		require.NoError(t, strict.Decode(&reach))
		assert.Equal(t, []identity.ProgramReach{
			{Resource: "urn:example:notes", Scopes: []string{"read"}}, {Resource: "https://files.example", Scopes: []string{"read"}},
		}, reach)
		client, err := store.NewOIDCClients(w.db).Get(of[1], "shop1-editor")
		require.NoError(t, err)
		require.NotNil(t, client)
		assert.Equal(t, []string{"http://127.0.0.1/back", "https://editor.example/back"}, client.RedirectURIs)
		assert.Empty(t, client.Scopes)
		assert.False(t, client.Confidential())
	})
}

// TestCopyClientsIsTold holds the migration to one line for a project with such clients, with numbers and no names.
func TestCopyClientsIsTold(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	w.project(t, "empty")
	w.project(t, "shop",
		copySeed{"oidc_clients", copyRow{"id": "wiki"}}, copySeed{"oauth_clients", copyRow{"id": "wiki"}},
		copySeed{"oauth_clients", copyRow{"id": "editor", "registration_json": copyRegistered(copyFiles)}}, copySeed{"oauth_clients", copyRow{"id": "second"}})
	w.copies(t)
	text, err := os.ReadFile(copyClientsFile)
	require.NoError(t, err)
	var said []string
	conn := w.conn(copyIn(t.Context(), "none"), t, func(c *pgx.ConnConfig) {
		c.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) { said = append(said, notice.Message) }
	})
	_, err = conn.Exec(t.Context(), string(text))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"project shop, clients that act for people: 2 copied, 1 of them with a service, 1 left out, as an app has their id",
	}, said)
}

// TestCopyClientsWaitsForNobodyLong holds the head of 0101 to the locks it may wait for, as 0100 is.
func TestCopyClientsWaitsForNobodyLong(t *testing.T) {
	t.Parallel()
	editor := copySeed{"oauth_clients", copyRow{"id": "editor", "registration_json": copyRegistered(copyFiles)}}
	t.Run("who began to write before it ends before it, in whatever order they write", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", editor)
		w.copies(t)
		writes, runs, looks := w.conn(ctx, t), w.conn(ctx, t), w.conn(ctx, t)
		change, err := writes.Begin(ctx)
		require.NoError(t, err)
		// First one of the tables that the migration takes late, then one that it takes before that.
		_, err = change.Exec(ctx, `UPDATE oauth_clients SET registration_json = jsonb_set(registration_json, '{disabled}', 'true')`)
		require.NoError(t, err)
		text, err := os.ReadFile(copyClientsFile)
		require.NoError(t, err)
		ended, copier := make(chan error, 1), runs.PgConn().PID()
		go func() {
			_, err := runs.Exec(ctx, string(text))
			ended <- err
		}()
		copyWaits(ctx, t, looks, copier, ended)
		_, err = change.Exec(ctx, `INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ('writers', 'shop', 'Writers', 1, 1)`)
		require.NoError(t, err, "the database ends neither of the two for the other")
		require.NoError(t, change.Commit(ctx))
		require.NoError(t, <-ended)
		assert.Equal(t, 1, w.count(ctx, t, `SELECT count(*) FROM oidc_clients WHERE project_id = $1 AND disabled`), "what they wrote is copied")
	})

	t.Run("a lock it does not get in time ends it with nothing changed", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", editor)
		w.copies(t)
		schema := w.schema(t)
		holds, err := w.conn(ctx, t).Begin(ctx)
		require.NoError(t, err)
		_, err = holds.Exec(ctx, `UPDATE oauth_clients SET revision = 2`)
		require.NoError(t, err)
		assert.Equal(t, copyTimedOut, copyStopped(t, w.to(copyClientsDone)).Code)
		require.NoError(t, holds.Rollback(ctx))
		assert.Equal(t, schema, w.schema(t))
		assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM oidc_clients WHERE project_id = $1`))
	})
}

// TestCopyClientsBack takes the apps away again that were made of clients, and no other.
func TestCopyClientsBack(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	client := func(id string) copySeed {
		return copySeed{"oauth_clients", copyRow{"id": id, "registration_json": copyRegistered(copyFiles)}}
	}
	ctx := w.project(t, "shop", client("editor"), client("wiki"), client("signs"), copySeed{"oidc_clients", copyRow{"id": "wiki", "name": "Wiki"}})
	other := w.project(t, "market", client("editor"))
	w.clients(t)
	first := w.lines(ctx, t, copyClientsAre)
	require.Len(t, first, 3)

	require.NoError(t, w.to(copyDone))
	left := func(ctx context.Context) []string {
		return w.lines(ctx, t, `SELECT id FROM oidc_clients WHERE project_id = $1`)
	}
	assert.Equal(t, []string{"wiki"}, left(ctx))
	assert.Empty(t, left(other))
	assert.Equal(t, 1, w.count(ctx, t, `SELECT count(*) FROM apps WHERE project_id = $1`))
	assert.Equal(t, 1, w.count(ctx, t, `SELECT count(*) FROM app_access WHERE project_id = $1`))
	assert.Equal(t, 3, w.count(ctx, t, `SELECT count(*) FROM oauth_clients WHERE project_id = $1`))

	w.clients(t)
	assert.ElementsMatch(t, first, w.lines(ctx, t, copyClientsAre), "and the next upgrade copies them again")

	_, err := w.db.Exec(ctx, `UPDATE oidc_clients SET scopes = '["openid"]' WHERE project_id = 'shop' AND id = 'shop-signs'`)
	require.NoError(t, err)
	require.NoError(t, w.to(copyDone))
	assert.ElementsMatch(t, []string{"wiki", "signs"}, left(ctx), "one that signs people in by now is an app of its own")
}

// copyNewest is the newest migration there is.
func copyNewest(t *testing.T) uint {
	t.Helper()
	files, err := filepath.Glob("../repo/postgres/migrations/*.up.sql")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	number, _, _ := strings.Cut(filepath.Base(slices.Max(files)), "_")
	version, err := strconv.ParseUint(number, 10, 32)
	require.NoError(t, err)
	return uint(version)
}

// TestEveryMigrationOfTheMoveUpAndDown takes a database of the release before through every migration there is since,
// back, one after the other, and through them once more.
func TestEveryMigrationOfTheMoveUpAndDown(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		world func(t *testing.T) *copyWorld
		rows  bool
	}{
		{"with nothing in it", func(t *testing.T) *copyWorld { t.Helper(); return copyWorldAt(t, copyBefore-1) }, false},
		{"with one of everything", func(t *testing.T) *copyWorld {
			t.Helper()
			w := copyWorldAt(t, copyBefore-1)
			w.seedsEverything(t)
			w.putRight(t)
			return w
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := c.world(t)
			projects := []string{"shop", "market"}
			rows := func(read func(ctx context.Context, t *testing.T) []string) map[string][]string {
				all := map[string][]string{}
				for _, projectID := range projects {
					all[projectID] = read(copyIn(t.Context(), projectID), t)
					slices.Sort(all[projectID])
					require.Equal(t, c.rows, len(all[projectID]) > 0, projectID)
				}
				return all
			}
			schema, before := w.schema(t), rows(w.everyRow)
			version := copyNewest(t)
			require.NoError(t, w.to(version))
			newest, after := w.schema(t), rows(w.moved)
			require.NotEqual(t, schema, newest)

			for back := version - 1; back >= copyBefore-1; back-- {
				require.NoError(t, w.to(back), "down to %d", back)
			}
			assert.Equal(t, schema, w.schema(t), "everything the database has is as it was")
			// A token that had no session keeps the one the move made for it. The server of before knows such a session.
			undone := rows(w.everyRow)
			for projectID, all := range undone {
				undone[projectID] = slices.DeleteFunc(all, func(row string) bool {
					return strings.HasPrefix(row, "sessions ") && !slices.Contains(before[projectID], row)
				})
			}
			assert.Equal(t, before, undone, "and so is every row")

			require.NoError(t, w.to(version))
			assert.Equal(t, newest, w.schema(t))
			assert.Equal(t, after, rows(w.moved))
		})
	}
}
