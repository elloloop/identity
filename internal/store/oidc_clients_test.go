package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// registrationClient is a confidential client of the project of ctx with every column filled. It is not written.
func registrationClient(ctx context.Context, id string) store.OIDCClient {
	return store.OIDCClient{
		ProjectID: identity.ProjectOf(ctx).ID, ID: id, Name: "The " + id, Type: store.ClientConfidential, SecretHash: "digest of " + id,
		RedirectURIs:           []string{"https://" + id + ".example.com/back", "https://" + id + ".example.com/again"},
		PostLogoutRedirectURIs: []string{"https://" + id + ".example.com/bye"},
		Scopes:                 []string{"openid", "email"},
		RequirePKCE:            true, RequireConsent: true, AccessTokenSeconds: 600, IDTokenSeconds: 120, Disabled: true,
		Revision: 3, CreatedAtMs: 1000, UpdatedAtMs: 2000, SecretRotatedAtMs: 1500,
	}
}

// registrationClients writes clients of these ids that are on, with no app beside them.
func registrationClients(ctx context.Context, t *testing.T, db *store.DB, ids ...string) {
	t.Helper()
	for _, id := range ids {
		row := registrationClient(ctx, id)
		row.Disabled = false
		require.NoError(t, store.Insert(ctx, db, "oidc_clients", row), id)
	}
}

// registrationClientRead returns what is in the table for a client, or nil.
func registrationClientRead(ctx context.Context, t *testing.T, db *store.DB, id string) *store.OIDCClient {
	t.Helper()
	row, err := store.One[store.OIDCClient](ctx, db, `SELECT `+store.Columns[store.OIDCClient]()+`
		FROM oidc_clients WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	return row
}

func registrationClientIDs(rows []store.OIDCClient) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids
}

// registrationCount says how many rows of the project of ctx a table has for a client.
func registrationCount(ctx context.Context, t *testing.T, db *store.DB, table, clientID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE project_id = $1 AND client_id = $2`,
		identity.ProjectOf(ctx).ID, clientID).Scan(&n))
	return n
}

// registrationWaits runs first in one transaction and second in another, and wants the second to wait until the first
// is over. The first does last once the second waits for it.
func registrationWaits(ctx context.Context, t *testing.T, db *store.DB, first, second, last func(ctx context.Context) error) {
	t.Helper()
	over := make(chan error, 1)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		go func() { over <- db.InTx(ctx, second) }()
		for waits := false; !waits && len(over) == 0; {
			var err error
			if waits, err = onceWaits(inside, ctx, db); err != nil {
				return err
			}
		}
		assert.Empty(t, over, "it waits for the first")
		return last(inside)
	}))
	require.NoError(t, <-over)
}

func TestOIDCClientsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)

	full := registrationClient(ctx, "wiki")
	require.NoError(t, clients.Insert(ctx, full))
	bare := registrationClient(ctx, "bare")
	bare.PostLogoutRedirectURIs = nil
	require.NoError(t, clients.Insert(ctx, bare))
	registrationClients(other, t, db, "theirs")

	got, err := clients.Get(ctx, "wiki")
	require.NoError(t, err)
	assert.Equal(t, &full, got, "every column is read back")

	got, err = clients.Get(ctx, "bare")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, []string{}, got.PostLogoutRedirectURIs, "an empty list, and not none")

	for name, id := range map[string]string{"none": "nobody", "another project's": "theirs", "no id": ""} {
		got, err := clients.Get(ctx, id)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestOIDCClientsHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	clients := store.NewOIDCClients(db)
	registrationClients(ctx, t, db, "wiki")
	hold := func(ctx context.Context) error {
		_, err := clients.Hold(ctx, "wiki")
		return err
	}

	t.Run("there and none", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			got, err := clients.Hold(ctx, "wiki")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "The wiki", got.Name)
			got, err = clients.Hold(ctx, "nobody")
			require.NoError(t, err)
			assert.Nil(t, got)
			return nil
		}))
	})

	t.Run("two at once do not wait", func(t *testing.T) {
		// Without a bound a second one that waits would wait for ever, as the first ends after it.
		soon, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if err := hold(inside); err != nil {
				return err
			}
			return db.InTx(soon, hold)
		}))
	})

	t.Run("a change waits until it is over", func(t *testing.T) {
		registrationWaits(ctx, t, db, hold, func(ctx context.Context) error {
			row := registrationClient(ctx, "wiki")
			row.Name = "Changed"
			changed, err := clients.Change(ctx, row, 3)
			assert.True(t, changed)
			return err
		}, func(ctx context.Context) error {
			got, err := clients.Get(ctx, "wiki")
			require.NoError(t, err)
			assert.Equal(t, "The wiki", got.Name)
			return nil
		})
		assert.Equal(t, "Changed", registrationClientRead(ctx, t, db, "wiki").Name)
	})
}

func TestOIDCClientsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	clients := store.NewOIDCClients(db)
	registrationClients(ctx, t, db, "wiki")
	hold := func(ctx context.Context) error {
		_, err := clients.Hold(ctx, "wiki")
		return err
	}

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		got, err := clients.Lock(ctx, "wiki")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "The wiki", got.Name)
		got, err = clients.Lock(ctx, "nobody")
		require.NoError(t, err)
		assert.Nil(t, got)
		return nil
	}))

	t.Run("it waits for a holder", func(t *testing.T) {
		registrationWaits(ctx, t, db, hold, func(ctx context.Context) error {
			_, err := clients.Lock(ctx, "wiki")
			return err
		}, func(context.Context) error { return nil })
	})

	t.Run("a holder waits for it, and reads what it left", func(t *testing.T) {
		registrationWaits(ctx, t, db, func(ctx context.Context) error {
			_, err := clients.Lock(ctx, "wiki")
			return err
		}, func(ctx context.Context) error {
			got, err := clients.Hold(ctx, "wiki")
			require.NoError(t, err)
			assert.Equal(t, "Changed", got.Name)
			return nil
		}, func(ctx context.Context) error {
			row := registrationClient(ctx, "wiki")
			row.Name = "Changed"
			changed, err := clients.Change(ctx, row, 3)
			assert.True(t, changed)
			return err
		})
	})
}

func TestOIDCClientsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)
	registrationClients(ctx, t, db, "d-alone")
	registrationApps(ctx, t, db, "", "a", "c", "e")
	registrationApps(ctx, t, db, "acme", "b-of-acme")
	registrationApps(other, t, db, "", "a-of-another", "a")

	for name, test := range map[string]struct {
		after string
		limit int
		want  []string
	}{
		"from the start, with one that has no app and none of a company": {limit: 10, want: []string{"a", "c", "d-alone", "e"}},
		"after one":                  {after: "a", limit: 10, want: []string{"c", "d-alone", "e"}},
		"after one that is left out": {after: "b-of-acme", limit: 10, want: []string{"c", "d-alone", "e"}},
		"the limit":                  {limit: 2, want: []string{"a", "c"}},
		"the end":                    {after: "e", limit: 10, want: []string{}},
	} {
		got, err := clients.Page(ctx, test.after, test.limit)
		require.NoError(t, err, name)
		assert.Equal(t, test.want, registrationClientIDs(got), name)
		for _, row := range got {
			assert.Equal(t, identity.ProjectOf(ctx).ID, row.ProjectID, name)
		}
	}
}

func TestOIDCClientsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)
	registrationClients(ctx, t, db, "a", "b", "c")
	registrationClients(other, t, db, "theirs")

	for name, test := range map[string]struct{ ids, want []string }{
		"two of three, in the order of their ids": {ids: []string{"c", "nobody", "a"}, want: []string{"a", "c"}},
		"none asked":        {want: []string{}},
		"another project's": {ids: []string{"theirs"}, want: []string{}},
	} {
		got, err := clients.Some(ctx, test.ids)
		require.NoError(t, err, name)
		assert.Equal(t, test.want, registrationClientIDs(got), name)
	}
}

func TestOIDCClientsInsertWithin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)
	within := func(ctx context.Context, row store.OIDCClient, most int) (written bool, err error) {
		err = db.InTx(ctx, func(ctx context.Context) (err error) {
			written, err = clients.InsertWithin(ctx, row, most)
			return err
		})
		return written, err
	}

	// None of these count: they are a company's, or another project's.
	registrationApps(ctx, t, db, "acme", "of-acme", "of-acme-too")
	registrationClients(other, t, db, "theirs", "theirs-too")

	full := registrationClient(ctx, "a")
	written, err := within(ctx, full, 2)
	require.NoError(t, err)
	assert.True(t, written)
	assert.Equal(t, &full, registrationClientRead(ctx, t, db, "a"), "every column is read back")

	t.Run("a secret for a public client is refused by the table", func(t *testing.T) {
		row := registrationClient(ctx, "public")
		row.Type = store.ClientPublic
		_, err := within(ctx, row, 10)
		require.ErrorContains(t, err, "oidc_clients_secret_check")
		assert.Nil(t, registrationClientRead(ctx, t, db, "public"))
	})

	t.Run("outside a transaction it is an error", func(t *testing.T) {
		_, err := clients.InsertWithin(ctx, registrationClient(ctx, "alone"), 10)
		require.ErrorIs(t, err, store.ErrNoTransaction)
		assert.Nil(t, registrationClientRead(ctx, t, db, "alone"))
	})

	t.Run("two at once for the last place write one", func(t *testing.T) {
		wrote := make([]bool, 2)
		add := func(i int, id string) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				wrote[i], err = clients.InsertWithin(ctx, registrationClient(ctx, id), 2)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, add(0, "b"), add(1, "c"))
		assert.NotEqual(t, wrote[0], wrote[1])
		assert.Equal(t, wrote[0], registrationClientRead(ctx, t, db, "b") != nil)
		assert.Equal(t, wrote[1], registrationClientRead(ctx, t, db, "c") != nil)
	})

	t.Run("one too many writes nothing", func(t *testing.T) {
		written, err := within(ctx, registrationClient(ctx, "d"), 2)
		require.NoError(t, err)
		assert.False(t, written)
		assert.Nil(t, registrationClientRead(ctx, t, db, "d"))
	})

	t.Run("the last place", func(t *testing.T) {
		written, err := within(ctx, registrationClient(ctx, "d"), 3)
		require.NoError(t, err)
		assert.True(t, written)
		assert.NotNil(t, registrationClientRead(ctx, t, db, "d"))
	})
}

func TestOIDCClientsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	clients := store.NewOIDCClients(db)

	want := registrationClient(ctx, "wiki")
	require.NoError(t, clients.Insert(ctx, want))
	assert.Equal(t, &want, registrationClientRead(ctx, t, db, "wiki"))

	again := registrationClient(ctx, "wiki")
	again.Name = "Another"
	require.Error(t, clients.Insert(ctx, again), "the same id twice")
	assert.Equal(t, &want, registrationClientRead(ctx, t, db, "wiki"))
}

func TestOIDCClientsChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)
	registrationClients(ctx, t, db, "wiki")
	registrationClients(other, t, db, "wiki")

	row := store.OIDCClient{
		ProjectID: identity.ProjectOf(ctx).ID, ID: "wiki", Name: "New", SecretHash: "another digest",
		RedirectURIs: []string{"https://new.example.com/back"}, Scopes: []string{"openid"},
		AccessTokenSeconds: 60, IDTokenSeconds: 61, Disabled: true, UpdatedAtMs: 9000, SecretRotatedAtMs: 9001,
		Type: store.ClientPublic, CreatedAtMs: 8000, Revision: 77, // None of the three is written.
	}
	changed, err := clients.Change(ctx, row, 3)
	require.NoError(t, err)
	assert.True(t, changed)
	want := row
	want.PostLogoutRedirectURIs = []string{}
	want.Type, want.CreatedAtMs, want.Revision = store.ClientConfidential, 1000, 4
	assert.Equal(t, &want, registrationClientRead(ctx, t, db, "wiki"), "written, and one higher")
	assert.Equal(t, "The wiki", registrationClientRead(other, t, db, "wiki").Name, "another project's stays")

	t.Run("an old revision writes nothing", func(t *testing.T) {
		changed, err := clients.Change(ctx, registrationClient(ctx, "wiki"), 3)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.Equal(t, &want, registrationClientRead(ctx, t, db, "wiki"))
	})

	t.Run("none", func(t *testing.T) {
		changed, err := clients.Change(ctx, registrationClient(ctx, "nobody"), 3)
		require.NoError(t, err)
		assert.False(t, changed)
	})

	t.Run("two at once, and one wins", func(t *testing.T) {
		won := make([]bool, 2)
		change := func(i int, name string) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				row := registrationClient(ctx, "wiki")
				row.Name = name
				won[i], err = clients.Change(ctx, row, 4)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, change(0, "First"), change(1, "Second"))
		assert.NotEqual(t, won[0], won[1])
		got := registrationClientRead(ctx, t, db, "wiki")
		assert.Equal(t, int64(5), got.Revision)
		assert.Equal(t, won[0], got.Name == "First")
	})
}

func TestOIDCClientsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	clients := store.NewOIDCClients(db)
	tables := []string{"apps", "app_access", "oidc_consents", "oidc_authorizations"}
	for _, ctx := range []context.Context{ctx, other} {
		registrationApps(ctx, t, db, "acme", "wiki", "board")
		for _, id := range []string{"wiki", "board"} {
			registrationLines(ctx, t, db, id, registrationLine("person", "alice"))
			_, err := db.Exec(ctx, `
				INSERT INTO oidc_consents (project_id, user_id, client_id, client_revision, scopes, granted_at_ms)
				VALUES ($1, 'alice', $2, 3, '["openid"]', 1)`, identity.ProjectOf(ctx).ID, id)
			require.NoError(t, err)
			_, err = db.Exec(ctx, `
				INSERT INTO oidc_authorizations (project_id, id, client_id, client_revision, redirect_uri, scopes, created_at_ms,
					expires_at_ms, status, retain_until_ms, revision)
				VALUES ($1, $2, $2, 3, 'https://wiki.example.com/back', '["openid"]', 1, 2, 'pending', 3, 1)`,
				identity.ProjectOf(ctx).ID, id)
			require.NoError(t, err)
			for _, table := range tables {
				require.Equal(t, 1, registrationCount(ctx, t, db, table, id), table)
			}
		}
	}
	appSessionAdd(ctx, t, db, "over", appSessionOf("wiki", "acme", "alice", "s-1"), appSessionOver(sessionNow))

	gone, err := clients.Delete(ctx, "wiki")
	require.NoError(t, err)
	assert.True(t, gone)
	assert.Nil(t, registrationClientRead(ctx, t, db, "wiki"))
	assert.NotNil(t, registrationClientRead(ctx, t, db, "board"), "another client stays")
	assert.NotNil(t, registrationClientRead(other, t, db, "wiki"), "another project's stays")
	for _, table := range tables {
		assert.Zero(t, registrationCount(ctx, t, db, table, "wiki"), table)
		assert.Equal(t, 1, registrationCount(ctx, t, db, table, "board"), table)
		assert.Equal(t, 1, registrationCount(other, t, db, table, "wiki"), table)
	}
	assert.Equal(t, []string{"over"}, appSessionKept(ctx, t, db), "its app is still to be told")

	gone, err = clients.Delete(ctx, "wiki")
	require.NoError(t, err)
	assert.False(t, gone, "there is none")
}
