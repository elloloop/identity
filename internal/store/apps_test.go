package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// registrationApp is an app of a company, or of the project itself where tenantID is empty. It is not written.
func registrationApp(ctx context.Context, clientID, tenantID string) identity.App {
	return identity.App{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, TenantID: tenantID, Kind: "oidc",
		LaunchURL: "https://" + clientID + ".example.com/start", SessionSeconds: 3600, SAML: json.RawMessage(`{}`),
		ActsAt: json.RawMessage(`[]`), UpdatedBy: "alice", UpdatedAtMs: 1,
	}
}

// registrationSAMLApp is an app that calls itself by an entity id. It is not written.
func registrationSAMLApp(ctx context.Context, clientID, tenantID, entityID string) identity.App {
	app := registrationApp(ctx, clientID, tenantID)
	app.Kind, app.SAML = "saml", json.RawMessage(`{"entity_id": "`+entityID+`"}`)
	return app
}

// registrationApps writes clients of these ids that are on, each with an app of one owner beside it and no line.
func registrationApps(ctx context.Context, t *testing.T, db *store.DB, tenantID string, ids ...string) {
	t.Helper()
	registrationClients(ctx, t, db, ids...)
	for _, id := range ids {
		require.NoError(t, store.Insert(ctx, db, "apps", registrationApp(ctx, id, tenantID)), id)
	}
}

// registrationAppRead returns an app that has to be there.
func registrationAppRead(ctx context.Context, t *testing.T, db *store.DB, clientID string) identity.App {
	t.Helper()
	row, err := store.One[identity.App](ctx, db, `SELECT `+store.Columns[identity.App]()+`
		FROM apps WHERE project_id = $1 AND client_id = $2`, identity.ProjectOf(ctx).ID, clientID)
	require.NoError(t, err)
	require.NotNil(t, row, "the app %s", clientID)
	return *row
}

func registrationAppIDs(rows []identity.App) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ClientID)
	}
	return ids
}

func TestAppsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationClients(ctx, t, db, "wiki", "alone")
	registrationApps(other, t, db, "", "theirs")

	full := identity.App{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: "wiki", TenantID: "acme", Kind: "saml",
		LaunchURL: "https://wiki.example.com/start", LogoURL: "https://marks.example.com/wiki.png",
		SignOutURL: "https://wiki.example.com/ended", TwoSteps: true, FreshSeconds: 900, SessionSeconds: 1200,
		SAML:          json.RawMessage(`{"entity_id": "https://wiki.example.com"}`),
		ActsAt:        json.RawMessage(`[{"resource": "https://api.example.com"}]`),
		LastAskedAtMs: 11, LastRenewedAtMs: 12, LastToldAtMs: 13, TellingFailsSinceMs: 14, UpdatedBy: "alice", UpdatedAtMs: 15,
	}
	require.NoError(t, store.Insert(ctx, db, "apps", full))
	got, err := apps.Get(ctx, "wiki")
	require.NoError(t, err)
	assert.Equal(t, &full, got, "every column is read back")

	for name, id := range map[string]string{"a client alone": "alone", "none": "nobody", "another project's": "theirs"} {
		got, err := apps.Get(ctx, id)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestAppsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationApps(ctx, t, db, "", "a", "b")
	registrationApps(ctx, t, db, "acme", "c")
	registrationClients(ctx, t, db, "alone")
	registrationApps(other, t, db, "", "theirs")

	for name, test := range map[string]struct{ ids, want []string }{
		"two of three, in the order of their ids": {ids: []string{"c", "a"}, want: []string{"a", "c"}},
		"one with no app is left out":             {ids: []string{"alone", "b"}, want: []string{"b"}},
		"none asked":                              {want: []string{}},
		"another project's":                       {ids: []string{"theirs"}, want: []string{}},
	} {
		got, err := apps.Some(ctx, test.ids)
		require.NoError(t, err, name)
		assert.Equal(t, test.want, registrationAppIDs(got), name)
	}
}

func TestAppsOfTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationApps(ctx, t, db, "acme", "wiki", "board")
	registrationApps(ctx, t, db, "beta", "of-beta")
	registrationApps(ctx, t, db, "", "of-the-project")
	registrationApps(other, t, db, "acme", "theirs")

	for tenantID, want := range map[string][]string{"acme": {"board", "wiki"}, "beta": {"of-beta"}, "gamma": {}} {
		got, err := apps.OfTenant(ctx, tenantID)
		require.NoError(t, err, tenantID)
		assert.Equal(t, want, registrationAppIDs(got), tenantID)
	}

	_, err := apps.OfTenant(ctx, "")
	require.Error(t, err, "no company is a mistake, and never the project's own apps")
}

func TestAppsListed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationApps(ctx, t, db, "", "b-own", "a-own", "no-start", "no-line", "off")
	registrationApps(ctx, t, db, "acme", "a-acme")
	registrationApps(ctx, t, db, "beta", "a-beta", "b-beta")
	registrationApps(ctx, t, db, "gamma", "a-gamma")
	registrationApps(other, t, db, "", "theirs")
	registrationLines(other, t, db, "theirs", registrationLine("everyone", ""))
	for _, id := range []string{"b-own", "a-own", "no-start", "off", "a-acme", "a-beta", "b-beta", "a-gamma"} {
		// Two lines, as an app is listed once however many it has.
		registrationLines(ctx, t, db, id, registrationLine("person", "alice"), registrationLine("everyone", ""))
	}
	_, err := db.Exec(ctx, `UPDATE apps SET launch_url = '' WHERE project_id = $1 AND client_id = 'no-start'`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	_, err = db.Exec(ctx, `UPDATE oidc_clients SET disabled = true WHERE project_id = $1 AND id = 'off'`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)

	for name, test := range map[string]struct{ tenants, want []string }{
		"the project's":                {want: []string{"a-own", "b-own"}},
		"and those of two companies":   {tenants: []string{"beta", "acme"}, want: []string{"a-own", "b-own", "a-acme", "a-beta", "b-beta"}},
		"and of a company without any": {tenants: []string{"delta"}, want: []string{"a-own", "b-own"}},
	} {
		got, err := apps.Listed(ctx, test.tenants)
		require.NoError(t, err, name)
		assert.Equal(t, test.want, registrationAppIDs(got), name)
	}
}

func TestAppsBySAMLEntity(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationClients(ctx, t, db, "wiki", "of-acme", "of-beta")
	registrationApps(ctx, t, db, "", "no-saml")
	registrationClients(other, t, db, "theirs", "theirs-too")
	want := registrationSAMLApp(ctx, "wiki", "", "urn:wiki")
	require.NoError(t, store.Insert(ctx, db, "apps", want,
		registrationSAMLApp(ctx, "of-acme", "acme", "urn:wiki"), registrationSAMLApp(ctx, "of-beta", "beta", "urn:acme")))
	require.NoError(t, store.Insert(other, db, "apps",
		registrationSAMLApp(other, "theirs", "", "urn:wiki"), registrationSAMLApp(other, "theirs-too", "", "urn:board")))

	got, err := apps.BySAMLEntity(ctx, "urn:wiki")
	require.NoError(t, err)
	assert.Equal(t, &want, got, "the project's own, not a company's or another project's of the same name")

	for name, entityID := range map[string]string{
		"none": "urn:nobody", "only a company's": "urn:acme", "only another project's": "urn:board", "an empty name": "",
	} {
		got, err := apps.BySAMLEntity(ctx, entityID)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestAppsPut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationClients(ctx, t, db, "wiki", "board", "bare", "short", "own", "own-too")
	registrationClients(other, t, db, "theirs")
	put := func(ctx context.Context, t *testing.T, app identity.App) bool {
		t.Helper()
		written, err := apps.Put(ctx, app)
		require.NoError(t, err)
		return written
	}

	want := registrationSAMLApp(ctx, "wiki", "acme", "urn:wiki")
	want.LastAskedAtMs, want.TellingFailsSinceMs = 5, 5
	require.True(t, put(ctx, t, want))
	want.LastAskedAtMs, want.TellingFailsSinceMs = 0, 0
	assert.Equal(t, want, registrationAppRead(ctx, t, db, "wiki"), "a new one, of which nothing was seen")

	t.Run("no settings of SAML, and nowhere it acts for people", func(t *testing.T) {
		app := registrationApp(ctx, "bare", "")
		app.SAML, app.ActsAt = nil, nil
		require.True(t, put(ctx, t, app))
		got := registrationAppRead(ctx, t, db, "bare")
		assert.JSONEq(t, `{}`, string(got.SAML))
		assert.JSONEq(t, `[]`, string(got.ActsAt))
	})

	t.Run("a change keeps what was seen, and its own entity id", func(t *testing.T) {
		_, err := db.Exec(ctx, `UPDATE apps SET last_asked_at_ms = 11, last_renewed_at_ms = 12, last_told_at_ms = 13, telling_fails_since_ms = 14
			WHERE project_id = $1 AND client_id = 'wiki'`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		app := registrationSAMLApp(ctx, "wiki", "acme", "urn:wiki")
		app.LaunchURL, app.LogoURL, app.SignOutURL = "https://a.example.com", "https://b.example.com", "https://c.example.com"
		app.TwoSteps, app.FreshSeconds, app.SessionSeconds, app.UpdatedBy, app.UpdatedAtMs = true, 60, 300, "bob", 2
		app.ActsAt = json.RawMessage(`[{"scopes": ["read"], "resource": "https://api.example.com"}]`)
		require.True(t, put(ctx, t, app))
		app.LastAskedAtMs, app.LastRenewedAtMs, app.LastToldAtMs, app.TellingFailsSinceMs = 11, 12, 13, 14
		assert.Equal(t, app, registrationAppRead(ctx, t, db, "wiki"))
	})

	before := registrationAppRead(ctx, t, db, "wiki")
	t.Run("for another owner is an error", func(t *testing.T) {
		for _, tenantID := range []string{"beta", ""} {
			_, err := apps.Put(ctx, registrationSAMLApp(ctx, "wiki", tenantID, "urn:wiki"))
			require.Error(t, err, tenantID)
			assert.Equal(t, before, registrationAppRead(ctx, t, db, "wiki"), tenantID)
		}
	})

	t.Run("an entity id that is taken", func(t *testing.T) {
		assert.False(t, put(ctx, t, registrationSAMLApp(ctx, "board", "acme", "urn:wiki")), "another app of the company")
		require.True(t, put(ctx, t, registrationSAMLApp(ctx, "board", "acme", "urn:board")))
		assert.False(t, put(ctx, t, registrationSAMLApp(ctx, "board", "acme", "urn:wiki")), "by a change as well")
		assert.JSONEq(t, `{"entity_id": "urn:board"}`, string(registrationAppRead(ctx, t, db, "board").SAML))

		require.True(t, put(ctx, t, registrationSAMLApp(ctx, "own", "", "urn:wiki")), "the project's own are their own")
		assert.False(t, put(ctx, t, registrationSAMLApp(ctx, "own-too", "", "urn:wiki")), "another of the project's own")
		require.True(t, put(ctx, t, registrationSAMLApp(ctx, "own-too", "", "urn:own")))
		assert.True(t, put(other, t, registrationSAMLApp(other, "theirs", "", "urn:wiki")), "another project has names of its own")
	})

	t.Run("another company may have the same entity id", func(t *testing.T) {
		registrationClients(ctx, t, db, "of-beta")
		require.True(t, put(ctx, t, registrationSAMLApp(ctx, "of-beta", "beta", "urn:wiki")))
	})

	t.Run("a session shorter than the table takes", func(t *testing.T) {
		app := registrationApp(ctx, "short", "")
		app.SessionSeconds = 299
		_, err := apps.Put(ctx, app)
		require.ErrorContains(t, err, "session_seconds")
	})
}

func TestAppsSaw(t *testing.T) {
	t.Parallel()
	const at = sessionNow
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationApps(ctx, t, db, "", "wiki", "board")
	registrationApps(other, t, db, "", "wiki")
	saw := func(t *testing.T, what string, atMs int64) identity.App {
		t.Helper()
		require.NoError(t, apps.Saw(ctx, "wiki", what, atMs))
		return registrationAppRead(ctx, t, db, "wiki")
	}

	want := registrationApp(ctx, "wiki", "")
	want.LastAskedAtMs = at
	assert.Equal(t, want, saw(t, store.SeenAsking, at))
	want.LastRenewedAtMs = at + 1
	assert.Equal(t, want, saw(t, store.SeenRenewing, at+1))
	want.LastToldAtMs = at + 2
	assert.Equal(t, want, saw(t, store.SeenTold, at+2))
	assert.Equal(t, registrationApp(ctx, "board", ""), registrationAppRead(ctx, t, db, "board"), "another app stays")
	assert.Equal(t, registrationApp(other, "wiki", ""), registrationAppRead(other, t, db, "wiki"), "another project's stays")

	t.Run("within a minute it is not written again", func(t *testing.T) {
		assert.Equal(t, want, saw(t, store.SeenAsking, at+60_000))
		assert.Equal(t, want, saw(t, store.SeenRenewing, at+60_001))
		assert.Equal(t, want, saw(t, store.SeenTold, at+60_002))
		want.LastAskedAtMs = at + 60_001
		assert.Equal(t, want, saw(t, store.SeenAsking, at+60_001))
	})

	t.Run("told ends the time since when it takes no word", func(t *testing.T) {
		require.NoError(t, apps.TellingFailed(ctx, "wiki", at+60_002))
		want.LastToldAtMs = at + 60_003
		got := saw(t, store.SeenTold, at+60_003)
		assert.Equal(t, want, got)
		assert.Zero(t, got.TellingFailsSinceMs)
	})

	t.Run("a word that came late does not take the time back", func(t *testing.T) {
		require.NoError(t, apps.TellingFailed(ctx, "wiki", at+60_004))
		assert.Equal(t, want, saw(t, store.SeenTold, at))
	})

	require.Error(t, apps.Saw(ctx, "wiki", "slept", at), "a word that is none of the three")
	require.NoError(t, apps.Saw(ctx, "gone", store.SeenTold, at), "an app that is gone")
}

func TestAppsTellingFailed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	registrationApps(ctx, t, db, "", "wiki", "board")
	registrationApps(other, t, db, "", "wiki")

	require.NoError(t, apps.TellingFailed(ctx, "wiki", 100))
	assert.Equal(t, int64(100), registrationAppRead(ctx, t, db, "wiki").TellingFailsSinceMs)
	require.NoError(t, apps.TellingFailed(ctx, "wiki", 200))
	assert.Equal(t, int64(100), registrationAppRead(ctx, t, db, "wiki").TellingFailsSinceMs, "the first time stays")
	require.NoError(t, apps.TellingFailed(ctx, "gone", 100), "an app that is gone")
	assert.Zero(t, registrationAppRead(ctx, t, db, "board").TellingFailsSinceMs)
	assert.Zero(t, registrationAppRead(other, t, db, "wiki").TellingFailsSinceMs)
}

func TestAppsBlind(t *testing.T) {
	t.Parallel()
	const since = sessionNow - 24*3_600_000
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	apps := store.NewApps(db)
	blind := func(ctx context.Context) int {
		t.Helper()
		n, err := apps.Blind(ctx, since)
		require.NoError(t, err)
		return n
	}
	// began adds a session of an app that ended at a time, or that is live where that is 0.
	began := func(ctx context.Context, clientID, name string, beganAtMs, endedAtMs int64) {
		appSessionAdd(ctx, t, db, name, appSessionOf(clientID, "", "alice", name), func(row *store.AppSessionRow) {
			row.BeganAtMs, row.EndedAtMs = beganAtMs, endedAtMs
			if endedAtMs != 0 {
				row.EndedWhy = "expired"
			}
		})
	}

	registrationApps(ctx, t, db, "", "asks", "renews", "told", "quiet", "empty", "left", "new", "lately")
	for _, id := range []string{"asks", "renews", "told", "quiet", "left", "lately"} {
		began(ctx, id, id+"-before", since-1000, since+1000)
	}
	for _, id := range []string{"asks", "renews", "told", "quiet", "new", "lately"} {
		began(ctx, id, id+"-now", sessionNow-1000, 0)
	}
	// What was over before the day began does not count as being inside then.
	began(ctx, "new", "new-long-ago", since-5000, since-1)
	require.NoError(t, apps.Saw(ctx, "asks", store.SeenAsking, since))
	require.NoError(t, apps.Saw(ctx, "renews", store.SeenRenewing, since+1))
	require.NoError(t, apps.Saw(ctx, "told", store.SeenTold, sessionNow))
	require.NoError(t, apps.Saw(ctx, "quiet", store.SeenAsking, since-1))

	// "quiet" last asked before the day, and "lately" never did.
	assert.Equal(t, 2, blind(ctx))
	assert.Zero(t, blind(other))

	registrationApps(other, t, db, "", "long")
	began(other, "long", "long-now", since-1000, 0)
	assert.Equal(t, 1, blind(other), "one session that is live since before")
	assert.Equal(t, 2, blind(ctx), "another project's is not counted here")
}
