package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// consentPut keeps what somebody agreed to for an app at a revision, and returns the row.
func consentPut(ctx context.Context, t *testing.T, db *store.DB, userID, clientID string, revision int64, scopes ...string) store.OIDCConsent {
	t.Helper()
	row := store.OIDCConsent{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, ClientID: clientID, ClientRevision: revision, Scopes: scopes,
		GrantedAtMs: sessionNow + revision,
	}
	require.NoError(t, store.NewOIDCConsents(db).Put(ctx, row))
	return row
}

func TestOIDCConsentsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	app, another := requestApp(ctx, t, db), requestApp(ctx, t, db)
	there := consentPut(ctx, t, db, "alice", app, 1, "openid", "email")

	for _, tc := range []struct {
		name             string
		ctx              context.Context
		userID, clientID string
		want             *store.OIDCConsent
	}{
		{name: "there", ctx: ctx, userID: "alice", clientID: app, want: &there},
		{name: "none for the app", ctx: ctx, userID: "alice", clientID: another},
		{name: "another person's", ctx: ctx, userID: "bob", clientID: app},
		{name: "another project's", ctx: storetest.Project(t, db), userID: "alice", clientID: app},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewOIDCConsents(db).Get(tc.ctx, tc.userID, tc.clientID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestOIDCConsentsPut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	consents, app := store.NewOIDCConsents(db), requestApp(ctx, t, db)
	kept := func() store.OIDCConsent {
		row, err := consents.Get(ctx, "alice", app)
		require.NoError(t, err)
		require.NotNil(t, row)
		return *row
	}

	first := consentPut(ctx, t, db, "alice", app, 2, "openid")
	assert.Equal(t, first, kept())

	more := consentPut(ctx, t, db, "alice", app, 2, "openid", "email")
	assert.Equal(t, more, kept(), "more of the same revision takes its place")

	later := consentPut(ctx, t, db, "alice", app, 3, "openid")
	assert.Equal(t, later, kept(), "a later revision takes its place")

	consentPut(ctx, t, db, "alice", app, 2, "openid", "email", "groups")
	assert.Equal(t, later, kept(), "an older revision changes nothing")

	require.Error(t, consents.Put(ctx, store.OIDCConsent{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: "alice", ClientID: "oidc_none", ClientRevision: 1, Scopes: []string{"openid"},
	}), "an app that is gone")
}

func TestOIDCConsentsDropGone(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	consents, app, there := store.NewOIDCConsents(db), requestApp(ctx, t, db), storetest.AccountID(ctx, 1)
	consentPut(ctx, t, db, there, app, 1, "openid")
	for _, gone := range []string{"gone-1", "gone-2", "gone-3"} {
		consentPut(ctx, t, db, gone, app, 1, "openid")
	}
	other := storetest.Project(t, db)
	consentPut(other, t, db, "gone-1", requestApp(other, t, db), 1, "openid")

	people := func(ctx context.Context) []string {
		ids, err := store.All[string](ctx, db, `SELECT user_id FROM oidc_consents WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return ids
	}
	for _, step := range []struct{ limit, dropped, left int }{
		{limit: 2, dropped: 2, left: 2},
		{limit: 2, dropped: 1, left: 1},
		{limit: 2, dropped: 0, left: 1},
	} {
		dropped, err := consents.DropGone(ctx, step.limit)
		require.NoError(t, err)
		assert.Equal(t, step.dropped, dropped)
		assert.Len(t, people(ctx), step.left)
	}
	assert.Equal(t, []string{there}, people(ctx), "one of an account that exists stays")
	assert.Equal(t, []string{"gone-1"}, people(other), "another project's stays")
}
