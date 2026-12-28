package apps

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// registrationService is the service with the three stores of a registration.
func registrationService(db *store.DB) *Service {
	return New(Deps{DB: db, Clients: store.NewOIDCClients(db), Apps: store.NewApps(db), Lines: store.NewAppLines(db)})
}

// registrationRows are the rows of a new confidential client's registration.
func registrationRows(ctx context.Context, id, tenantID string, r Registration) Registered {
	return rows(Registered{Client: store.OIDCClient{
		ProjectID: identity.ProjectOf(ctx).ID, ID: id, Type: store.ClientConfidential, SecretHash: "the digest of " + id,
		Revision: 1, CreatedAtMs: 1000, SecretRotatedAtMs: 1000,
	}}, r, tenantID, "alice", 1000)
}

// registrationAdd writes a new registration, as whoever adds an app does.
func registrationAdd(ctx context.Context, t *testing.T, s *Service, id, tenantID string, r Registration) Registered {
	t.Helper()
	added := registrationRows(ctx, id, tenantID, r)
	require.NoError(t, s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.d.Clients.Insert(ctx, added.Client); err != nil {
			return err
		}
		put, err := s.d.Apps.Put(ctx, added.App)
		if err != nil {
			return err
		}
		assert.True(t, put, id)
		return s.d.Lines.Replace(ctx, id, added.Lines)
	}))
	return added
}

// registrationRead reads an app that has to be there.
func registrationRead(ctx context.Context, t *testing.T, s *Service, id string) Registered {
	t.Helper()
	got, err := s.registered(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, got, id)
	return *got
}

func TestAnAppKeepsEverySettingItWasGiven(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	s := registrationService(db)

	for _, kind := range []string{KindOIDC, KindSAML, KindGate} {
		r := registrationGood(kind)
		require.NoError(t, check(r, store.ClientConfidential, "acme", registrationMost, registrationMarkHosts), kind)
		added := registrationAdd(ctx, t, s, kind, "acme", r)
		got := registrationRead(ctx, t, s, kind)
		assert.Equal(t, added.Client, got.Client, kind)
		assert.Equal(t, added.Lines, got.Lines, kind)
		assert.JSONEq(t, string(added.App.SAML), string(got.App.SAML), kind)
		assert.Equal(t, r, registrationBack(t, got), kind)
		assert.JSONEq(t, string(added.App.ActsAt), string(got.App.ActsAt), kind)
		// The table keeps the same settings, in an order of its own.
		got.App.SAML, got.App.ActsAt = added.App.SAML, added.App.ActsAt
		assert.Equal(t, added.App, got.App, kind)
	}

	t.Run("replaced by one with two lines", func(t *testing.T) {
		before := registrationRead(ctx, t, s, KindOIDC)
		r := registrationGood(KindOIDC)
		r.Name, r.RedirectURIs, r.TwoSteps, r.FreshSeconds = "Pages", []string{"https://wiki.example.com/new"}, false, 0
		r.Lines = []identity.AppAccess{{WhoKind: WhoGroup, Who: "deck"}, {WhoKind: WhoHuman, Who: "bob", AppRole: "Editor"}}
		changed := rows(before, r, "acme", "bob", 2000)
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			written, err := s.d.Clients.Change(ctx, changed.Client, before.Client.Revision)
			require.NoError(t, err)
			assert.True(t, written)
			put, err := s.d.Apps.Put(ctx, changed.App)
			require.NoError(t, err)
			assert.True(t, put)
			return s.d.Lines.Replace(ctx, KindOIDC, changed.Lines)
		}))
		got := registrationRead(ctx, t, s, KindOIDC)
		assert.Equal(t, r, registrationBack(t, got))
		require.Len(t, got.Lines, 2)
		assert.Equal(t, int32(0), got.Lines[0].Position)
		assert.Equal(t, int32(1), got.Lines[1].Position)
		assert.Equal(t, before.Client.Revision+1, got.Client.Revision)
		assert.Equal(t, "bob", got.App.UpdatedBy)
	})

	t.Run("an entity id is one app's of its owner", func(t *testing.T) {
		second := registrationRows(ctx, "second", "acme", registrationGood(KindSAML))
		require.NoError(t, s.d.Clients.Insert(ctx, second.Client))
		put, err := s.d.Apps.Put(ctx, second.App)
		require.NoError(t, err)
		assert.False(t, put)
		app, err := s.d.Apps.Get(ctx, "second")
		require.NoError(t, err)
		assert.Nil(t, app)

		registrationAdd(ctx, t, s, "betas", "beta", registrationGood(KindSAML))
		assert.Equal(t, "beta", registrationRead(ctx, t, s, "betas").App.TenantID, "another company's may have the same")
		registrationAdd(ctx, t, s, "own", "", registrationGood(KindSAML))
		assert.Empty(t, registrationRead(ctx, t, s, "own").App.TenantID, "and so may the project's own")
		registrationAdd(other, t, s, "second", "", registrationGood(KindSAML))
		assert.Equal(t, KindSAML, registrationRead(other, t, s, "second").App.Kind, "and another project's")
	})

	t.Run("an app never changes hands", func(t *testing.T) {
		app := registrationRows(ctx, KindGate, "beta", registrationGood(KindGate)).App
		_, err := s.d.Apps.Put(ctx, app)
		require.Error(t, err)
		assert.Equal(t, "acme", registrationRead(ctx, t, s, KindGate).App.TenantID)
	})
}

func TestLinesFollowThePeopleAndGroupsTheyName(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	s := registrationService(db)
	alice := identity.AppAccess{WhoKind: WhoHuman, Who: "alice", AppRole: "Editor"}
	bob := identity.AppAccess{WhoKind: WhoHuman, Who: "bob"}
	crew := identity.AppAccess{WhoKind: WhoGroup, Who: "crew"}
	deck := identity.AppAccess{WhoKind: WhoGroup, Who: "deck"}
	everyone := identity.AppAccess{WhoKind: WhoEveryone}
	moved := identity.AppAccess{WhoKind: WhoHuman, Who: "alice-2", AppRole: "Editor"}
	add := func(id, tenantID string, lines ...identity.AppAccess) {
		r := registrationGood(KindOIDC)
		r.Lines = lines
		registrationAdd(ctx, t, s, id, tenantID, r)
	}
	// want compares the lines of the three apps, in their order and whatever their positions.
	want := func(when string, lines map[string][]identity.AppAccess) {
		t.Helper()
		for id, want := range lines {
			var got []identity.AppAccess
			for _, line := range registrationRead(ctx, t, s, id).Lines {
				got = append(got, identity.AppAccess{WhoKind: line.WhoKind, Who: line.Who, AppRole: line.AppRole})
			}
			assert.Equal(t, want, got, "%s: %s", id, when)
		}
	}
	add("of-acme", "acme", bob, alice, crew, everyone)
	add("of-beta", "beta", crew, alice, deck, bob)
	add("own", "", alice, crew, everyone)

	require.NoError(t, s.d.Lines.DropHuman(ctx, "acme", "alice"))
	want("Alice left Acme", map[string][]identity.AppAccess{
		"of-acme": {bob, crew, everyone},
		"of-beta": {crew, alice, deck, bob},
		"own":     {alice, crew, everyone},
	})

	require.NoError(t, s.d.Lines.MoveHuman(ctx, "alice", "alice-2"))
	want("the account was merged into the other one", map[string][]identity.AppAccess{
		"of-acme": {bob, crew, everyone},
		"of-beta": {crew, moved, deck, bob},
		"own":     {moved, crew, everyone},
	})

	require.NoError(t, s.d.Lines.DropGroup(ctx, "crew"))
	want("the group was deleted", map[string][]identity.AppAccess{
		"of-acme": {bob, everyone},
		"of-beta": {moved, deck, bob},
		"own":     {moved, everyone},
	})
}
