package apps

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAnAppAndItsLinesAreReadTogether(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	s := registrationService(db)
	own, alone, ofAcme := openingID("a"), openingID("b"), openingID("c")

	unlined := registrationGood(KindOIDC)
	unlined.Lines = nil
	registrationAdd(ctx, t, s, own, "", unlined)
	for _, line := range []identity.AppAccess{
		openingLine(2, WhoEveryone, "", "Viewer"),
		openingLine(0, WhoHuman, "alice", "Admin"),
		openingLine(1, WhoGroup, "writers", "Editor"),
	} {
		_, err := db.Exec(ctx, `
			INSERT INTO app_access (project_id, client_id, position, who_kind, who, app_role) VALUES ($1, $2, $3, $4, $5, $6)`,
			identity.ProjectOf(ctx).ID, own, line.Position, line.WhoKind, line.Who, line.AppRole)
		require.NoError(t, err)
	}
	require.NoError(t, s.d.Clients.Insert(ctx, registrationRows(ctx, alone, "", unlined).Client))
	registrationAdd(ctx, t, s, ofAcme, "acme", registrationGood(KindOIDC))

	owner := identity.Claims{Kind: identity.ClaimPerson, Role: identity.RoleOwner}
	alice := openingAtHome(openingByPassword())
	opened := func(app Registered, userID string, groups ...string) identity.Opening {
		v := alice
		v.UserID = userID
		return s.Open(app.App, app.Lines, owner, v, groups)
	}

	t.Run("the lines come by their positions", func(t *testing.T) {
		app := registrationRead(ctx, t, s, own)
		require.Len(t, app.Lines, 3)
		for i, role := range []string{"Admin", "Editor", "Viewer"} {
			assert.Equal(t, i, int(app.Lines[i].Position))
			assert.Equal(t, role, app.Lines[i].AppRole)
		}
		assert.Equal(t, "Admin", opened(app, "alice", "writers").AppRole)
		assert.Equal(t, "Editor", opened(app, "bob", "writers").AppRole)
		assert.Equal(t, "Viewer", opened(app, "bob").AppRole)
	})

	t.Run("a client with no app beside it opens for nobody", func(t *testing.T) {
		app := registrationRead(ctx, t, s, alone)
		assert.Empty(t, app.App.TenantID)
		assert.Empty(t, app.Lines)
		o := opened(app, "alice", "writers")
		assert.False(t, o.MayOpen, "nor for an owner of the project")
		assert.False(t, o.Fits)
		assert.Empty(t, o.Door)
	})

	t.Run("a company's app is there for that company alone", func(t *testing.T) {
		app, err := s.owned(ctx, "acme", ofAcme)
		require.NoError(t, err)
		assert.Equal(t, ofAcme, app.Client.ID)
		assert.NotEmpty(t, app.Lines)

		_, want := s.owned(ctx, "acme", openingID("z"))
		ownersRefused(t, want, connect.CodeNotFound, refusal.AppUnknown)
		for name, asked := range map[string][2]string{
			"another company":      {"beta", ofAcme},
			"the project":          {"", ofAcme},
			"an id of a new shape": {"acme", "app-of-acme"},
		} {
			_, err := s.owned(ctx, asked[0], asked[1])
			assert.Equal(t, want, err, name)
		}
	})

	t.Run("from another project none of them is there", func(t *testing.T) {
		for _, id := range []string{own, alone, ofAcme} {
			app, err := s.registered(other, id)
			require.NoError(t, err)
			assert.Nil(t, app)
		}
		_, err := s.owned(other, "acme", ofAcme)
		ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
	})
}
