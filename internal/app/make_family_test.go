package app

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

func TestMakeFamily(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "family", makeFamily)
	})

	t.Run("a ticket from the area of accounts is read here", func(t *testing.T) {
		t.Parallel()
		h, clock := peopleHost(t, store.New(nil), func(deps *Deps) {
			deps.Signer = jwttest.NewSigner(t, "people-test", jwttest.Options{Now: deps.Clock})
		})
		a := peopleAreas(t, h)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme-project"})
		there := peopleNeeds[account.Deps](t, a.account.Service).Tickets
		here := peopleNeeds[family.Deps](t, a.family.Service).Tickets

		ticket, err := there.Mint(ctx, "date_of_birth", "alice", json.RawMessage(`{"way":"password"}`), time.Minute)
		require.NoError(t, err)
		userID, carried, ok, err := here.Read(ctx, "date_of_birth", ticket)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "alice", userID)
		assert.JSONEq(t, `{"way":"password"}`, string(carried))

		_, _, ok, err = here.Read(identity.WithProject(ctx, identity.Project{ID: "beta-project"}), "date_of_birth", ticket)
		require.NoError(t, err)
		assert.False(t, ok, "it is of another project")

		clock.Add(time.Minute.Milliseconds())
		_, _, ok, err = here.Read(ctx, "date_of_birth", ticket)
		require.NoError(t, err)
		assert.False(t, ok, "it is too old by the clock of the host")
	})

	t.Run("the ages of a project that shares the host's are the host's", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil), func(deps *Deps) {
			deps.Config.AgeGateEnabled = true
			deps.Config.AgeGateChildMaxAge, deps.Config.AgeGateAdultAge = 15, 18
		})
		a := peopleAreas(t, h)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme-project"})
		bornMs := hostTime.AddDate(-14, 0, -100).UnixMilli()

		for source, want := range map[string]bool{service.IntegrationSourceHostDefault: true, "": false} {
			child, err := a.family.Age(peopleIn(ctx, identity.Project{}, service.ProjectScope{
				Jurisdictions: service.ProjectJurisdictionsConfig{Source: source},
			}), &bornMs, "")
			require.NoError(t, err)
			assert.Equal(t, want, child, "source %q", source)
		}
	})
}
