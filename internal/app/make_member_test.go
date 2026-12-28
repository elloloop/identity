package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeMember(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "member", makeMember)
	})

	t.Run("the three limits count apart", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, map[string]string{"acme": `{"cooldowns":{"email_send_seconds":60}}`}, func(deps *Deps) {
			deps.Config.RateLimitWindowSeconds = 60
			deps.Config.RateLimitManagedAddressCheckPerTenant = 3
			deps.Config.RateLimitPhoneMatchPerTenant = 2
		})
		ctx, needs := w.in(t, "acme"), peopleNeeds[member.Deps](t, w.member.Service)
		// Each takes all it has for one name, which leaves the others what they have for it.
		limits := []struct {
			name  string
			limit member.Limiter
			most  int
		}{
			{"addresses that are checked", needs.Checks, 3},
			{"phones that are matched", needs.Phones, 2},
			{"links to set an account up", needs.Resets, 1},
		}
		for range 2 {
			for _, l := range limits {
				allowed, err := l.limit.Allow(ctx, "the same name", l.most)
				require.NoError(t, err)
				assert.True(t, allowed, l.name)
			}
			for _, l := range limits {
				allowed, err := l.limit.Allow(ctx, "the same name", 1)
				require.NoError(t, err)
				assert.False(t, allowed, "%s: one more", l.name)
			}
			w.clock.Add(time.Minute.Milliseconds())
		}
	})

	t.Run("a limit that cannot be read lets nothing through", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		allowed, err := setupMails{h}.Allow(servedIn(t, "acme"), "alice@acme.example", 1)
		require.EqualError(t, err, "the context has no sections of a project")
		assert.False(t, allowed)
	})

	t.Run("an address invited to own a project is known", func(t *testing.T) {
		t.Parallel()
		var list service.ProjectMemberStore
		w := newAreasWorld(t, map[string]string{wiringDeveloperProject: `{}`, "acme": `{}`}, func(deps *Deps) {
			deps.Config.ConsoleEnabled, list = true, deps.ProjectMemberStore
		})
		const address = "alice@acme.example"
		w.person(t, wiringDeveloperProject, "alice", address)
		ctx, now := w.in(t, wiringDeveloperProject), w.clock.Load()
		inv := store.UserInvitation{
			ID: "to-own", ProjectID: wiringDeveloperProject, TokenHash: "digest", Email: address, UserID: "alice",
			InvitedBy: ownersByConsole, Role: "member", ExpiresAtMs: now + time.Hour.Milliseconds(), CreatedAtMs: now,
		}
		put, err := store.NewUserInvitations(w.db).Put(ctx, inv)
		require.NoError(t, err)
		require.True(t, put)
		require.NoError(t, list.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
			ProjectID: "acme", Method: service.OwnerAdmissionInvitation, Email: address, UserID: "alice",
			InvitationID: inv.ID, ExpiresAtMs: inv.ExpiresAtMs, CreatedAtMs: now,
		}))

		known := peopleNeeds[member.Deps](t, w.member.Service).Owners
		invited, err := known.Invited(ctx, inv)
		require.NoError(t, err)
		assert.True(t, invited)

		inv.InvitedBy = "bob"
		invited, err = known.Invited(ctx, inv)
		require.NoError(t, err)
		assert.False(t, invited, "an admin's own invitation makes nobody an owner")
	})
}
