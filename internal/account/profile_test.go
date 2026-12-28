package account

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// profileBorn returns the birthday of somebody who is this many years old when the tests begin, and a day.
func profileBorn(years int64) *int64 { return new(profileStart - years*profileYear - profileDay) }

func TestMe(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)

	t.Run("of a session that opens the person's own space", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, identity.User{
			Name: "Alice", AvatarURL: "https://example.com/alice.png", PasswordHash: "the digest of a password",
			DateOfBirthMs: profileBorn(30), Market: "US",
		}, profileEmail("me.alice@example.com"), profilePhone("+15550100"), profileUsername("alice"))
		w.languages.keep(ctx, alice, "de")

		me, err := w.s.Me(w.as(ctx, alice))
		require.NoError(t, err)
		assert.Equal(t, alice, me.User.ID)
		assert.Equal(t, "Alice", me.User.Name)
		assert.Equal(t, "https://example.com/alice.png", me.User.AvatarURL)
		assert.Equal(t, "me.alice@example.com", me.User.Email)
		assert.True(t, me.User.EmailVerified)
		assert.Equal(t, "+15550100", me.User.PhoneNumber)
		assert.Equal(t, "alice", me.User.Username)
		assert.Equal(t, "ADULT", me.User.AgeBand)
		assert.Equal(t, "de", me.Language)
		assert.Empty(t, me.User.PasswordHash, "nobody reads the digest of a password")
	})

	t.Run("of a session that only a company's address opened", func(t *testing.T) {
		t.Parallel()
		bob := w.person(ctx, t, identity.User{Name: "Bob", DateOfBirthMs: profileBorn(12)},
			profileEmail("me.bob@example.com"), profileEmail("me.bob@acme.example"))
		w.languages.keep(ctx, bob, "de")
		shown := identity.User{ID: bob, Name: "Bob", Email: "me.bob@acme.example", EmailVerified: true}

		me, err := w.s.Me(w.asCompany(ctx, shown))
		require.NoError(t, err)
		assert.Equal(t, Me{User: shown}, me, "nothing says that there is another address, an age or a language")
	})

	t.Run("nothing a company's session may not read slips through beside it", func(t *testing.T) {
		t.Parallel()
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail("me.eve@acme.example"))
		me, err := w.s.Me(w.asCompany(ctx, identity.User{ID: eve, Name: "Eve", PasswordHash: "the digest of a password"}))
		require.NoError(t, err)
		assert.Empty(t, me.User.PasswordHash)
	})

	t.Run("of an account a company made", func(t *testing.T) {
		t.Parallel()
		acme := w.company(ctx, t, "Acme", "me.acme.example")
		carol := w.person(ctx, t, identity.User{Name: "Carol", ManagedByTenantID: acme, SetUpAtMs: profileStart - profileDay},
			profileUsername("carol@me.acme.example"))
		me, err := w.s.Me(w.as(ctx, carol))
		require.NoError(t, err)
		assert.Equal(t, acme, me.User.ManagedByTenantID)
		assert.Equal(t, "carol@me.acme.example", me.User.Username)
		assert.Empty(t, me.User.Email)
	})

	t.Run("in the days after an account was got back", func(t *testing.T) {
		t.Parallel()
		dave := w.person(ctx, t, identity.User{Name: "Dave"}, profileEmail("me.dave@example.com"),
			profileEmail("me.dave@beta.example", profileRecovery, func(name *identity.Identifier) {
				name.HoldStartedAtMs = profileStart - profileDay
			}))
		me, err := w.s.Me(w.as(ctx, dave))
		require.NoError(t, err)
		assert.Equal(t, "me.dave@example.com", me.User.Email, "a hold stops changes and hides nothing")
		assert.Equal(t, "me.dave@beta.example", me.User.RecoveryEmail)
	})

	t.Run("of a child", func(t *testing.T) {
		t.Parallel()
		kim := w.person(ctx, t, identity.User{Name: "Kim", DateOfBirthMs: profileBorn(9)}, profileUsername("me-kim"))
		me, err := w.s.Me(w.as(ctx, kim))
		require.NoError(t, err)
		assert.Equal(t, "CHILD", me.User.AgeBand)
		assert.True(t, me.User.IsMinor)
	})

	t.Run("where no language is known", func(t *testing.T) {
		t.Parallel()
		frank := w.person(ctx, t, identity.User{Name: "Frank"}, profileEmail("me.frank@example.com"))
		me, err := w.s.Me(w.as(ctx, frank))
		require.NoError(t, err)
		assert.Empty(t, me.Language)
		assert.Empty(t, me.User.AgeBand, "without a birthday nobody has an age band")
	})

	t.Run("of a session that is not there any more", func(t *testing.T) {
		t.Parallel()
		gone := identity.WithCaller(ctx, identity.Caller{UserID: "somebody", SID: "a session that is over"})
		_, err := w.s.Me(gone)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestUpdateProfile(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)

	for _, tc := range []struct {
		name     string
		change   Profile
		want     Profile
		wantTold int
	}{
		{
			"the name alone",
			Profile{Name: "  Alice   Example "},
			Profile{Name: "Alice Example", AvatarURL: "https://example.com/a.png", Language: "en"},
			1,
		},
		{
			"the picture alone",
			Profile{AvatarURL: "https://example.com/b.png"},
			Profile{Name: "Alice", AvatarURL: "https://example.com/b.png", Language: "en"},
			1,
		},
		{
			"the language alone",
			Profile{Language: "de"},
			Profile{Name: "Alice", AvatarURL: "https://example.com/a.png", Language: "de"},
			0,
		},
		{
			"all at once are told of once",
			Profile{Name: "Al", AvatarURL: "https://example.com/c.png", Language: "de"},
			Profile{Name: "Al", AvatarURL: "https://example.com/c.png", Language: "de"},
			1,
		},
		{
			"nothing",
			Profile{},
			Profile{Name: "Alice", AvatarURL: "https://example.com/a.png", Language: "en"},
			0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			alice := w.person(ctx, t, identity.User{Name: "Alice", AvatarURL: "https://example.com/a.png"})
			w.languages.keep(ctx, alice, "en")
			before := w.account(ctx, t, alice)
			w.passes(1)

			me, err := w.s.UpdateProfile(w.as(ctx, alice), tc.change)
			require.NoError(t, err)
			assert.Equal(t, tc.want, Profile{Name: me.User.Name, AvatarURL: me.User.AvatarURL, Language: me.Language})

			kept := w.account(ctx, t, alice)
			assert.Equal(t, tc.want.Name, kept.Name)
			assert.Equal(t, tc.want.AvatarURL, kept.AvatarURL)
			assert.Len(t, w.events.of(alice), tc.wantTold)
			if tc.wantTold == 0 {
				assert.Equal(t, before.UpdatedAt, kept.UpdatedAt, "nothing about the account was written")
			}
		})
	}

	for _, tc := range []struct {
		name   string
		change Profile
	}{
		{"a name on two lines", Profile{Name: "Alice\nadmin", Language: "de"}},
		{"a picture that is not on https", Profile{Name: "Al", AvatarURL: "http://example.com/a.png"}},
		{"a language the service does not write in", Profile{Name: "Al", AvatarURL: "https://example.com/b.png", Language: "xx"}},
	} {
		t.Run(tc.name+" undoes the rest", func(t *testing.T) {
			t.Parallel()
			alice := w.person(ctx, t, identity.User{Name: "Alice"})
			_, err := w.s.UpdateProfile(w.as(ctx, alice), tc.change)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)

			kept := w.account(ctx, t, alice)
			assert.Equal(t, "Alice", kept.Name)
			assert.Empty(t, kept.AvatarURL)
			assert.Empty(t, w.events.of(alice))
			language, err := w.languages.Of(ctx, alice)
			require.NoError(t, err)
			assert.Empty(t, language)
		})
	}

	t.Run("the picture of a child is dropped while the name is kept", func(t *testing.T) {
		t.Parallel()
		kim := w.person(ctx, t, identity.User{Name: "Kim", DateOfBirthMs: profileBorn(9)}, profileUsername("update-kim"))
		me, err := w.s.UpdateProfile(w.as(ctx, kim), Profile{Name: "Kimmy", AvatarURL: "https://example.com/kim.png"})
		require.NoError(t, err)
		assert.Equal(t, "Kimmy", me.User.Name)
		assert.Empty(t, w.account(ctx, t, kim).AvatarURL)

		dropped := w.logs.FilterMessage("profile_picture_dropped").All()
		require.Len(t, dropped, 1)
		assert.Equal(t, map[string]any{"user_id": kim}, dropped[0].ContextMap(), "the log has no address of the picture")
	})

	t.Run("the same name twice is told of once", func(t *testing.T) {
		t.Parallel()
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		for range 2 {
			_, err := w.s.UpdateProfile(w.as(ctx, bob), Profile{Name: "Robert"})
			require.NoError(t, err)
		}
		assert.Equal(t, []string{eventUpdated}, w.events.of(bob))
	})

	for _, tc := range []struct {
		name   string
		who    identity.User
		code   connect.Code
		reason refusal.Reason
	}{
		{"an account that waits for its deletion", identity.User{
			Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: profileStart + profileDay,
		}, connect.CodeFailedPrecondition, refusal.AccountDeletionWaits},
		{
			"an account out of use",
			identity.User{Status: identity.StatusDeactivated},
			connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
		{
			"a non-human identity",
			identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: "its owner"},
			connect.CodePermissionDenied, refusal.AccountNotHuman,
		},
	} {
		t.Run(tc.name+" is not changed", func(t *testing.T) {
			t.Parallel()
			tc.who.Name = "Before"
			who := w.person(ctx, t, tc.who)
			_, err := w.s.UpdateProfile(w.as(ctx, who), Profile{Name: "After"})
			requireProfileRefusal(t, err, tc.code, tc.reason)
			assert.Equal(t, "Before", w.account(ctx, t, who).Name)
		})
	}

	t.Run("a session a company opened changes the name and reads no more by it", func(t *testing.T) {
		t.Parallel()
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail("update.eve@example.com"))
		shown := identity.User{ID: eve, Name: "Eva", Email: "update.eve@acme.example"}
		me, err := w.s.UpdateProfile(w.asCompany(ctx, shown), Profile{Name: "Eva"})
		require.NoError(t, err)
		assert.Equal(t, Me{User: shown}, me)
		assert.Equal(t, "Eva", w.account(ctx, t, eve).Name)
	})
}

func TestShow(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	alice := w.person(ctx, t, identity.User{Name: "Alice"})
	undone := assert.AnError
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, w.s.show(ctx, w.account(ctx, t, alice), "Al", "https://example.com/a.png"))
		return undone
	})
	require.ErrorIs(t, err, undone)
	assert.Equal(t, "Alice", w.account(ctx, t, alice).Name)
	assert.Empty(t, w.events.of(alice), "nobody hears of a change that did not happen")
}
