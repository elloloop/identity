package account

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestSetMarket(t *testing.T) {
	t.Parallel()

	t.Run("another one, and the same again writes one line", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", Market: "US", DateOfBirthMs: profileBorn(30)})
		for _, typed := range []string{"IN", "IN", " in "} {
			me, err := w.s.SetMarket(w.as(ctx, alice), typed)
			require.NoError(t, err)
			assert.Equal(t, "IN", me.User.Market)
			assert.Equal(t, "ADULT", me.User.AgeBand)
		}
		assert.Equal(t, "IN", w.account(ctx, t, alice).Market)

		lines := w.lines(ctx, t, auditMarketChanged)
		require.Len(t, lines, 1)
		assert.True(t, lines[0].Success)
		assert.Equal(t, alice, lines[0].Actor)
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, `{"old_market": "US", "new_market": "IN"}`, string(lines[0].Details))
	})

	t.Run("somebody who has none yet", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		me, err := w.s.SetMarket(w.as(ctx, bob), "US")
		require.NoError(t, err)
		assert.Equal(t, "US", me.User.Market)
		assert.Empty(t, me.User.AgeBand, "a market says nothing of somebody without a birthday")
	})

	for name, market := range map[string]string{"one nobody knows": "ZZ", "none": ""} {
		t.Run(name+" is refused", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, identity.User{Name: "Alice", Market: "US"})
			_, err := w.s.SetMarket(w.as(ctx, alice), market)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
			assert.Equal(t, "US", w.account(ctx, t, alice).Market)
			assert.Empty(t, w.lines(ctx, t, auditMarketChanged))
		})
	}

	t.Run("somebody in a guardian's care is refused, and that they tried stays in the audit list", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		kim := w.person(ctx, t, identity.User{Name: "Kim", Market: "IN", DateOfBirthMs: profileBorn(15)}, profileUsername("kim"))
		w.family.cares(kim)
		_, err := w.s.SetMarket(w.as(ctx, kim), "US")
		requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.AccountUnderGuardians)

		kept := w.account(ctx, t, kim)
		assert.Equal(t, "IN", kept.Market)
		assert.Equal(t, identity.StatusActive, kept.Status)
		lines := w.lines(ctx, t, auditMarketChanged)
		require.Len(t, lines, 1)
		assert.False(t, lines[0].Success)
		assert.Equal(t, kim, lines[0].Actor)
		assert.JSONEq(t, `{"step": "under_guardianship", "new_market": "US"}`, string(lines[0].Details))
	})

	t.Run("a market whose line makes the holder a child", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		lee := w.person(ctx, t, identity.User{Name: "Lee", Market: "US", DateOfBirthMs: profileBorn(15)})
		call := w.as(ctx, lee)
		me, err := w.s.SetMarket(call, "IN")
		require.NoError(t, err)
		assert.Equal(t, "CHILD", me.User.AgeBand)
		assert.Equal(t, identity.StatusPendingParentalConsent, me.User.Status)
		assert.Equal(t, identity.StatusPendingParentalConsent, w.account(ctx, t, lee).Status)
		assert.Contains(t, w.events.of(lee), eventDeactivated, "whoever listens takes the access away")

		// Back again is no way around the parent.
		_, err = w.s.SetMarket(call, "US")
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
		assert.Equal(t, "IN", w.account(ctx, t, lee).Market)
	})

	t.Run("a market in which the holder is a child no more", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		eli := w.person(ctx, t, identity.User{Name: "Eli", Market: "IN", DateOfBirthMs: profileBorn(15)})
		w.family.consents(eli)
		me, err := w.s.SetMarket(w.as(ctx, eli), "US")
		require.NoError(t, err)
		assert.Equal(t, "TEEN", me.User.AgeBand)
		assert.Equal(t, identity.StatusActive, me.User.Status)
		assert.NotContains(t, w.events.of(eli), eventDeactivated)
	})

	t.Run("a child whose parent agreed already goes on", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		noa := w.person(ctx, t, identity.User{Name: "Noa", Market: "US", DateOfBirthMs: profileBorn(15)})
		w.family.consents(noa)
		me, err := w.s.SetMarket(w.as(ctx, noa), "IN")
		require.NoError(t, err)
		assert.Equal(t, "CHILD", me.User.AgeBand)
		assert.Equal(t, identity.StatusActive, me.User.Status)
	})

	t.Run("the same market finishes a call that broke off before it asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		pat := w.person(ctx, t, identity.User{Name: "Pat", Market: "IN", DateOfBirthMs: profileBorn(15)})
		_, err := w.s.SetMarket(w.as(ctx, pat), "IN")
		require.NoError(t, err)
		assert.Equal(t, identity.StatusPendingParentalConsent, w.account(ctx, t, pat).Status)
		assert.Equal(t, []string{eventDeactivated}, w.events.of(pat))
		assert.Empty(t, w.lines(ctx, t, auditMarketChanged))
	})

	for _, tc := range []struct {
		name   string
		who    identity.User
		code   connect.Code
		reason refusal.Reason
	}{
		{
			"a non-human identity",
			identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: "its owner"},
			connect.CodePermissionDenied, refusal.AccountNotHuman,
		},
		{"an account that waits for its deletion", identity.User{
			Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: profileStart + profileDay,
		}, connect.CodeFailedPrecondition, refusal.AccountDeletionWaits},
		{
			"an account out of use",
			identity.User{Status: identity.StatusDeactivated},
			connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			tc.who.Name, tc.who.Market = "Reports", "US"
			who := w.person(ctx, t, tc.who)
			_, err := w.s.SetMarket(w.as(ctx, who), "IN")
			requireProfileRefusal(t, err, tc.code, tc.reason)
			assert.Equal(t, "US", w.account(ctx, t, who).Market)
		})
	}
}
