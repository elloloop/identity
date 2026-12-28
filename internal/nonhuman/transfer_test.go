package nonhuman

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

func TestTransfer(t *testing.T) {
	t.Parallel()

	t.Run("offered, and its owner's until it is accepted", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		sid := b.session(ctx, t, k, "")

		offered, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, " "+carol+" ")
		require.NoError(t, err)

		assert.Equal(t, carol, offered.PendingOwnerUserID)
		assert.Equal(t, alice, offered.OwnerUserID)
		assert.Equal(t, b.row(ctx, t, id), offered.NonHumanAccount, "the answer is what the tables have")
		assert.Equal(t, []string{ownersOpen}, b.why(ctx, t, sid))
		require.NoError(t, b.renews(ctx, k, sid))
		_, err = b.signsIn(ctx, k, "")
		require.NoError(t, err)

		assert.Equal(t, []string{"user.updated"}, b.heard(id))
		line := b.line(ctx, t, audit.EventNonHumanIdentityTransferRequested)
		assert.Equal(t, id, line.Target)
		assert.Equal(t, map[string]any{"owner_user_id": alice, "pending_owner_user_id": carol}, ownersDetails(t, line))
	})

	t.Run("offered to another", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol, dana := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.person(ctx, t, "dana")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)

		offered, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, dana)
		require.NoError(t, err)

		assert.Equal(t, dana, offered.PendingOwnerUserID)
		assert.Equal(t, dana, b.row(ctx, t, id).PendingOwnerUserID)
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityTransferRequested)
		require.Len(t, lines, 2)
		assert.Equal(t, map[string]any{
			"owner_user_id": alice, "pending_owner_user_id": dana, "replaced_pending_owner_user_id": carol,
		}, ownersDetails(t, lines[0]))
	})

	t.Run("the offer that waits, made again, which changes nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)
		before := b.row(ctx, t, id)

		same, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, carol)
		require.NoError(t, err)

		assert.Equal(t, before, same.NonHumanAccount)
		assert.Equal(t, before, b.row(ctx, t, id))
		assert.Equal(t, []string{"user.updated"}, b.heard(id), "that of the first offer")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityTransferRequested)
		require.Len(t, lines, 2)
		assert.ElementsMatch(t, []map[string]any{
			{"owner_user_id": alice, "pending_owner_user_id": carol},
			{"owner_user_id": alice, "pending_owner_user_id": carol, "unchanged": true},
		}, []map[string]any{ownersDetails(t, lines[0]), ownersDetails(t, lines[1])})
	})

	t.Run("to its owner, which changes nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)
		before := b.row(ctx, t, id)

		same, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, alice)
		require.NoError(t, err)

		assert.Equal(t, carol, same.PendingOwnerUserID, "the offer waits on")
		assert.Equal(t, before, b.row(ctx, t, id))
		assert.Equal(t, []string{"user.updated"}, b.heard(id), "that of the offer")
		assert.Equal(t, map[string]any{"owner_user_id": alice, "unchanged": true},
			ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityTransferred)))
	})

	t.Run("to whoever may not own one, with the same answer for all", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		unfit := map[string]string{"nobody": "nobody", "a non-human": b.owned(ctx, t, alice, "backup")}
		for name, what := range map[string]string{
			"deactivated": `status = 'deactivated'`,
			"anonymous":   `is_anonymous = true`,
			"merged":      `merged_into_user_id = 'somebody else'`,
			"a guest":     `role = 'guest'`,
		} {
			unfit[name] = b.person(ctx, t, name)
			b.becomes(ctx, t, unfit[name], what)
		}
		unfit["a child in a guardian's care"] = b.person(ctx, t, "chris")
		b.tied(ctx, t, alice, unfit["a child in a guardian's care"])
		for name, toID := range unfit {
			_, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, toID)
			said := ownersRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanOwnerUnfit)
			assert.Equal(t, "the owner must be an active human account in this project, no guest of it, and in no guardian's care", said, name)
		}
		_, err := b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, "  ")
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		assert.Empty(t, b.row(ctx, t, id).PendingOwnerUserID)
		assert.Empty(t, b.heard(id))
	})

	t.Run("one nobody owns, at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		sid := b.session(ctx, t, k, "")
		b.gone(ctx, t, alice)
		require.NotZero(t, b.row(ctx, t, id).UnownedSinceMs)

		given, err := b.Transfer(ownersConsole(ctx), SurfaceProject, id, carol)
		require.NoError(t, err)

		assert.Equal(t, carol, given.OwnerUserID)
		assert.Equal(t, b.row(ctx, t, id), given.NonHumanAccount)
		assert.Zero(t, given.UnownedSinceMs)
		assert.Equal(t, []string{RevokedOwner}, b.revokedFor(ctx, t, k))
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		assert.Equal(t, map[string]any{
			"owner_user_id": carol, "previous_owner_user_id": alice, "revoked_key_ids": []any{k.id}, "orphan": true,
		}, ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityTransferred)))
	})

	t.Run("one nobody owns, to a child who gets a guardian at that moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, carol, chris := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.person(ctx, t, "chris")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		b.gone(ctx, t, alice)

		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			// So it is where somebody consents for a child: both accounts are locked, and then the two are tied.
			if _, err := store.NewUsers(b.db).Lock(ctx, carol, chris); err != nil {
				return err
			}
			_, err := store.NewGuardians(b.db).Add(ctx, carol, chris, b.clock.Load())
			return err
		}, func(ctx context.Context) error {
			_, err := b.Transfer(ownersConsole(ctx), SurfaceProject, id, chris)
			return err
		})

		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanOwnerUnfit)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		assert.NotZero(t, b.row(ctx, t, id).UnownedSinceMs)
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
	})

	t.Run("one nobody owns, to a person who has as many as they may", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.MaxPerOwner = 1
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		b.owned(ctx, t, carol, "carols")
		b.gone(ctx, t, alice)

		_, err := b.Transfer(ownersConsole(ctx), SurfaceProject, id, carol)
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
	})

	t.Run("a company's own, by nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		acme, bob, carol := b.company(ctx, t, "acme"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
		b.place(ctx, t, acme, bob, identity.RoleOwner)
		id := b.companys(ctx, t, acme, "deploy")
		for surface, caller := range map[Surface]context.Context{
			SurfaceOwn:      ownersCaller(ctx, bob, ownersInside(acme, identity.RoleOwner)),
			SurfaceProject:  ownersConsole(ctx),
			SurfaceOperator: ownersOperator(ctx),
		} {
			_, err := b.Transfer(caller, surface, id, carol)
			ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		}
		assert.Empty(t, b.row(ctx, t, id).PendingOwnerUserID)
	})
}

// ownersNoGuardians is what says who is in whose care, on a day it cannot.
type ownersNoGuardians struct{ identity.Guardians }

func (ownersNoGuardians) Managed(context.Context, string) (bool, error) { return false, assert.AnError }

func TestAccept(t *testing.T) {
	t.Parallel()

	t.Run("its keys and sessions stop, and a new key works", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		one, two := b.key(ctx, t, id, alice), b.key(ctx, t, id, alice)
		sid := b.session(ctx, t, one, "")
		b.offers(ctx, t, alice, id, carol)

		mine, err := b.Accept(ownersCaller(ctx, carol), id)
		require.NoError(t, err)

		assert.Equal(t, carol, mine.OwnerUserID)
		assert.Empty(t, mine.PendingOwnerUserID)
		assert.Equal(t, b.row(ctx, t, id), mine.NonHumanAccount)
		assert.Equal(t, []string{RevokedOwner, RevokedOwner}, b.revokedFor(ctx, t, one, two))
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		_, err = b.signsIn(ctx, one, "")
		assert.Equal(t, string(refusal.KeyStopped), ownersReason(err))
		_, err = b.signsIn(ctx, b.key(ctx, t, id, carol), "")
		require.NoError(t, err)

		assert.Equal(t, []string{"user.updated", "user.updated"}, b.heard(id), "that of the offer and that of the change")
		heard := b.keysHeard()
		require.Len(t, heard, 1)
		assert.Equal(t, eventKeyRevoked, heard[0].Type)
		assert.Equal(t, carol, heard[0].UserID)
		assert.Equal(t, id, heard[0].NonHumanID)
		assert.Equal(t, 2, heard[0].Count)
		details := ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityTransferred))
		assert.ElementsMatch(t, []any{one.id, two.id}, details["revoked_key_ids"])
		assert.Equal(t, carol, details["owner_user_id"])
		assert.Equal(t, alice, details["previous_owner_user_id"])
		assert.NotContains(t, details, "orphan")
	})

	t.Run("somebody else's offer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol, dana := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.person(ctx, t, "dana")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)
		for name, caller := range map[string]context.Context{
			"another person": ownersCaller(ctx, dana),
			"its owner":      ownersCaller(ctx, alice),
			"staff":          ownersCaller(ctx, dana, ownersStaff),
			"nobody":         ownersProgram(ctx),
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.Accept(caller, id)
				ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
			})
		}
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		assert.Equal(t, carol, b.row(ctx, t, id).PendingOwnerUserID)
	})

	for since, becomes := range map[string]string{
		"was switched off":              `status = 'deactivated'`,
		"became a guest of the project": `role = 'guest'`,
	} {
		t.Run("by somebody who "+since+" since", func(t *testing.T) {
			t.Parallel()
			b, ctx := newOwnersBench(t)
			alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
			id := b.owned(ctx, t, alice, "deploy")
			b.offers(ctx, t, alice, id, carol)
			b.becomes(ctx, t, carol, becomes)
			_, err := b.Accept(ownersCaller(ctx, carol), id)
			ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOwnerUnfit)
			assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		})
	}

	t.Run("by a child who got a guardian since", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, chris := b.person(ctx, t, "alice"), b.person(ctx, t, "chris")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, chris)
		b.tied(ctx, t, b.person(ctx, t, "carol"), chris)
		_, err := b.Accept(ownersCaller(ctx, chris), id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOwnerUnfit)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
	})

	t.Run("while nobody can say whose child somebody is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)
		b.d.Guardians = ownersNoGuardians{}
		_, err := b.Accept(ownersCaller(ctx, carol), id)
		require.ErrorIs(t, err, assert.AnError)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
	})

	t.Run("taken back at that moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		b.offers(ctx, t, alice, id, carol)

		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			_, err := b.Cancel(ownersCaller(ctx, alice), id)
			return err
		}, func(ctx context.Context) error {
			_, err := b.Accept(ownersCaller(ctx, carol), id)
			return err
		})

		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
	})

	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.key(ctx, t, id, alice)
		b.offers(ctx, t, alice, id, carol)

		accept := func() error {
			_, err := b.Accept(ownersCaller(ctx, carol), id)
			return err
		}
		errs := ownersAtOnce(accept, accept)

		assert.ElementsMatch(t, []string{"", string(refusal.NamedIdentityUnknown)},
			[]string{ownersReason(errs[0]), ownersReason(errs[1])})
		assert.Equal(t, carol, b.row(ctx, t, id).OwnerUserID)
		assert.Len(t, b.keysHeard(), 1)
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityTransferred), 1)
	})

	t.Run("by somebody who has as many as they may", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.MaxPerOwner = 1
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		b.owned(ctx, t, carol, "carols")
		b.offers(ctx, t, alice, id, carol)

		_, err := b.Accept(ownersCaller(ctx, carol), id)
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)
		assert.Equal(t, carol, b.row(ctx, t, id).PendingOwnerUserID, "the offer waits until Carol has room for it")
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
	})

	t.Run("its places stay, and stand with the new owner", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.company(ctx, t, "acme")
		id := b.owned(ctx, t, alice, "deploy")
		for _, userID := range []string{alice, carol, id} {
			b.place(ctx, t, acme, userID, identity.RoleMember)
		}
		require.NoError(t, b.stops(ctx, acme, carol, ownersSuspended))
		b.offers(ctx, t, alice, id, carol)
		_, err := b.Accept(ownersCaller(ctx, carol), id)
		require.NoError(t, err)

		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id))
		k := b.key(ctx, t, id, carol)
		_, err = b.signsIn(ctx, k, acme)
		assert.Equal(t, string(refusal.NonHumanOwnerOut), ownersReason(err))
		require.NoError(t, b.changes(ctx, acme, carol, ownersIn))
		_, err = b.signsIn(ctx, k, acme)
		require.NoError(t, err)
	})
}

func TestDecline(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	alice, carol, dana := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.person(ctx, t, "dana")
	id := b.owned(ctx, t, alice, "deploy")
	k := b.key(ctx, t, id, alice)
	b.offers(ctx, t, alice, id, carol)

	_, err := b.Decline(ownersCaller(ctx, dana), id)
	ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
	assert.Equal(t, carol, b.row(ctx, t, id).PendingOwnerUserID, "only Carol turns it down")

	declined, err := b.Decline(ownersCaller(ctx, carol), id)
	require.NoError(t, err)
	assert.Empty(t, declined.PendingOwnerUserID)
	assert.Equal(t, b.row(ctx, t, id), declined.NonHumanAccount)
	assert.Equal(t, alice, declined.OwnerUserID)
	assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
	line := b.line(ctx, t, audit.EventNonHumanIdentityTransferDeclined)
	assert.Equal(t, carol, line.Actor)
	assert.Equal(t, map[string]any{"owner_user_id": alice, "pending_owner_user_id": carol}, ownersDetails(t, line))

	_, err = b.Decline(ownersCaller(ctx, carol), id)
	ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
	assert.Equal(t, []string{"user.updated", "user.updated"}, b.heard(id))
}

func TestCancel(t *testing.T) {
	t.Parallel()

	t.Run("offered, and then not any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)

		_, err := b.Cancel(ownersCaller(ctx, carol), id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)

		taken, err := b.Cancel(ownersCaller(ctx, alice), id)
		require.NoError(t, err)
		assert.Empty(t, taken.PendingOwnerUserID)
		assert.Equal(t, b.row(ctx, t, id), taken.NonHumanAccount)
		_, err = b.Accept(ownersCaller(ctx, carol), id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)

		again, err := b.Cancel(ownersCaller(ctx, alice), id)
		require.NoError(t, err)
		assert.Equal(t, taken, again)
		assert.Equal(t, []string{"user.updated", "user.updated"}, b.heard(id), "taking back nothing is no event")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityTransferCancelled)
		require.Len(t, lines, 2)
		details := []map[string]any{ownersDetails(t, lines[0]), ownersDetails(t, lines[1])}
		assert.ElementsMatch(t, []map[string]any{
			{"owner_user_id": alice, "unchanged": true},
			{"owner_user_id": alice, "pending_owner_user_id": carol},
		}, details)
	})

	t.Run("accepted at that moment, where one wins", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.offers(ctx, t, alice, id, carol)

		errs := ownersAtOnce(func() error {
			_, err := b.Cancel(ownersCaller(ctx, alice), id)
			return err
		}, func() error {
			_, err := b.Accept(ownersCaller(ctx, carol), id)
			return err
		})

		assert.ElementsMatch(t, []string{"", string(refusal.NamedIdentityUnknown)},
			[]string{ownersReason(errs[0]), ownersReason(errs[1])})
		who, owner := b.row(ctx, t, id), alice
		if errs[0] != nil {
			owner = carol
		}
		assert.Equal(t, owner, who.OwnerUserID)
		assert.Empty(t, who.PendingOwnerUserID)
	})

	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		acme, bob := b.company(ctx, t, "acme"), b.person(ctx, t, "bob")
		b.place(ctx, t, acme, bob, identity.RoleOwner)
		id := b.companys(ctx, t, acme, "deploy")
		_, err := b.Cancel(ownersCaller(ctx, bob, ownersInside(acme, identity.RoleOwner)), id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
	})
}

func TestOffered(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
	one, two := b.owned(ctx, t, alice, "one"), b.owned(ctx, t, bob, "two")
	b.owned(ctx, t, alice, "never offered")
	b.offers(ctx, t, alice, b.owned(ctx, t, alice, "to Bob"), bob)
	offered := func() []string {
		found, err := b.Offered(ownersCaller(ctx, carol))
		require.NoError(t, err)
		ids := []string{}
		for _, who := range found {
			assert.Equal(t, carol, who.PendingOwnerUserID)
			assert.Equal(t, identity.RoleMember, who.EffectiveRole)
			ids = append(ids, who.ID)
		}
		return ids
	}

	assert.Empty(t, offered())
	b.offers(ctx, t, alice, one, carol)
	b.offers(ctx, t, bob, two, carol)
	assert.ElementsMatch(t, []string{one, two}, offered())
	_, err := b.Cancel(ownersCaller(ctx, alice), one)
	require.NoError(t, err)
	assert.Equal(t, []string{two}, offered())

	_, err = b.Offered(ownersProgram(ctx))
	ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
	b.policy.On = false
	_, err = b.Offered(ownersCaller(ctx, carol))
	ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOff)
}

func TestHandOver(t *testing.T) {
	t.Parallel()
	// The kind of the audit line is the caller's to say, and no matter here.
	kind := string(audit.EventNonHumanIdentityTransferred)
	handsOver := func(ctx context.Context, b *ownersBench, who store.NonHumanAccount, newOwnerID string) (after store.NonHumanAccount, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			after, err = b.handOver(ctx, change{
				surface: SurfaceProject, policy: b.policy, by: identity.NonHumanIdentityAuthorityProjectAdmin, who: who, atMs: b.clock.Load(),
			}, newOwnerID, kind)
			return err
		})
		return after, err
	}

	t.Run("two keys that work, two that do not, and a session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		one, two := b.key(ctx, t, id, alice), b.key(ctx, t, id, alice)
		ranOut := b.key(ctx, t, id, alice, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() - 1 })
		byHand := b.key(ctx, t, id, alice)
		done, err := b.d.Keys.Revoke(ctx, identity.ProjectOf(ctx).ID, id, byHand.id, RevokedByHand, b.clock.Load())
		require.NoError(t, err)
		require.True(t, done)
		sid := b.session(ctx, t, two, "")
		require.NoError(t, b.d.Accounts.SetRole(ctx, identity.ProjectOf(ctx).ID, id, identity.RoleAdmin, b.clock.Load()))

		after, err := handsOver(ownersConsole(ctx), b, b.row(ctx, t, id), carol)
		require.NoError(t, err)

		assert.Equal(t, b.row(ctx, t, id), after)
		assert.Equal(t, carol, after.OwnerUserID)
		assert.Equal(t, identity.RoleAdmin, after.Role, "an admin's word gave it, and it stays")
		assert.Equal(t, []string{RevokedOwner, RevokedOwner, "", RevokedByHand}, b.revokedFor(ctx, t, one, two, ranOut, byHand))
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		b.neverAgain(ctx, t, one, two, byHand)
		added, err := b.d.Keys.Insert(ctx, identity.NonHumanKey{
			ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), IdentityID: id, Name: "again", Algorithm: "eddsa",
			PublicKey: one.public, CreatedBy: carol, FirstAddedBy: carol, FirstAddedAtMs: b.clock.Load(),
			CreatedAtMs: b.clock.Load(), ExpiresAtMs: b.clock.Load() + ownersDay,
		})
		require.NoError(t, err)
		assert.False(t, added, "a public key that was revoked is not taken again")

		heard := b.keysHeard()
		require.Len(t, heard, 1)
		assert.Equal(t, 2, heard[0].Count, "only what worked was stopped")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
		require.Len(t, lines, 2)
		assert.ElementsMatch(t, []any{one.id, two.id},
			[]any{ownersDetails(t, lines[0])["key_id"], ownersDetails(t, lines[1])["key_id"]})
	})

	t.Run("no keys and no sessions", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		after, err := handsOver(ownersConsole(ctx), b, b.row(ctx, t, id), carol)
		require.NoError(t, err)
		assert.Equal(t, carol, after.OwnerUserID)
		assert.Empty(t, b.keysHeard())
		assert.Equal(t, []string{"user.updated"}, b.heard(id))
		assert.Equal(t, []any{}, ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityTransferred))["revoked_key_ids"])
	})

	t.Run("at the limit, and with room for one more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		b.owned(ctx, t, carol, "carols")

		b.policy.MaxPerOwner = 1
		_, err := handsOver(ownersConsole(ctx), b, b.row(ctx, t, id), carol)
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
		assert.Equal(t, alice, b.row(ctx, t, id).OwnerUserID)

		b.policy.MaxPerOwner = 2
		_, err = handsOver(ownersConsole(ctx), b, b.row(ctx, t, id), carol)
		require.NoError(t, err)
		assert.Equal(t, carol, b.row(ctx, t, id).OwnerUserID)
	})
}

func TestOwnerless(t *testing.T) {
	t.Parallel()
	person := store.NonHumanAccount{Kind: identity.UserKindHuman, Status: identity.StatusActive}
	but := func(change func(*store.NonHumanAccount)) *store.NonHumanAccount {
		changed := person
		change(&changed)
		return &changed
	}
	cases := map[string]struct {
		owner *store.NonHumanAccount
		want  bool
	}{
		"none":         {want: true},
		"a person":     {owner: &person},
		"switched off": {owner: but(func(a *store.NonHumanAccount) { a.Status = identity.StatusDeactivated })},
		"to be deleted": {
			owner: but(func(a *store.NonHumanAccount) { a.Status = identity.StatusPendingDeletion }),
		},
		"merged":      {owner: but(func(a *store.NonHumanAccount) { a.MergedInto = "alice" }), want: true},
		"anonymous":   {owner: but(func(a *store.NonHumanAccount) { a.IsAnonymous = true }), want: true},
		"a non-human": {owner: but(func(a *store.NonHumanAccount) { a.Kind = identity.UserKindNonHuman }), want: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, ownerless(c.owner))
		})
	}
}
