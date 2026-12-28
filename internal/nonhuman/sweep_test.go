package nonhuman

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

func TestSweepIdle(t *testing.T) {
	t.Parallel()
	sweeps := func(ctx context.Context, t *testing.T, b *ownersBench) int {
		t.Helper()
		n, err := b.SweepIdle(ctx)
		require.NoError(t, err)
		return n
	}

	t.Run("nobody answers for it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.OrphanGraceMs = 7 * ownersDay
		alice, eve, greta := b.person(ctx, t, "alice"), b.person(ctx, t, "eve"), b.person(ctx, t, "greta")
		alices, within := b.owned(ctx, t, alice, "alices"), b.owned(ctx, t, greta, "within")
		past, off := b.owned(ctx, t, eve, "past"), b.owned(ctx, t, eve, "off")
		k := b.key(ctx, t, past, eve)
		sid := b.session(ctx, t, k, "")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, eve), SurfaceOwn, off, ""))
		b.gone(ctx, t, eve)
		assert.Equal(t, b.clock.Load(), b.row(ctx, t, past).UnownedSinceMs)
		b.passes(1)
		b.gone(ctx, t, greta)
		b.passes(7*ownersDay - 2)
		assert.Zero(t, sweeps(ctx, t, b), "there is a week to find it another owner")
		b.passes(1)

		assert.Equal(t, 1, sweeps(ctx, t, b))

		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, past))
		assert.Empty(t, b.suspendedBy(ctx, t, within))
		assert.Empty(t, b.suspendedBy(ctx, t, alices))
		assert.Equal(t, "owner", b.suspendedBy(ctx, t, off), "one that is suspended is left as it is")
		assert.Equal(t, []string{endSuspended}, b.why(ctx, t, sid))
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))
		assert.Equal(t, []string{"user.deactivated"}, b.heard(past))
		assert.Equal(t, []string{"user.deactivated"}, b.heard(off), "that of its owner")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated)
		require.Len(t, lines, 2)
		assert.Equal(t, past, lines[0].Target)
		assert.Equal(t, map[string]any{"owner_user_id": eve, "scope": "orphaned", "authority": "sweep"}, ownersDetails(t, lines[0]))

		assert.Zero(t, sweeps(ctx, t, b))
		b.passes(1)
		assert.Equal(t, 1, sweeps(ctx, t, b), "the grace of the other is over now")
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, within))
	})

	t.Run("nobody uses it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.DormantMs = 30 * ownersDay
		alice := b.person(ctx, t, "alice")
		never, toTheDay := b.owned(ctx, t, alice, "never"), b.owned(ctx, t, alice, "to the day")
		later, renewed := b.owned(ctx, t, alice, "later"), b.owned(ctx, t, alice, "renewed")
		k := b.key(ctx, t, renewed, alice)
		require.NoError(t, b.renews(ctx, k, b.session(ctx, t, k, "")))
		b.passes(ownersDay)
		b.beside(ctx, t, toTheDay, `last_active_at_ms = $3`, b.clock.Load()-30*ownersDay)
		b.beside(ctx, t, later, `last_active_at_ms = $3`, b.clock.Load()-30*ownersDay+1)

		assert.Equal(t, 2, sweeps(ctx, t, b))

		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, never), "it counts from the day it was made")
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, toTheDay))
		assert.Empty(t, b.suspendedBy(ctx, t, later))
		assert.Empty(t, b.suspendedBy(ctx, t, renewed), "its program was here yesterday")
		for _, line := range b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated) {
			assert.Equal(t, map[string]any{"owner_user_id": alice, "scope": "dormant", "authority": "sweep"}, ownersDetails(t, line))
		}
	})

	t.Run("with neither setting", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, eve := b.person(ctx, t, "alice"), b.person(ctx, t, "eve")
		unused, unowned := b.owned(ctx, t, alice, "unused"), b.owned(ctx, t, eve, "unowned")
		b.gone(ctx, t, eve)
		assert.Equal(t, 1, sweeps(ctx, t, b))
		assert.Empty(t, b.suspendedBy(ctx, t, unused), "no time without use is too long")
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, unowned), "no grace is none")
	})

	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.OrphanGraceMs = 7 * ownersDay
		acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		acmes, betas := b.companys(ctx, t, acme, "acmes"), b.companys(ctx, t, beta, "betas")
		b.exec(ctx, t, `DELETE FROM tenants WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, beta)
		assert.Equal(t, 1, sweeps(ctx, t, b))
		assert.Empty(t, b.suspendedBy(ctx, t, acmes), "its company lives, and answers for it")
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, betas), "nobody can bring its company back, so there is no grace")
		line := b.line(ctx, t, audit.EventNonHumanIdentityDeactivated)
		assert.Equal(t, beta, line.TenantID)
		assert.Equal(t, map[string]any{"scope": "orphaned", "authority": "sweep"}, ownersDetails(t, line))
	})

	t.Run("where the project has none any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.On, b.policy.DormantMs = false, ownersDay
		id := b.owned(ctx, t, b.person(ctx, t, "alice"), "unused")
		assert.Zero(t, sweeps(ctx, t, b))
		assert.Empty(t, b.suspendedBy(ctx, t, id))
	})

	t.Run("more than a batch", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.DormantMs = ownersDay
		alice := b.person(ctx, t, "alice")
		for i := range sweepBatch + 1 {
			b.owned(ctx, t, alice, strconv.Itoa(i))
		}
		assert.Equal(t, sweepBatch, sweeps(ctx, t, b))
		assert.Equal(t, 1, sweeps(ctx, t, b))
		assert.Zero(t, sweeps(ctx, t, b))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		b.policy.DormantMs = ownersDay
		alice := b.person(ctx, t, "alice")
		var ids []string
		for i := range 20 {
			ids = append(ids, b.owned(ctx, t, alice, strconv.Itoa(i)))
		}
		var counts [2]int
		sweep := func(i int) func() error {
			return func() (err error) {
				counts[i], err = b.SweepIdle(ctx)
				return err
			}
		}
		for _, err := range ownersAtOnce(sweep(0), sweep(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, len(ids), counts[0]+counts[1])
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated), len(ids))
		for _, id := range ids {
			assert.Equal(t, []string{"user.deactivated"}, b.heard(id))
			assert.Equal(t, "sweep", b.suspendedBy(ctx, t, id))
		}
	})
}

func TestSweepSpent(t *testing.T) {
	t.Parallel()
	uses := func(ctx context.Context, t *testing.T, b *ownersBench, identityID, jti string, endsMs int64) (first bool) {
		t.Helper()
		first, err := b.d.Assertions.Use(ctx, store.NonHumanAssertion{
			ProjectID: identity.ProjectOf(ctx).ID, IdentityID: identityID, JTI: jti, ExpiresAtMs: endsMs,
		})
		require.NoError(t, err)
		return first
	}
	sweeps := func(ctx context.Context, t *testing.T, b *ownersBench) int {
		t.Helper()
		n, err := b.SweepSpent(ctx)
		require.NoError(t, err)
		return n
	}

	t.Run("one of each before and after its time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		projectID, alice := identity.ProjectOf(ctx).ID, b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		works := b.key(ctx, t, id, alice)
		endedYesterday, endedLately := b.session(ctx, t, works, ""), b.session(ctx, t, works, "")
		require.NoError(t, b.d.Ending.Session(ctx, endedYesterday, identity.End{Why: endElsewhere}))
		b.passes(23 * ownersHour)
		require.NoError(t, b.d.Ending.Session(ctx, endedLately, identity.End{Why: endElsewhere}))
		b.passes(ownersHour + 1)
		now := b.clock.Load()

		require.True(t, uses(ctx, t, b, id, "over", now-assertionLeadMs))
		require.True(t, uses(ctx, t, b, id, "over here alone", now-assertionLeadMs+1))

		until := func(endsMs int64) func(*identity.NonHumanKey) {
			return func(k *identity.NonHumanKey) {
				k.FirstAddedAtMs, k.CreatedAtMs, k.ExpiresAtMs = now-800*ownersDay, now-800*ownersDay, endsMs
			}
		}
		ranOut, ranOutLater := b.key(ctx, t, id, alice, until(now-keepStoppedKeysMs-1)), b.key(ctx, t, id, alice, until(now-keepStoppedKeysMs))
		revoked := b.key(ctx, t, id, alice, until(now+ownersDay))
		done, err := b.d.Keys.Revoke(ctx, projectID, id, revoked.id, RevokedByHand, now-keepStoppedKeysMs-1)
		require.NoError(t, err)
		require.True(t, done)

		lasted := func(endsMs int64) func(*store.NonHumanSession) {
			return func(n *store.NonHumanSession) {
				n.CreatedAtMs, n.RenewedAtMs, n.ExpiresAtMs = now-3*ownersDay, now-3*ownersDay, endsMs
			}
		}
		over, overLater := b.session(ctx, t, works, "", lasted(now-keepEndedMs)), b.session(ctx, t, works, "", lasted(now-keepEndedMs+1))
		idle := b.session(ctx, t, works, "", func(n *store.NonHumanSession) {
			n.RenewedAtMs, n.IdleTimeoutMs = now-keepEndedMs-ownersHour, ownersHour
			n.CreatedAtMs = n.RenewedAtMs
		})
		goesOn := b.session(ctx, t, works, "")

		assert.Equal(t, 9, sweeps(ctx, t, b), "an assertion, two keys, three sessions that go and three that end")
		assert.Equal(t, []string{endExpired}, b.why(ctx, t, overLater))

		assert.True(t, uses(ctx, t, b, id, "over", now-assertionLeadMs), "it is forgotten")
		assert.False(t, uses(ctx, t, b, id, "over here alone", now-assertionLeadMs+1), "a server that is behind takes it no second time")
		for _, k := range []ownersKey{ranOut, revoked} {
			kept, err := b.d.Keys.Get(ctx, projectID, k.id)
			require.NoError(t, err)
			assert.Nil(t, kept)
		}
		b.neverAgain(ctx, t, ranOut, revoked)
		assert.Equal(t, []string{"", ""}, b.revokedFor(ctx, t, ranOutLater, works), "they are still there to look up")
		for name, sid := range map[string]string{"over": over, "idle": idle, "ended yesterday": endedYesterday} {
			assert.False(t, b.kept(ctx, t, sid), name)
		}
		for name, sid := range map[string]string{"over later": overLater, "ended lately": endedLately, "goes on": goesOn} {
			assert.True(t, b.kept(ctx, t, sid), name)
		}
	})

	t.Run("more than a batch, where the project has none any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.On = false
		id := b.owned(ctx, t, b.person(ctx, t, "alice"), "deploy")
		for i := range sweepBatch + 1 {
			require.True(t, uses(ctx, t, b, id, strconv.Itoa(i), b.clock.Load()-assertionLeadMs))
		}
		assert.Equal(t, sweepBatch, sweeps(ctx, t, b))
		assert.Equal(t, 1, sweeps(ctx, t, b))
		assert.Zero(t, sweeps(ctx, t, b))
	})
}

func TestSweepSpentEndsWhatRanOut(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	alice := b.person(ctx, t, "alice")
	works := b.key(ctx, t, b.owned(ctx, t, alice, "deploy"), alice)
	now := b.clock.Load()
	lasted := func(endsMs int64) string {
		return b.session(ctx, t, works, "", func(n *store.NonHumanSession) {
			n.CreatedAtMs, n.RenewedAtMs, n.ExpiresAtMs = now-3*ownersDay, now-3*ownersDay, endsMs
		})
	}
	unused := b.session(ctx, t, works, "", func(n *store.NonHumanSession) {
		n.RenewedAtMs, n.IdleTimeoutMs = now-ranOutMarginMs-ownersHour, ownersHour
		n.CreatedAtMs = n.RenewedAtMs
	})
	over, justOver, goesOn := lasted(now-ranOutMarginMs), lasted(now-ranOutMarginMs+1), b.session(ctx, t, works, "")

	n, err := b.SweepSpent(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{endIdle, endExpired, enteringOpen, enteringOpen}, b.why(ctx, t, unused, over, justOver, goesOn))
	n, err = b.SweepSpent(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "each ends once")
}
