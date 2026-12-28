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

func TestDeactivate(t *testing.T) {
	t.Parallel()

	t.Run("by its owner", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id, another := b.owned(ctx, t, alice, "deploy"), b.owned(ctx, t, alice, "backup")
		k := b.key(ctx, t, id, alice)
		first, second := b.session(ctx, t, k, ""), b.session(ctx, t, k, "")
		others := b.session(ctx, t, b.key(ctx, t, another, alice), "")

		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, "  the laptop was lost "))

		assert.Equal(t, "owner", b.suspendedBy(ctx, t, id))
		assert.Equal(t, b.clock.Load(), b.row(ctx, t, id).DeactivatedMs)
		assert.Empty(t, b.suspendedBy(ctx, t, another))
		assert.Equal(t, []string{endSuspended, endSuspended, ownersOpen}, b.why(ctx, t, first, second, others))
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k), "the key stays, and opens nothing")
		_, err := b.signsIn(ctx, k, "")
		assert.Equal(t, string(refusal.IdentityInactive), ownersReason(err))
		assert.Equal(t, []string{"user.deactivated"}, b.heard(id))

		line := b.line(ctx, t, audit.EventNonHumanIdentityDeactivated)
		assert.Equal(t, alice, line.Actor)
		assert.Equal(t, id, line.Target)
		assert.Empty(t, line.TenantID)
		assert.Equal(t, map[string]any{"owner_user_id": alice, "authority": "owner", "reason": "the laptop was lost"},
			ownersDetails(t, line))
	})

	t.Run("again by staff, who hold it from then on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ""))
		sinceMs := b.clock.Load()
		b.passes(ownersHour)

		require.NoError(t, b.Deactivate(ownersConsole(ctx), SurfaceProject, id, "under review"))

		assert.Equal(t, "project_admin", b.suspendedBy(ctx, t, id))
		assert.Equal(t, sinceMs, b.row(ctx, t, id).DeactivatedMs, "it is suspended since the first time")
		assert.Equal(t, []string{"user.deactivated"}, b.heard(id), "nobody hears of it twice")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated)
		require.Len(t, lines, 2)
		assert.Equal(t, map[string]any{"owner_user_id": alice, "authority": "project_admin", "reason": "under review"},
			ownersDetails(t, lines[0]))
		assert.NotContains(t, ownersDetails(t, lines[1]), "reason", "nobody gave one")
	})

	t.Run("again by its owner, which changes nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		require.NoError(t, b.Deactivate(ownersConsole(ctx), SurfaceProject, id, ""))
		before := b.row(ctx, t, id)
		b.passes(ownersHour)

		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ""))

		assert.Equal(t, before, b.row(ctx, t, id), "staff still hold it")
		assert.Equal(t, []string{"user.deactivated"}, b.heard(id))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated)
		require.Len(t, lines, 2)
		assert.Equal(t, map[string]any{"owner_user_id": alice, "authority": "owner", "unchanged": true}, ownersDetails(t, lines[0]))
	})

	t.Run("a company's own, by its admin and by staff", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		acme, bob := b.company(ctx, t, "acme"), b.person(ctx, t, "bob")
		b.place(ctx, t, acme, bob, identity.RoleAdmin)
		id := b.companys(ctx, t, acme, "deploy")
		sid := b.session(ctx, t, b.key(ctx, t, id, bob), acme)

		require.NoError(t, b.Deactivate(ownersCaller(ctx, bob, ownersInside(acme, identity.RoleAdmin)), SurfaceOwn, id, ""))
		assert.Equal(t, "tenant_admin", b.suspendedBy(ctx, t, id))
		assert.Equal(t, []string{endSuspended}, b.why(ctx, t, sid))
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id), "its place in the company is not touched")
		line := b.line(ctx, t, audit.EventNonHumanIdentityDeactivated)
		assert.Equal(t, acme, line.TenantID, "the company reads it in its own list")
		assert.Equal(t, map[string]any{"authority": "tenant_admin"}, ownersDetails(t, line))

		require.NoError(t, b.Deactivate(ownersOperator(ctx), SurfaceOperator, id, ""))
		assert.Equal(t, "operator", b.suspendedBy(ctx, t, id))
		assert.Equal(t, []string{"user.deactivated"}, b.heard(id))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		id := b.owned(ctx, t, alice, "deploy")

		ownersRefused(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ownersLong(maxReasonRunes+1)),
			connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		ownersRefused(t, b.Deactivate(ownersCaller(ctx, bob), SurfaceOwn, id, ""),
			connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		ownersRefused(t, b.Deactivate(ownersConsole(ctx), SurfaceProject, bob, ""),
			connect.CodeNotFound, refusal.NamedIdentityUnknown)
		b.becomes(ctx, t, id, "status = 'pending_deletion'")
		ownersRefused(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ""),
			connect.CodeFailedPrecondition, refusal.NonHumanNotActive)
		assert.Empty(t, b.heard(id))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated))
	})
}

func TestReactivate(t *testing.T) {
	t.Parallel()

	t.Run("suspended by its owner", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		sid := b.session(ctx, t, k, "")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ""))
		b.passes(ownersHour)

		require.NoError(t, b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, id))

		assert.Empty(t, b.suspendedBy(ctx, t, id))
		assert.Equal(t, []string{"user.deactivated", "user.updated"}, b.heard(id))
		assert.Equal(t, map[string]any{"owner_user_id": alice, "authority": "owner"},
			ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityReactivated)))
		assert.Equal(t, []string{endSuspended}, b.why(ctx, t, sid), "a session that ended stays ended")
		_, err := b.signsIn(ctx, k, "")
		require.NoError(t, err, "its key works again")
	})

	t.Run("suspended by the sweep, which counts its time from now on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.DormantMs = 90 * ownersDay
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		swept, err := b.SweepIdle(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, swept)
		require.Equal(t, "sweep", b.suspendedBy(ctx, t, id))

		require.NoError(t, b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, id))
		assert.GreaterOrEqual(t, b.row(ctx, t, id).LastActiveAtMs, b.clock.Load())

		swept, err = b.SweepIdle(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
		assert.Empty(t, b.suspendedBy(ctx, t, id))
	})

	t.Run("suspended by staff and asked by its owner", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		require.NoError(t, b.Deactivate(ownersConsole(ctx), SurfaceProject, id, ""))

		ownersRefused(t, b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, id),
			connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
		assert.Equal(t, "project_admin", b.suspendedBy(ctx, t, id))
		assert.Equal(t, []string{"user.deactivated"}, b.heard(id))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityReactivated))
	})

	t.Run("a company's own, by its admin and by staff", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		acme, bob := b.company(ctx, t, "acme"), b.person(ctx, t, "bob")
		b.place(ctx, t, acme, bob, identity.RoleAdmin)
		id := b.companys(ctx, t, acme, "deploy")
		admin := ownersCaller(ctx, bob, ownersInside(acme, identity.RoleAdmin))

		require.NoError(t, b.Deactivate(admin, SurfaceOwn, id, ""))
		require.NoError(t, b.Reactivate(ownersConsole(ctx), SurfaceProject, id), "staff stand above the company")
		assert.Empty(t, b.suspendedBy(ctx, t, id))

		require.NoError(t, b.Deactivate(admin, SurfaceOwn, id, ""))
		require.NoError(t, b.Reactivate(admin, SurfaceOwn, id))
		assert.Empty(t, b.suspendedBy(ctx, t, id))

		require.NoError(t, b.Deactivate(ownersOperator(ctx), SurfaceOperator, id, ""))
		ownersRefused(t, b.Reactivate(admin, SurfaceOwn, id), connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
		assert.Equal(t, "operator", b.suspendedBy(ctx, t, id))
		for _, line := range b.lines(ctx, t, audit.EventNonHumanIdentityReactivated) {
			assert.Equal(t, acme, line.TenantID)
		}
	})

	t.Run("active already", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		ownersRefused(t, b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, id),
			connect.CodeFailedPrecondition, refusal.NonHumanNotSuspended)
		assert.Empty(t, b.heard(id))
	})

	t.Run("one nobody owns, until the sweep finds it again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		b.policy.OrphanGraceMs = ownersDay
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		b.gone(ctx, t, alice)
		b.passes(2 * ownersDay)
		swept, err := b.SweepIdle(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, swept)

		require.NoError(t, b.Reactivate(ownersConsole(ctx), SurfaceProject, id))
		assert.Empty(t, b.suspendedBy(ctx, t, id))

		swept, err = b.SweepIdle(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, swept)
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, id))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice := b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, id, ""))

		wake := func() error { return b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, id) }
		errs := ownersAtOnce(wake, wake)

		assert.ElementsMatch(t, []string{"", string(refusal.NonHumanNotSuspended)},
			[]string{ownersReason(errs[0]), ownersReason(errs[1])})
		assert.Equal(t, []string{"user.deactivated", "user.updated"}, b.heard(id))
	})
}

func TestSuspend(t *testing.T) {
	t.Parallel()

	t.Run("a person's three, one of them suspended already", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		one, two, off := b.owned(ctx, t, alice, "one"), b.owned(ctx, t, alice, "two"), b.owned(ctx, t, alice, "off")
		bobs := b.owned(ctx, t, bob, "bobs")
		sid := b.session(ctx, t, b.key(ctx, t, one, alice), "")
		bobsSID := b.session(ctx, t, b.key(ctx, t, bobs, bob), "")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, off, ""))

		stopped, err := b.Suspend(ownersCaller(ctx, alice), SurfaceOwn, Scope{OwnerUserID: alice}, "a stolen laptop")
		require.NoError(t, err)
		assert.Equal(t, ownersSorted(one, two), stopped)
		for _, id := range []string{one, two, off} {
			assert.Equal(t, "owner", b.suspendedBy(ctx, t, id))
			assert.Equal(t, []string{"user.deactivated"}, b.heard(id))
		}
		assert.Empty(t, b.suspendedBy(ctx, t, bobs))
		assert.Equal(t, []string{endSuspended, ownersOpen}, b.why(ctx, t, sid, bobsSID))

		line := b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch)
		assert.Equal(t, alice, line.Target)
		assert.Equal(t, map[string]any{
			"owner_user_id": alice, "scope": "owner", "suspended": 2.0, "authority": "owner", "reason": "a stolen laptop",
		}, ownersDetails(t, line))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentitiesSuspended)
		require.Len(t, lines, 2)
		assert.ElementsMatch(t, []string{one, two}, []string{lines[0].Target, lines[1].Target})
		assert.Equal(t, map[string]any{
			"owner_user_id": alice, "scope": "owner", "authority": "owner", "reason": "a stolen laptop",
		}, ownersDetails(t, lines[0]))

		stopped, err = b.Suspend(ownersCaller(ctx, alice), SurfaceOwn, Scope{OwnerUserID: alice}, "")
		require.NoError(t, err)
		assert.Empty(t, stopped, "the same again stops none")

		stopped, err = b.Suspend(ownersConsole(ctx), SurfaceProject, Scope{OwnerUserID: alice}, "")
		require.NoError(t, err)
		assert.Equal(t, ownersSorted(one, two, off), stopped, "staff take over all three")
		for _, id := range []string{one, two, off} {
			assert.Equal(t, "project_admin", b.suspendedBy(ctx, t, id))
			assert.Equal(t, []string{"user.deactivated"}, b.heard(id), "nobody hears of it twice")
		}
	})

	t.Run("everyone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleOwner)
		alices, acmes := b.owned(ctx, t, alice, "alices"), b.companys(ctx, t, acme, "acmes")
		sid := b.session(ctx, t, b.key(ctx, t, acmes, alice), acme)

		stopped, err := b.Suspend(ownersOperator(ctx), SurfaceOperator, Scope{Project: true}, "")
		require.NoError(t, err)

		assert.Equal(t, ownersSorted(alices, acmes), stopped)
		assert.Equal(t, "operator", b.suspendedBy(ctx, t, alices))
		assert.Equal(t, "operator", b.suspendedBy(ctx, t, acmes))
		assert.Equal(t, []string{endSuspended}, b.why(ctx, t, sid))
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, acmes))
		assert.Equal(t, identity.StatusActive, b.row(ctx, t, alice).Status, "a person is not touched")
		line := b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch)
		assert.Empty(t, line.Target)
		assert.Equal(t, map[string]any{"scope": "project", "suspended": 2.0, "authority": "operator"}, ownersDetails(t, line))
	})

	t.Run("nobody has any", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		acme := b.company(ctx, t, "acme")
		for _, which := range []Scope{{Project: true}, {OwnerUserID: b.person(ctx, t, "alice")}, {TenantID: acme}} {
			stopped, err := b.Suspend(ownersOperator(ctx), SurfaceOperator, which, "")
			require.NoError(t, err)
			assert.Empty(t, stopped)
		}
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKillSwitch)
		require.Len(t, lines, 3, "the switch was pulled all the same")
		for _, line := range lines {
			assert.Zero(t, ownersDetails(t, line)["suspended"])
		}
		assert.Empty(t, b.events.all())
	})

	t.Run("a company's, whose identities work on elsewhere", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, acme, beta := b.person(ctx, t, "alice"), b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		b.place(ctx, t, acme, alice, identity.RoleAdmin)
		alices, acmes := b.owned(ctx, t, alice, "alices"), b.companys(ctx, t, acme, "acmes")
		b.place(ctx, t, acme, alices, identity.RoleMember)
		b.place(ctx, t, beta, alices, identity.RoleMember)
		k := b.key(ctx, t, alices, alice)
		inAcme, inBeta := b.session(ctx, t, k, acme), b.session(ctx, t, k, beta)
		acmesSID := b.session(ctx, t, b.key(ctx, t, acmes, alice), acme)
		admin := ownersCaller(ctx, alice, ownersInside(acme, identity.RoleAdmin))

		stopped, err := b.Suspend(admin, SurfaceOwn, Scope{TenantID: acme}, "")
		require.NoError(t, err)

		assert.Equal(t, ownersSorted(alices, acmes), stopped)
		assert.Equal(t, identity.PlaceSuspended, b.placeIs(ctx, t, acme, alices))
		assert.Equal(t, identity.PlaceSuspended, b.placeIs(ctx, t, acme, acmes))
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, beta, alices))
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, alice), "a person's place is not touched")
		assert.Empty(t, b.suspendedBy(ctx, t, alices))
		assert.Empty(t, b.suspendedBy(ctx, t, acmes))
		assert.Equal(t, []string{endKeyStopped, ownersOpen, endKeyStopped}, b.why(ctx, t, inAcme, inBeta, acmesSID))
		_, err = b.signsIn(ctx, k, acme)
		assert.Equal(t, string(refusal.TenantNotMember), ownersReason(err))
		_, err = b.signsIn(ctx, k, beta)
		require.NoError(t, err)

		line := b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch)
		assert.Equal(t, acme, line.TenantID)
		assert.Equal(t, acme, line.Target)
		assert.Equal(t, map[string]any{"scope": "tenant", "suspended": 2.0, "authority": "tenant_admin"}, ownersDetails(t, line))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentitiesSuspended), "no identity was suspended")

		stopped, err = b.Suspend(admin, SurfaceOwn, Scope{TenantID: acme}, "")
		require.NoError(t, err)
		assert.Empty(t, stopped, "the same again stops none")
	})

	t.Run("a company's, with one brought in at the same moment", func(t *testing.T) {
		t.Parallel()
		for name, first := range map[string]bool{"just before": true, "just after": false} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t, ownersPool)
				alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, alice, identity.RoleAdmin)
				require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
				id := b.owned(ctx, t, alice, "deploy")
				admin := func(ctx context.Context) context.Context {
					return ownersCaller(ctx, alice, ownersInside(acme, identity.RoleAdmin))
				}
				var stopped []string
				suspend := func(ctx context.Context) (err error) {
					stopped, err = b.Suspend(admin(ctx), SurfaceOwn, Scope{TenantID: acme}, "")
					return err
				}
				bringIn := func(ctx context.Context) error {
					_, err := b.AddToTenant(admin(ctx), SurfaceOwn, acme, id)
					return err
				}

				if first {
					require.NoError(t, b.meanwhile(ctx, t, bringIn, suspend))
					assert.Equal(t, []string{id}, stopped)
					assert.Equal(t, identity.PlaceSuspended, b.placeIs(ctx, t, acme, id))
					return
				}
				require.NoError(t, b.meanwhile(ctx, t, suspend, bringIn))
				assert.Empty(t, stopped)
				assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id))
			})
		}
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		id := b.owned(ctx, t, alice, "deploy")
		b.place(ctx, t, acme, id, identity.RoleMember)
		inBeta := ownersInside(b.company(ctx, t, "beta"), identity.RoleOwner)
		cases := map[string]struct {
			ctx     context.Context
			surface Surface
			which   Scope
			reason  string
			code    connect.Code
			why     refusal.Reason
		}{
			"nothing said": {
				ctx: ownersOperator(ctx), surface: SurfaceOperator, code: connect.CodeInvalidArgument, why: refusal.NonHumanInvalid,
			},
			"a reason too long": {
				ctx: ownersOperator(ctx), surface: SurfaceOperator, which: Scope{Project: true}, reason: ownersLong(maxReasonRunes + 1),
				code: connect.CodeInvalidArgument, why: refusal.NonHumanInvalid,
			},
			"somebody else's": {
				ctx: ownersCaller(ctx, bob), surface: SurfaceOwn, which: Scope{OwnerUserID: alice},
				code: connect.CodePermissionDenied, why: refusal.NamedIdentityUnknown,
			},
			"the project's by a member": {
				ctx: ownersCaller(ctx, bob), surface: SurfaceOwn, which: Scope{Project: true},
				code: connect.CodePermissionDenied, why: refusal.NamedIdentityUnknown,
			},
			"a company's by the owner of another": {
				ctx: ownersCaller(ctx, bob, inBeta), surface: SurfaceOwn, which: Scope{TenantID: acme},
				code: connect.CodePermissionDenied, why: refusal.NamedIdentityUnknown,
			},
			"a company nobody knows": {
				ctx: ownersOperator(ctx), surface: SurfaceOperator, which: Scope{TenantID: "nowhere"},
				code: connect.CodeNotFound, why: refusal.TenantUnknown,
			},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				_, err := b.Suspend(c.ctx, c.surface, c.which, c.reason)
				ownersRefused(t, err, c.code, c.why)
			})
		}
		b.policy.OwnerActions = nil
		_, err := b.Suspend(ownersConsole(ctx), SurfaceProject, Scope{Project: true}, "")
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanConsoleOff)
		assert.Empty(t, b.suspendedBy(ctx, t, id))
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKillSwitch))
	})
}

func TestMayWake(t *testing.T) {
	t.Parallel()
	highest := identity.NonHumanIdentityAuthorityOperator
	for held := identity.NonHumanIdentityAuthorityNone; held <= highest; held++ {
		for by := identity.NonHumanIdentityAuthorityOwner; by <= highest; by++ {
			t.Run("held by "+held.String()+" and asked by "+by.String(), func(t *testing.T) {
				t.Parallel()
				err := mayWake(store.NonHumanAccount{Status: identity.StatusDeactivated, SuspendedAuthority: stored(held)}, by)
				if held > by {
					ownersRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
					return
				}
				require.NoError(t, err)
			})
		}
	}
	for status, reason := range map[string]refusal.Reason{
		"":                             refusal.NonHumanNotSuspended,
		identity.StatusActive:          refusal.NonHumanNotSuspended,
		identity.StatusInvited:         refusal.NonHumanNotActive,
		identity.StatusPendingDeletion: refusal.NonHumanNotActive,
	} {
		t.Run("one that is "+status, func(t *testing.T) {
			t.Parallel()
			// Who holds it is no matter: it is not suspended at all.
			who := store.NonHumanAccount{Status: status, SuspendedAuthority: stored(highest)}
			ownersRefused(t, mayWake(who, identity.NonHumanIdentityAuthorityOwner), connect.CodeFailedPrecondition, reason)
		})
	}
}

func TestReadScope(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		surface Surface
		which   Scope
		refused bool
	}{
		"the project":                 {surface: SurfaceProject, which: Scope{Project: true}},
		"a person's":                  {surface: SurfaceProject, which: Scope{OwnerUserID: "alice"}},
		"a company's":                 {surface: SurfaceOwn, which: Scope{TenantID: "acme"}},
		"a company's by an operator":  {surface: SurfaceOperator, which: Scope{TenantID: "acme"}},
		"none":                        {surface: SurfaceOwn, refused: true},
		"the project and a person":    {surface: SurfaceOwn, which: Scope{Project: true, OwnerUserID: "alice"}, refused: true},
		"the project and a company":   {surface: SurfaceOwn, which: Scope{Project: true, TenantID: "acme"}, refused: true},
		"a person and a company":      {surface: SurfaceOwn, which: Scope{OwnerUserID: "alice", TenantID: "acme"}, refused: true},
		"all three":                   {surface: SurfaceOperator, which: Scope{Project: true, OwnerUserID: "alice", TenantID: "acme"}, refused: true},
		"a company's by the console":  {surface: SurfaceProject, which: Scope{TenantID: "acme"}, refused: true},
		"nobody named by the console": {surface: SurfaceProject, refused: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := readScope(c.surface, c.which)
			if c.refused {
				ownersRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestReadReason(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		given, kept string
		refused     bool
	}{
		"none":                 {},
		"nothing but spaces":   {given: " \t\n"},
		"trimmed":              {given: "  the laptop was lost\n", kept: "the laptop was lost"},
		"the longest":          {given: ownersLong(maxReasonRunes), kept: ownersLong(maxReasonRunes)},
		"the longest, trimmed": {given: " " + ownersLong(maxReasonRunes) + " ", kept: ownersLong(maxReasonRunes)},
		"one character more":   {given: ownersLong(maxReasonRunes + 1), refused: true},
		"a line break":         {given: "lost\nand found", refused: true},
		"a zero byte":          {given: "lost\x00", refused: true},
		"no valid UTF-8":       {given: "lost \xff", refused: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kept, err := readReason(c.given)
			if c.refused {
				ownersRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
				assert.Empty(t, kept)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.kept, kept)
		})
	}
}
