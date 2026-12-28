package tenant

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestACompanyIsSuspendedAndRestored(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("one with two owners, an app, an app password and a grant", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, host := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeAs(madeByHost))
		b.verifies(ctx, t, acme.ID, "acme.example")
		alice, bob := b.person(ctx, t, "alice@acme.example"), b.person(ctx, t, "bob@acme.example")
		b.joins(ctx, t, acme.ID, alice, identity.RoleOwner)
		b.joins(ctx, t, acme.ID, bob, identity.RoleOwner)
		b.saves(ctx, t, acme.ID, alice.id)
		b.opens(ctx, t, acme.ID, alice)
		_, err := b.doors.Enter(ctx, alice.sid, acme.ID)
		require.NoError(t, err)
		places, rule := b.placesIn(ctx, t, acme.ID), b.rule(ctx, t, acme.ID)

		_, err = b.Suspend(staffSaying(credential, ""), acme.ID)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantReasonInvalid)
		assert.Equal(t, staffOpen{sessions: 1, passwords: 1}, b.open(ctx, t))

		suspended, err := b.Suspend(credential, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, "suspended", suspended.Status)
		assert.Zero(t, b.open(ctx, t))
		assert.Equal(t, places, b.placesIn(ctx, t, acme.ID))
		assert.Equal(t, rule, b.rule(ctx, t, acme.ID))
		told := b.teller.of(acme.ID)
		require.Len(t, told, 1)
		assert.ElementsMatch(t, []string{alice.id, bob.id}, told[0].to)
		assert.Equal(t, map[string]string{"what": "tenant_suspended", "reason": makingWhy}, told[0].about.Fields)
		for _, owner := range []makingHuman{alice, bob} {
			_, err = b.doors.Enter(ctx, owner.sid, acme.ID)
			makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMember)
		}
		control, err := b.d.Domains.Verified(ctx, "acme.example")
		require.NoError(t, err)
		require.NotNil(t, control, "its addresses are nobody else's meanwhile")
		assert.Equal(t, acme.ID, control.TenantID)

		again, err := b.Suspend(credential, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, suspended, again)
		assert.Len(t, b.lines(ctx, t, "tenant_suspended"), 1)
		assert.Len(t, b.teller.of(acme.ID), 1)

		_, err = b.Restore(staffSaying(host, ""), acme.ID)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantReasonInvalid)
		restored, err := b.Restore(host, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, "claimed", restored.Status)
		token, err := b.doors.Enter(ctx, alice.sid, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, makingToken(alice.sid, acme.ID), token)
		assert.Zero(t, b.open(ctx, t), "what was stopped is made anew, and does not come back")
		assert.Len(t, b.lines(ctx, t, "tenant_restored"), 1)
		assert.Len(t, b.teller.of(acme.ID), 2)
	})

	t.Run("one that nobody made and nobody governs", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, host := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeAs(madeByHost), staffIn(stateSuspended))
		for _, by := range []context.Context{credential, host} {
			_, err := b.Restore(by, acme.ID)
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantUnanswered)
		}
		alice := b.person(ctx, t, "alice@acme.example")
		_, err := b.Appoint(host, acme.ID, alice.id)
		require.NoError(t, err)
		restored, err := b.Restore(host, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, "claimed", restored.Status)
	})

	t.Run("one a credential made, with nobody in it", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, _, host := makingAsStaff(ctx)
		acme, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "", ""))
		require.NoError(t, err)
		_, err = b.Suspend(credential, acme.ID)
		require.NoError(t, err)
		_, err = b.Restore(host, acme.ID)
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantUnanswered)
		restored, err := b.Restore(credential, acme.ID)
		require.NoError(t, err)
		assert.Equal(t, "claimed", restored.Status)
	})

	t.Run("suspended and restored at once", func(t *testing.T) {
		ctx := b.fresh(t)
		credential, admin, _ := makingAsStaff(ctx)
		acme := b.company(ctx, t, "Acme", staffMadeBy("alice"))
		var suspended, restored identity.Tenant
		errs := makingAtOnce(
			func() (err error) { suspended, err = b.Suspend(credential, acme.ID); return err },
			func() (err error) { restored, err = b.Restore(admin, acme.ID); return err },
		)
		for _, err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, "suspended", suspended.Status)
		assert.Equal(t, "claimed", restored.Status)
		assert.Len(t, b.lines(ctx, t, "tenant_suspended"), 1)
		kept, err := b.Get(ctx, acme.ID)
		require.NoError(t, err)
		if len(b.lines(ctx, t, "tenant_restored")) == 0 { // It was asked for first, when there was nothing to restore.
			assert.Equal(t, suspended, kept)
		} else {
			assert.Equal(t, restored, kept)
		}
	})
}

func TestAnOwnerIsAppointedWhereNobodyGoverns(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	for name, status := range map[string]string{"in a company at work": stateClaimed, "in one that is suspended": stateSuspended} {
		t.Run(name, func(t *testing.T) {
			ctx := b.fresh(t)
			credential, _, _ := makingAsStaff(ctx)
			acme := b.company(ctx, t, "Acme", staffIn(status), staffMadeBy("olga"))
			b.verifies(ctx, t, acme.ID, "acme.example")
			olga, alice := b.person(ctx, t, "olga@acme.example"), b.person(ctx, t, "alice@acme.example")
			b.joins(ctx, t, acme.ID, olga, identity.RoleOwner)
			b.joins(ctx, t, acme.ID, alice, identity.RoleMember)
			b.saves(ctx, t, acme.ID, olga.id)

			left := b.left(ctx, t)
			_, err := b.Appoint(credential, acme.ID, alice.id)
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
			assert.Equal(t, left, b.left(ctx, t))
			assert.Equal(t, []string{olga.id}, b.rule(ctx, t, acme.ID).BreakGlassUserIDs)

			b.closes(ctx, t, olga)
			owner, err := b.Appoint(credential, acme.ID, alice.id)
			require.NoError(t, err)
			assert.Equal(t, alice.id, owner.UserID)
			assert.Equal(t, "owner", owner.Role)
			assert.Equal(t, "active", owner.Status)
			lines := b.lines(ctx, t, "owner_appointed")
			require.Len(t, lines, 1)
			assert.Equal(t, alice.id, lines[0].Target)
			assert.JSONEq(t, `{"what":"owner_appointed","role":"owner","reason":"asked by phone"}`, string(lines[0].Details))
			told := b.teller.of(acme.ID)
			require.Len(t, told, 1)
			assert.Equal(t, []string{alice.id}, told[0].to, "whoever was appointed is told of it")
			assert.Equal(t, []string{alice.id}, b.rule(ctx, t, acme.ID).BreakGlassUserIDs)
			kept, err := b.Get(ctx, acme.ID)
			require.NoError(t, err)
			assert.Equal(t, acme, kept)
		})
	}
}
