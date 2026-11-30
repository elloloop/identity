package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

// A suspension records who made it, and a reactivation needs at least that
// authority: the operator's above a project admin's, above the managing
// tenant's, above the owner's, above the sweep's (NonHumanIdentityAuthority).

// nhiSuspender is one way an identity gets suspended, and the authority the
// store must then hold for it.
type nhiSuspender struct {
	name string
	want NonHumanIdentityAuthority
	run  func(t *testing.T, f *nhiFixture)
}

// nhiSuspenders is every way into the suspended status.
func nhiSuspenders() []nhiSuspender {
	return []nhiSuspender{
		{"the owner deactivates it", NonHumanIdentityAuthorityOwner, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "paused"))
		}},
		{"the owner's own kill switch", NonHumanIdentityAuthorityOwner, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.owner, nhiOwnerSID), f.owner.ID, "paused")
			require.NoError(t, err)
		}},
		{"a project admin deactivates it", NonHumanIdentityAuthorityProjectAdmin, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, "compromised"))
		}},
		{"a project admin's kill switch", NonHumanIdentityAuthorityProjectAdmin, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.admin, nhiAdminSID), "", "incident")
			require.NoError(t, err)
		}},
		{"a project admin's owner-scoped kill switch", NonHumanIdentityAuthorityProjectAdmin, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.admin, nhiAdminSID), f.owner.ID, "incident")
			require.NoError(t, err)
		}},
		{"the operator deactivates it", NonHumanIdentityAuthorityOperator, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.operator(), f.identity.ID, "abuse"))
		}},
		{"the operator's kill switch", NonHumanIdentityAuthorityOperator, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.operator(), "", "incident")
			require.NoError(t, err)
		}},
		{"the tenant that manages the owner", NonHumanIdentityAuthorityTenantAdmin, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			governor := f.governOwner(t)
			_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(governor, ""), f.owner.ID, "the tenant stops this account's identities")
			require.NoError(t, err)
		}},
		{"the sweep", NonHumanIdentityAuthoritySweep, func(t *testing.T, f *nhiFixture) {
			t.Helper()
			grace := 0
			f.scope.NonHumanIdentities.OrphanGraceDays = &grace
			f.repo.mu.Lock()
			f.repo.nhiInit()
			f.repo.nhiState(f.identity.ID).UnownedSinceMs = f.now.UnixMilli()
			f.repo.mu.Unlock()
			swept, err := f.svc.SweepNonHumanIdentities(f.ctx)
			require.NoError(t, err)
			require.Equal(t, []string{f.identity.ID}, swept.Orphaned)
		}},
	}
}

// governOwner makes a tenant admin of the tenant that manages the owner's
// account, and returns them.
func (f *nhiFixture) governOwner(t *testing.T) *User {
	t.Helper()
	governor := seedHuman(f.repo, "tenant-admin@example.com")
	f.repo.mu.Lock()
	f.owner.ManagedByTenantID = nhiManagingTenant
	f.repo.mu.Unlock()
	f.svc.WithTenantSelection(tenantRoleReader{{nhiManagingTenant, governor.ID}: RoleAdmin})
	return governor
}

func (f *nhiFixture) suspendedBy(t *testing.T) NonHumanIdentityAuthority {
	t.Helper()
	states, err := f.repo.GetNonHumanIdentityStates(f.ctx, []string{f.identity.ID})
	require.NoError(t, err)
	return states[f.identity.ID].SuspendedBy
}

// Every path stores the authority it suspended with, and the status in one
// write.
func TestNonHumanIdentitySuspension_EveryPathRecordsItsAuthority(t *testing.T) {
	for _, s := range nhiSuspenders() {
		t.Run(s.name, func(t *testing.T) {
			f := newNHIFixture(t)
			require.Equal(t, NonHumanIdentityAuthorityNone, f.suspendedBy(t))
			s.run(t, f)
			stored, err := f.repo.GetUser(f.ctx, f.identity.ID)
			require.NoError(t, err)
			assert.Equal(t, StatusDeactivated, stored.Status)
			assert.Equal(t, s.want, f.suspendedBy(t))
		})
	}
}

// Who may undo which suspension. The tenant governor suspends but does not
// reactivate: the authority chokepoint admits the owner, a project admin and
// the operator, and a suspension by a governor is lifted by a project admin or
// the operator.
func TestNonHumanIdentityReactivation_NeedsAtLeastTheSuspendersAuthority(t *testing.T) {
	type reactivator struct {
		name   string
		rank   NonHumanIdentityAuthority
		caller func(f *nhiFixture) NonHumanIdentityCaller
	}
	reactivators := []reactivator{
		{"the owner", NonHumanIdentityAuthorityOwner, func(f *nhiFixture) NonHumanIdentityCaller { return f.human(f.owner, nhiOwnerSID) }},
		{"a project admin", NonHumanIdentityAuthorityProjectAdmin, func(f *nhiFixture) NonHumanIdentityCaller { return f.human(f.admin, nhiAdminSID) }},
		{"the operator", NonHumanIdentityAuthorityOperator, func(f *nhiFixture) NonHumanIdentityCaller { return f.operator() }},
	}
	for _, s := range nhiSuspenders() {
		for _, r := range reactivators {
			t.Run(s.name+"/"+r.name, func(t *testing.T) {
				f := newNHIFixture(t)
				s.run(t, f)
				err := f.svc.ReactivateNonHumanIdentity(f.ctx, r.caller(f), f.identity.ID)
				stored, getErr := f.repo.GetUser(f.ctx, f.identity.ID)
				require.NoError(t, getErr)
				if r.rank >= s.want {
					require.NoError(t, err)
					assert.Equal(t, StatusActive, stored.Status)
					assert.Equal(t, NonHumanIdentityAuthorityNone, f.suspendedBy(t), "an active identity records no authority")
					return
				}
				require.ErrorIs(t, err, ErrPermissionDenied)
				assert.Equal(t, StatusDeactivated, stored.Status)
				assert.Equal(t, s.want, f.suspendedBy(t), "a refused reactivation changes nothing")
				assert.Equal(t, 1, f.writer.countOutcomeByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), actorOf(r.caller(f)), f.identity.ID, false), "the refusal is audited")
			})
		}
	}
}

func actorOf(c NonHumanIdentityCaller) string { return c.actorID() }

// A suspension that a higher authority repeats is raised to it, so the owner
// who suspended first cannot undo the admin's.
func TestNonHumanIdentitySuspension_AHigherAuthorityRaisesWhatTheOwnerDid(t *testing.T) {
	f := newNHIFixture(t)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "paused"))
	require.Equal(t, NonHumanIdentityAuthorityOwner, f.suspendedBy(t))

	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, "compromised"))
	assert.Equal(t, NonHumanIdentityAuthorityProjectAdmin, f.suspendedBy(t))
	assert.ErrorIs(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID), ErrPermissionDenied)

	// The owner repeating theirs lowers nothing.
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "again"))
	assert.Equal(t, NonHumanIdentityAuthorityProjectAdmin, f.suspendedBy(t))

	// The kill switch raises it too, as the operator's.
	_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.operator(), "", "incident")
	require.NoError(t, err)
	assert.Equal(t, NonHumanIdentityAuthorityOperator, f.suspendedBy(t))
	assert.ErrorIs(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID), ErrPermissionDenied, "a project admin cannot lift the operator's switch")
}

// The owner undoes their own suspension and the sweep's, nothing above.
func TestNonHumanIdentityReactivation_TheOwnerLiftsTheirOwnAndTheSweeps(t *testing.T) {
	f := newNHIFixture(t)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "paused"))
	require.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID))

	f.repo.mu.Lock()
	f.repo.users[f.identity.ID].CreatedAt = f.now.Add(-91 * 24 * time.Hour)
	f.repo.mu.Unlock()
	swept, err := f.svc.SweepNonHumanIdentities(f.ctx)
	require.NoError(t, err)
	require.Equal(t, []string{f.identity.ID}, swept.Dormant)
	assert.Equal(t, NonHumanIdentityAuthoritySweep, f.suspendedBy(t))
	require.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID))
}

// An active identity is refused as before, and nothing is audited as a
// refusal for authority.
func TestNonHumanIdentityReactivation_AnActiveOneIsNotDeactivated(t *testing.T) {
	f := newNHIFixture(t)
	err := f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.ErrorIs(t, err, ErrAccountNotDeactivated)
	assert.Zero(t, f.writer.countOutcomeByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, f.identity.ID, false))
}

// The write is conditional: an identity another caller reactivated between
// this caller's read and its write is refused, not written again.
func TestNonHumanIdentityReactivation_ALostRaceIsRefused(t *testing.T) {
	f := newNHIFixture(t)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, "paused"))
	f.repo.nhiBeforeReactivate = func() {
		f.repo.mu.Lock()
		defer f.repo.mu.Unlock()
		f.repo.users[f.identity.ID].Status = StatusActive
		f.repo.nhiState(f.identity.ID).SuspendedBy = NonHumanIdentityAuthorityNone
	}
	err := f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.ErrorIs(t, err, ErrAccountNotDeactivated)
	assert.Zero(t, f.writer.countOutcomeByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, f.identity.ID, true), "the lost race is no reactivation")
}

func TestNonHumanIdentityAuthority_Ranking(t *testing.T) {
	ranked := []NonHumanIdentityAuthority{
		NonHumanIdentityAuthorityNone, NonHumanIdentityAuthoritySweep, NonHumanIdentityAuthorityOwner,
		NonHumanIdentityAuthorityTenantAdmin, NonHumanIdentityAuthorityProjectAdmin, NonHumanIdentityAuthorityOperator,
	}
	for i, a := range ranked {
		for j, b := range ranked {
			assert.Equal(t, i > j, a.Outranks(b), "%v over %v", a, b)
		}
		assert.True(t, a.Valid())
		assert.Equal(t, i > 0, a.Acts(), "%v acts", a)
	}
	assert.False(t, NonHumanIdentityAuthority(-1).Valid())
	assert.False(t, (NonHumanIdentityAuthorityOperator + 1).Valid())
	assert.Equal(t, "unknown", (NonHumanIdentityAuthorityOperator + 1).String())
	assert.Equal(t, "tenant_admin", NonHumanIdentityAuthorityTenantAdmin.String())
}

func TestNonHumanIdentityAuthority_Standing(t *testing.T) {
	operator := nonHumanIdentityAuthority{NonHumanIdentityCaller: operatorCaller(operatorPrincipal{kind: OperatorKindAdminSecret}, SessionSignIn{}, "", ""), admin: true}
	console := nonHumanIdentityAuthority{NonHumanIdentityCaller: consoleAccountCaller(consolePrincipal{accountID: "console-1"}, SessionSignIn{}, "", ""), admin: true}
	assert.Equal(t, NonHumanIdentityAuthorityOperator, operator.standing())
	assert.Equal(t, NonHumanIdentityAuthorityProjectAdmin, console.standing(), "a console member answers for the project as a project admin does")
	assert.Equal(t, NonHumanIdentityAuthorityProjectAdmin, nonHumanIdentityAuthority{admin: true}.standing())
	assert.Equal(t, NonHumanIdentityAuthorityOwner, nonHumanIdentityAuthority{}.standing())
}

// A console member answers for the project as a project admin does: its
// suspension holds against the identity's owner, and it cannot lift the
// operator's.
func TestProjectNonHumanIdentities_ConsoleSuspensionsCarryAProjectAdminsAuthority(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.setConsole(`{"owner_non_human_identity_actions": ["deactivate","reactivate"]}`)
	ctx := consoleCtx()

	require.NoError(t, f.svc.DeactivateProjectNonHumanIdentity(ctx, f.call(), f.identity.ID, "incident"))
	states, err := f.target.GetNonHumanIdentityStates(ctx, []string{f.identity.ID})
	require.NoError(t, err)
	assert.Equal(t, NonHumanIdentityAuthorityProjectAdmin, states[f.identity.ID].SuspendedBy)

	owner := HumanCaller(testIdentityOwner, SessionSignIn{}, "", "")
	assert.ErrorIs(t, f.auth.ReactivateNonHumanIdentity(ctx, owner, f.identity.ID), ErrPermissionDenied, "the owner does not undo a console member's suspension")
	assert.Equal(t, StatusDeactivated, f.storeStatus(f.identity.ID))

	changed, err := f.target.SuspendNonHumanIdentity(ctx, f.identity.ID, NonHumanIdentityAuthorityOperator)
	require.NoError(t, err)
	require.True(t, changed)
	assert.ErrorIs(t, f.svc.ReactivateProjectNonHumanIdentity(ctx, f.call(), f.identity.ID), ErrPermissionDenied, "a console member does not undo the operator's suspension")
	assert.Equal(t, StatusDeactivated, f.storeStatus(f.identity.ID))
}
