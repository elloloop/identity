package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recoverySessionScope is a project where recovery emails sign in, so a
// session that names no recovery email behind it cannot show its address is
// still the account's.
func recoverySessionScope(projectID string) context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:  testHostMail,
		ProjectID:      projectID,
		Access:         ProjectAccessConfig{Mode: AccessModeOpen},
		RecoveryEmails: ProjectRecoveryEmailsConfig{Enabled: true, SignIn: true},
	}))
}

// recoverySignIn is the sign-in of a session a recovery email opened that
// names no recovery email.
var recoverySignIn = SessionSignIn{AMR: []string{AMRRecoveryEmail}}

// A membership outlasts the session that asks for it, so a session a
// recovery email may have opened accepts no invitation: nothing is granted
// and the invitation stays open for a session that may.
func TestAcceptTenantInvitation_RefusesAHeldSession(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.svc.WithAccounts(newFakeRepo())
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)
	ctx := recoverySessionScope(mTestProject)

	_, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, recoverySignIn, rawToken)
	require.ErrorIs(t, err, ErrRecoverySession)

	stored, getErr := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.NoError(t, getErr)
	assert.Nil(t, stored, "a held session was made a member")
	invs, listErr := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.NoError(t, listErr)
	require.Len(t, invs, 1)
	assert.Equal(t, InvitationStatusPending, invs[0].Status, "a refused session spent the invitation")

	m, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err, "a session no recovery email opened accepts it")
	assert.Equal(t, RoleAdmin, m.Role)
}

// With no account store, a session a recovery email may have opened cannot
// be shown to be free of a hold, so it is refused.
func TestAcceptTenantInvitation_HeldSessionWithoutAccountsIsUnavailable(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)

	_, err := f.svc.AcceptTenantInvitation(recoverySessionScope(mTestProject), mInviteeID, recoverySignIn, rawToken)
	require.ErrorIs(t, err, ErrServiceUnavailable)
}

// Joining a tenant through the account's email domain makes a membership
// that outlasts the session, so a session a recovery email may have opened
// joins none.
func TestJoinTenantByDomain_RefusesAHeldSession(t *testing.T) {
	f := newJoinFixture()
	f.svc.WithAccounts(newFakeRepo())
	ctx := recoverySessionScope(ssProject)

	_, err := f.svc.JoinTenantByDomain(ctx, joinerID, recoverySignIn, ownTenant, "", "")
	require.ErrorIs(t, err, ErrRecoverySession)
	stored, getErr := f.members.GetMembership(context.Background(), ssProject, ownTenant, joinerID)
	require.NoError(t, getErr)
	assert.Nil(t, stored, "a held session joined a tenant")

	m, err := f.svc.JoinTenantByDomain(ctx, joinerID, SessionSignIn{}, ownTenant, "", "")
	require.NoError(t, err, "a session no recovery email opened joins")
	assert.Equal(t, joinerID, m.UserID)
}
