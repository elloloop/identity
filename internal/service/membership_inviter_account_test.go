package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// graphUserDirectory is the UserDirectory over the accounts a fakeDB holds, the
// accounts AdminService writes: a test of a deactivation reads the account that
// DeactivateUser changed, not a copy.
type graphUserDirectory struct{ db *fakeDB }

func (d graphUserDirectory) GetUserInProject(ctx context.Context, projectID, userID string) (*User, error) {
	node, err := d.db.GetNode(ctx, projectID, userID, typeUser, userID)
	if err != nil || node == nil {
		return nil, err
	}
	return userFromNode(node), nil
}

// An invitation is its inviter's act: deactivating the inviter's account, which
// leaves their tenant membership active, takes the invitation back, whatever
// role it carries.
func TestAcceptTenantInvitation_RefusedAfterTheInviterIsDeactivated(t *testing.T) {
	const (
		inviterID = "user-inviter"
		operator  = "user-operator"
	)
	for _, role := range []string{RoleMember, RoleAdmin} {
		t.Run(role, func(t *testing.T) {
			db := newFakeDB()
			db.addUser(operator, "operator@acme.com", "Operator", RoleAdmin, StatusActive)
			db.addUser(inviterID, "inviter@acme.com", "Inviter", RoleMember, StatusActive)
			admin := newTestAdminService(db)

			f := newMembershipFixtureNoMail()
			f.memberships.inviters = graphUserDirectory{db: db}
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)
			f.seedMember(mTestProject, mTestTenant, inviterID, RoleAdmin)
			ctx := withProject(mTestProject)
			out, err := f.svc.CreateTenantInvitation(ctx, inviterID, SessionSignIn{}, mTestTenant, mInvitee, role, "")
			require.NoError(t, err)
			f.users.put(mTestProject, mInviteeID, mInvitee)

			require.NoError(t, admin.DeactivateUser(ctx, operator, inviterID, "left the company"))

			_, err = f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, out.RawToken)

			require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
			stored, getErr := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
			require.NoError(t, getErr)
			assert.Nil(t, stored, "an invitation whose inviter was deactivated gave a membership")
			kept, getErr := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, inviterID)
			require.NoError(t, getErr)
			require.NotNil(t, kept, "the deactivation left the inviter's membership, which is why the account must be read")
			assert.Equal(t, MembershipStatusActive, kept.Status)
		})
	}
}

// adminRolesAllowedBy and adminRolesNotAllowedBy are a request's project with
// and without non_human_identities.allow_admin_roles.
func adminRolesAllowedBy(ctx context.Context) context.Context {
	return WithProjectScope(ctx, hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		ProjectID:          mTestProject,
		Access:             ProjectAccessConfig{Mode: AccessModeOpen},
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))
}

func adminRolesNotAllowedBy(ctx context.Context) context.Context {
	return WithProjectScope(ctx, hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: mTestProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}}))
}

// A tenant invitation is held to the inviter's account as the sign-up path
// holds it, and to the role the account acts with: a non-human identity acts as
// a member while its project does not allow it an admin role, and then gives
// nothing above member.
func TestAcceptTenantInvitation_NeedsAnInviterAccountThatMayAct(t *testing.T) {
	const inviterID = "user-inviter"
	bot := User{ID: inviterID, Kind: UserKindNonHuman, OwnerUserID: "user-owner", Role: RoleAdmin, Status: StatusActive}
	account := func(base User, edit func(*User)) *User {
		edit(&base)
		return &base
	}
	human := User{ID: inviterID, Status: StatusActive}

	for name, c := range map[string]struct {
		// standing is the inviter's account when the invitation is accepted;
		// it is sent while the account is as it was when the invitation was
		// written, an active one.
		standing *User
		// sent and accepted are the project's settings at those two times.
		sent, accepted func(context.Context) context.Context
		invited        string
		refused        bool
	}{
		"an active human": {
			&human, adminRolesNotAllowedBy, adminRolesNotAllowedBy, RoleAdmin, false,
		},
		"a human pending deletion": {
			account(human, func(u *User) { u.Status = StatusPendingDeletion }), adminRolesNotAllowedBy, adminRolesNotAllowedBy, RoleMember, false,
		},
		"a deactivated human": {
			account(human, func(u *User) { u.Status = StatusDeactivated }), adminRolesNotAllowedBy, adminRolesNotAllowedBy, RoleMember, true,
		},
		"an anonymous account": {
			account(human, func(u *User) { u.IsAnonymous = true }), adminRolesNotAllowedBy, adminRolesNotAllowedBy, RoleMember, true,
		},
		"an account merged away": {
			account(human, func(u *User) { u.MergedIntoUserID = "user-survivor" }), adminRolesNotAllowedBy, adminRolesNotAllowedBy, RoleMember, true,
		},
		"a non-human identity, admin roles allowed": {
			&bot, adminRolesAllowedBy, adminRolesAllowedBy, RoleMember, false,
		},
		"a non-human identity once admin roles are off": {
			&bot, adminRolesAllowedBy, adminRolesNotAllowedBy, RoleMember, true,
		},
		"a deactivated non-human identity, admin roles allowed": {
			account(bot, func(u *User) { u.Status = StatusDeactivated }), adminRolesAllowedBy, adminRolesAllowedBy, RoleMember, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMembershipFixtureNoMail()
			f.memberships.inviters = f.users
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)
			f.seedMember(mTestProject, mTestTenant, inviterID, RoleAdmin)
			sentAs := *c.standing
			sentAs.Status, sentAs.IsAnonymous, sentAs.MergedIntoUserID = StatusActive, false, ""
			f.users.set(mTestProject, &sentAs)
			out, err := f.svc.CreateTenantInvitation(c.sent(withProject(mTestProject)), inviterID, SessionSignIn{}, mTestTenant, mInvitee, c.invited, "")
			require.NoError(t, err)
			f.users.put(mTestProject, mInviteeID, mInvitee)
			f.users.set(mTestProject, c.standing)

			_, err = f.svc.AcceptTenantInvitation(c.accepted(withProject(mTestProject)), mInviteeID, SessionSignIn{}, out.RawToken)

			if c.refused {
				require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
				return
			}
			require.NoError(t, err)
		})
	}
}

// A non-human identity gives only the member role, so an admin invitation it
// holds is refused when it is accepted even where its project allows it an
// admin role.
func TestAcceptTenantInvitation_ANonHumanIdentityGivesOnlyMember(t *testing.T) {
	const inviterID = "user-inviter"
	f := newMembershipFixtureNoMail()
	f.memberships.inviters = f.users
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedMember(mTestProject, mTestTenant, inviterID, RoleAdmin)
	f.users.set(mTestProject, &User{ID: inviterID, Kind: UserKindNonHuman, OwnerUserID: "user-owner", Role: RoleAdmin, Status: StatusActive})
	ctx := adminRolesAllowedBy(withProject(mTestProject))
	f.users.put(mTestProject, mInviteeID, mInvitee)
	// An admin invitation, written as the identity's: CreateTenantInvitation
	// would refuse to send one, so the invitation is re-attributed after it is.
	token := f.seedInvite(t)
	for _, inv := range f.invitations.byID {
		inv.InvitedBy = inviterID
	}

	_, err := f.svc.AcceptTenantInvitation(ctx, mInviteeID, SessionSignIn{}, token)

	require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
}
