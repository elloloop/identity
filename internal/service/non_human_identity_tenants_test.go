package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	tnOwnerID   = "user-tenant-owner"
	tnMemberID  = "user-tenant-member"
	tnAdminID   = "user-project-admin"
	tnHumanID   = "user-other-human"
	tnBotID     = "bot-1"
	tnBotTwoID  = "bot-2"
	tnBotGoneID = "bot-deactivated"
	// tnTenantAdminID is an admin of the tenant who owns none of its identities.
	tnTenantAdminID = "user-tenant-admin"
	// tnMemberBotID is an identity owned by a plain member of the tenant, and
	// tnForeignBotID one owned by a human outside it.
	tnMemberBotID  = "bot-of-a-member"
	tnForeignBotID = "bot-of-a-stranger"
)

// invalidations counts the times the session cache was dropped whole.
type invalidations struct{ all int }

func (i *invalidations) Invalidate(string) {}
func (i *invalidations) InvalidateAll()    { i.all++ }

// tenantIdentityFixture is a tenant with a human owner, an admin who owns no
// identity and a plain member, a project admin outside it, two active
// non-human identities of the owner and a deactivated one, and one identity
// each of the member and of a stranger, in a project that has non-human
// identities on.
type tenantIdentityFixture struct {
	*membershipFixture
	audit    *recordingAuditWriter
	sessions *invalidations
	ctx      context.Context
}

func newTenantIdentityFixture(t *testing.T) *tenantIdentityFixture {
	t.Helper()
	f := newMembershipFixture()
	f.svc.cfg.NonHumanIdentitiesEnabled = true
	writer := newRecordingAuditWriter()
	f.svc.audit = audit.NewLogger(writer, mTestProject, zap.NewNop())
	sessions := &invalidations{}
	f.svc.sessions = sessions
	f.seedAdmin(mTestProject, mTestTenant, tnOwnerID)
	f.seedMember(mTestProject, mTestTenant, tnMemberID, RoleMember)
	f.seedMember(mTestProject, mTestTenant, tnTenantAdminID, RoleAdmin)
	f.svc.WithNonHumanIdentityReach(newOwnerReach(f.users, mTestProject))
	for id, user := range map[string]*User{
		tnOwnerID:       {ID: tnOwnerID, Email: "owner@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnMemberID:      {ID: tnMemberID, Email: "member@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnAdminID:       {ID: tnAdminID, Email: "admin@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleAdmin},
		tnHumanID:       {ID: tnHumanID, Email: "human@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnBotID:         {ID: tnBotID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Builder", Role: RoleMember, Status: StatusActive},
		tnBotTwoID:      {ID: tnBotTwoID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Reviewer", Role: RoleMember, Status: StatusActive},
		tnBotGoneID:     {ID: tnBotGoneID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Retired", Role: RoleMember, Status: StatusDeactivated},
		tnTenantAdminID: {ID: tnTenantAdminID, Email: "tenant-admin@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnMemberBotID:   {ID: tnMemberBotID, Kind: UserKindNonHuman, OwnerUserID: tnMemberID, Name: "Helper", Role: RoleMember, Status: StatusActive},
		tnForeignBotID:  {ID: tnForeignBotID, Kind: UserKindNonHuman, OwnerUserID: tnHumanID, Name: "Visitor", Role: RoleMember, Status: StatusActive},
	} {
		_ = id
		f.users.set(mTestProject, user)
	}
	return &tenantIdentityFixture{membershipFixture: f, audit: writer, sessions: sessions, ctx: withProject(mTestProject)}
}

func (f *tenantIdentityFixture) membershipOf(userID string) *TenantMembership {
	m := f.memberships.byKey[f.memberships.key(mTestProject, mTestTenant, userID)]
	if m == nil {
		return nil
	}
	out := *m
	return &out
}

var operatorOfTenants = NonHumanIdentityCaller{operator: &operatorPrincipal{}}

// The operator, and a tenant's owner who owns the identity, each add a
// non-human identity to a tenant by its id, as an active member with the
// member role, and each add is audited under who made it and recorded as
// who granted the role.
func TestAddNonHumanIdentityTenantMember_AdmittedCallers(t *testing.T) {
	for name, tc := range map[string]struct {
		caller NonHumanIdentityCaller
		actor  string
		grant  string
	}{
		"operator":     {operatorOfTenants, OperatorActorID, OperatorActorID},
		"tenant owner": {NonHumanIdentityCaller{UserID: tnOwnerID, IP: "203.0.113.9", UserAgent: "console"}, tnOwnerID, tnOwnerID},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTenantIdentityFixture(t)

			m, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, tc.caller, " "+mTestTenant+" ", " "+tnBotID+" ")
			require.NoError(t, err)
			assert.Equal(t, tnBotID, m.UserID)
			assert.Equal(t, RoleMember, m.Role)
			assert.Equal(t, MembershipStatusActive, m.Status)
			assert.Equal(t, tc.grant, m.RoleGrantedBy)
			require.NotNil(t, f.membershipOf(tnBotID))
			assert.Equal(t, 1, f.audit.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), tc.actor, tnBotID))

			again, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, tc.caller, mTestTenant, tnBotID)
			require.NoError(t, err, "an active member keeps its membership")
			assert.Equal(t, m.ID, again.ID)
			assert.Equal(t, 1, f.audit.countByEventType(string(audit.EventTenantMemberAdded)), "adding again records nothing")
		})
	}
}

// Whatever is wrong with the request or the caller, no identity is added and
// the caller is told why.
func TestAddNonHumanIdentityTenantMember_Refusals(t *testing.T) {
	f := newTenantIdentityFixture(t)
	asOwner := NonHumanIdentityCaller{UserID: tnOwnerID}

	for name, tc := range map[string]struct {
		ctx      context.Context
		caller   NonHumanIdentityCaller
		tenantID string
		identity string
		want     error
	}{
		"no project in the request": {context.Background(), asOwner, mTestTenant, tnBotID, ErrPermissionDenied},
		"blank tenant":              {f.ctx, asOwner, " ", tnBotID, ErrInvalidArgument},
		"blank identity":            {f.ctx, asOwner, mTestTenant, " ", ErrInvalidArgument},
		"no caller":                 {f.ctx, NonHumanIdentityCaller{}, mTestTenant, tnBotID, ErrUnauthenticated},
		"a non-human caller":        {f.ctx, NonHumanIdentityCaller{UserID: tnBotTwoID}, mTestTenant, tnBotID, ErrPermissionDenied},
		"a plain tenant member":     {f.ctx, NonHumanIdentityCaller{UserID: tnMemberID}, mTestTenant, tnBotID, ErrPermissionDenied},
		"a stranger to the tenant":  {f.ctx, NonHumanIdentityCaller{UserID: tnHumanID}, mTestTenant, tnBotID, ErrPermissionDenied},
		"a human target":            {f.ctx, asOwner, mTestTenant, tnMemberID, ErrPermissionDenied},
		"nothing":                   {f.ctx, asOwner, mTestTenant, "no-such-account", ErrPermissionDenied},
		"a deactivated identity":    {f.ctx, asOwner, mTestTenant, tnBotGoneID, ErrIneligibleTenantMember},
	} {
		_, err := f.svc.AddNonHumanIdentityTenantMember(tc.ctx, tc.caller, tc.tenantID, tc.identity)
		assert.ErrorIs(t, err, tc.want, name)
	}
	assert.Nil(t, f.membershipOf(tnBotID))
	assert.Nil(t, f.membershipOf(tnBotGoneID))

	refused := f.audit.detailsOf(string(audit.EventTenantAdminRefused))
	var reasons []string
	for _, d := range refused {
		reasons = append(reasons, d["reason"].(string))
	}
	assert.ElementsMatch(t, []string{"caller_kind", "not_tenant_admin", "not_tenant_admin"}, reasons, "each refused caller is audited with why")
	steps := f.audit.detailsOf(string(audit.EventTenantMemberAdded))
	require.Len(t, steps, 1, "the one target that was not an active identity")
	assert.Equal(t, "not_an_active_non_human_identity", steps[0]["step"])
}

// Adding an identity to a tenant takes both sides: an active owner or admin of
// the tenant, and authority over the identity. A caller with one and not the
// other adds nothing, and is refused whatever the id names.
func TestAddNonHumanIdentityTenantMember_NeedsBothSides(t *testing.T) {
	f := newTenantIdentityFixture(t)
	reach := newOwnerReach(f.users, mTestProject)
	f.svc.WithNonHumanIdentityReach(reach)

	for name, tc := range map[string]struct {
		caller   NonHumanIdentityCaller
		identity string
	}{
		"a tenant admin who does not own the identity": {NonHumanIdentityCaller{UserID: tnTenantAdminID}, tnBotID},
		"an owner of the identity who is no governor":  {NonHumanIdentityCaller{UserID: tnMemberID}, tnMemberBotID},
		"a project admin who governs no tenant":        {NonHumanIdentityCaller{UserID: tnAdminID}, tnBotID},
		"a tenant owner for an identity of a stranger": {NonHumanIdentityCaller{UserID: tnOwnerID}, tnForeignBotID},
		"the owner of an identity outside the tenancy": {NonHumanIdentityCaller{UserID: tnHumanID}, tnForeignBotID},
	} {
		_, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, tc.caller, mTestTenant, tc.identity)
		assert.ErrorIs(t, err, ErrPermissionDenied, name)
		assert.Nil(t, f.membershipOf(tc.identity), name)
	}
	assert.Zero(t, f.audit.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), tnTenantAdminID, tnBotID), "nothing was added")

	_, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, NonHumanIdentityCaller{UserID: tnOwnerID}, mTestTenant, tnBotID)
	require.NoError(t, err, "an owner of the tenant who owns the identity adds it")
}

// A tenant owner who has no authority over the id is refused the same way
// whether it names another's identity, a human or nothing, so the call tells
// nothing of what exists.
func TestAddNonHumanIdentityTenantMember_RefusalsAreAlike(t *testing.T) {
	f := newTenantIdentityFixture(t)
	asTenantAdmin := NonHumanIdentityCaller{UserID: tnTenantAdminID}

	var refusals []string
	for _, id := range []string{tnBotID, tnMemberID, "no-such-account"} {
		_, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, asTenantAdmin, mTestTenant, id)
		require.ErrorIs(t, err, ErrPermissionDenied, id)
		refusals = append(refusals, err.Error())
	}
	assert.Equal(t, []string{refusals[0], refusals[0], refusals[0]}, refusals)
}

// With no authority over identities wired, no identity is added: the rule is
// not one to skip.
func TestAddNonHumanIdentityTenantMember_RefusedWithoutTheAuthority(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.svc.reach = nil

	_, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, NonHumanIdentityCaller{UserID: tnOwnerID}, mTestTenant, tnBotID)
	assert.ErrorIs(t, err, ErrServiceUnavailable)
	assert.Nil(t, f.membershipOf(tnBotID))
}

// With the feature off the whole surface says so, before looking at who asks.
func TestAddNonHumanIdentityTenantMember_FeatureOff(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.svc.cfg.NonHumanIdentitiesEnabled = false

	_, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, operatorOfTenants, mTestTenant, tnBotID)
	assert.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, operatorOfTenants, mTestTenant, "")
	assert.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
}

// A tenant's own decisions about an identity stand: it cannot be put back by
// the call that adds, and a suspended tenant is not governed.
func TestAddNonHumanIdentityTenantMember_RespectsTheTenant(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.seedMember(mTestProject, mTestTenant, tnBotID, RoleMember)
	_, _, err := f.memberships.SuspendMembership(f.ctx, mTestProject, mTestTenant, tnBotID)
	require.NoError(t, err)

	_, err = f.svc.AddNonHumanIdentityTenantMember(f.ctx, operatorOfTenants, mTestTenant, tnBotID)
	assert.ErrorIs(t, err, ErrMemberRefusedByTenant, "a suspended membership")

	f.memberships.removed[f.memberships.key(mTestProject, mTestTenant, tnBotTwoID)] = true
	_, err = f.svc.AddNonHumanIdentityTenantMember(f.ctx, operatorOfTenants, mTestTenant, tnBotTwoID)
	assert.ErrorIs(t, err, ErrMemberRefusedByTenant, "a removal")

	f.tenants.byID[mTestProject+"/"+mTestTenant].Status = TenantStatusSuspended
	_, err = f.svc.AddNonHumanIdentityTenantMember(f.ctx, operatorOfTenants, mTestTenant, tnBotGoneID)
	assert.ErrorIs(t, err, ErrPermissionDenied, "a suspended tenant is not governed, even by the operator")
}

// A tenant's kill switch suspends every non-human identity in it and no human,
// keeps the identities active in the project, drops the session cache, and
// audits each suspension and the switch itself.
func TestSuspendNonHumanIdentityMemberships_SuspendsOnlyTheTenantsIdentities(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.seedMember(mTestProject, mTestTenant, tnBotID, RoleMember)
	f.seedMember(mTestProject, mTestTenant, tnBotTwoID, RoleAdmin)
	f.seedMember(mTestProject, mTestTenant, tnBotGoneID, RoleMember)
	_, _, err := f.memberships.SuspendMembership(f.ctx, mTestProject, mTestTenant, tnBotGoneID)
	require.NoError(t, err)
	owner := NonHumanIdentityCaller{UserID: tnOwnerID, IP: "203.0.113.9"}

	suspended, err := f.svc.SuspendNonHumanIdentityMemberships(f.ctx, owner, " "+mTestTenant+" ", "  compromised key  ")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{tnBotID, tnBotTwoID}, suspended, "the one already suspended is not counted")
	for _, id := range []string{tnBotID, tnBotTwoID, tnBotGoneID} {
		assert.Equal(t, MembershipStatusSuspended, f.membershipOf(id).Status, id)
	}
	assert.Equal(t, MembershipStatusActive, f.membershipOf(tnOwnerID).Status, "a human owner is untouched")
	assert.Equal(t, MembershipStatusActive, f.membershipOf(tnMemberID).Status, "a human member is untouched")
	assert.Equal(t, 2, f.sessions.all, "the cache is dropped after each identity's write")
	assert.Equal(t, 1, f.audit.countByEventTypeActorTarget(string(audit.EventNonHumanIdentitiesSuspended), tnOwnerID, tnBotID))
	assert.Equal(t, 1, f.audit.countByEventTypeActorTarget(string(audit.EventNonHumanIdentitiesSuspended), tnOwnerID, tnBotTwoID))
	assert.Equal(t, 2, f.audit.countByEventType(string(audit.EventNonHumanIdentitiesSuspended)))

	switches := f.audit.detailsOf(string(audit.EventNonHumanIdentityKillSwitch))
	require.Len(t, switches, 1)
	assert.Equal(t, NonHumanIdentitySuspendedByTenant, switches[0]["scope"])
	assert.Equal(t, mTestTenant, switches[0]["tenant_id"])
	assert.EqualValues(t, 2, switches[0]["suspended"])
	assert.Equal(t, "compromised key", switches[0]["reason"])

	again, err := f.svc.SuspendNonHumanIdentityMemberships(f.ctx, operatorOfTenants, mTestTenant, "")
	require.NoError(t, err)
	assert.Empty(t, again, "a second throw finds nothing to suspend")
	assert.Equal(t, 2, f.audit.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)), "but is still recorded")
}

// The kill switch asks for a bounded reason, a tenant and an admitted caller.
func TestSuspendNonHumanIdentityMemberships_Refusals(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.seedMember(mTestProject, mTestTenant, tnBotID, RoleMember)

	_, err := f.svc.SuspendNonHumanIdentityMemberships(context.Background(), operatorOfTenants, mTestTenant, "")
	assert.ErrorIs(t, err, ErrPermissionDenied, "no project in the request")
	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, operatorOfTenants, " ", "")
	assert.ErrorIs(t, err, ErrInvalidArgument, "blank tenant")
	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, operatorOfTenants, mTestTenant, strings.Repeat("r", nonHumanIdentitySuspendReasonMaxRunes+1))
	assert.ErrorIs(t, err, ErrInvalidArgument, "reason too long")
	for name, caller := range map[string]NonHumanIdentityCaller{
		"a plain member": {UserID: tnMemberID},
		"a bot":          {UserID: tnBotTwoID},
		"nobody":         {},
	} {
		_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, caller, mTestTenant, "")
		assert.Error(t, err, name)
	}
	assert.Equal(t, MembershipStatusActive, f.membershipOf(tnBotID).Status, "no refusal suspended anything")
	assert.Zero(t, f.audit.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)))

	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, NonHumanIdentityCaller{UserID: tnAdminID}, mTestTenant, "")
	assert.ErrorIs(t, err, ErrPermissionDenied, "a project admin who governs no part of the tenant may not cut its members")
	assert.Equal(t, MembershipStatusActive, f.membershipOf(tnBotID).Status)
	assert.Zero(t, f.audit.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)))

	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, NonHumanIdentityCaller{UserID: tnTenantAdminID}, mTestTenant, "")
	require.NoError(t, err, "an admin of the tenant may, whoever owns the identities")
	assert.Equal(t, MembershipStatusSuspended, f.membershipOf(tnBotID).Status)
}

// A project admin who is also an owner or admin of the tenant may throw its
// kill switch as that, and an operator may throw it anywhere.
func TestSuspendNonHumanIdentityMemberships_TheTenantsOwnerAdminAndTheOperator(t *testing.T) {
	f := newTenantIdentityFixture(t)
	f.seedMember(mTestProject, mTestTenant, tnBotID, RoleMember)
	f.seedMember(mTestProject, mTestTenant, tnAdminID, RoleAdmin)

	suspended, err := f.svc.SuspendNonHumanIdentityMemberships(f.ctx, NonHumanIdentityCaller{UserID: tnAdminID}, mTestTenant, "")
	require.NoError(t, err)
	assert.Equal(t, []string{tnBotID}, suspended)

	f.seedMember(mTestProject, mTestTenant, tnBotTwoID, RoleMember)
	_, err = f.svc.SuspendNonHumanIdentityMemberships(f.ctx, operatorOfTenants, mTestTenant, "")
	require.NoError(t, err)
	assert.Equal(t, MembershipStatusSuspended, f.membershipOf(tnBotTwoID).Status)
}

// Ending a member's tenancy drops the session cache only for a non-human
// identity, whose tenant-bound sessions the store ended without naming.
func TestForgetNonHumanIdentityTenantSessions(t *testing.T) {
	f := newTenantIdentityFixture(t)

	require.NoError(t, f.svc.forgetNonHumanIdentityTenantSessions(f.ctx, mTestProject, tnMemberID))
	assert.Zero(t, f.sessions.all, "a human's sessions are not tenant-bound")
	require.NoError(t, f.svc.forgetNonHumanIdentityTenantSessions(f.ctx, mTestProject, tnBotID))
	assert.Equal(t, 1, f.sessions.all)

	f.users.getErr = errors.New("directory down")
	assert.ErrorContains(t, f.svc.forgetNonHumanIdentityTenantSessions(f.ctx, mTestProject, tnBotID), "directory down")
	assert.Equal(t, 2, f.sessions.all, "a member who cannot be read may be an identity: the cache goes")

	f.svc.sessions = nil
	f.users.getErr = nil
	assert.NoError(t, f.svc.forgetNonHumanIdentityTenantSessions(f.ctx, mTestProject, tnBotID), "no cache, nothing to drop")
}

// A non-human identity is a tenant's admin only while the project allows
// admin roles for identities and the identity is active; a human is judged as
// ever.
func TestEligibleTenantAdmin_NonHumanIdentities(t *testing.T) {
	allowed := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: mTestProject, NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}}))
	denied := withProject(mTestProject)
	active := &User{ID: tnBotID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Status: StatusActive}
	gone := &User{ID: tnBotGoneID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Status: StatusDeactivated}

	assert.NoError(t, eligibleTenantAdmin(allowed, active))
	assert.ErrorIs(t, eligibleTenantAdmin(allowed, gone), ErrIneligibleTenantAdmin)
	assert.ErrorIs(t, eligibleTenantAdmin(denied, active), ErrIneligibleTenantAdmin)

	human := &User{ID: tnOwnerID, Email: "owner@acme.example", EmailVerified: true, Status: StatusActive}
	assert.Equal(t, requireEligibleTenantAdmin(human), eligibleTenantAdmin(denied, human))
	unverified := &User{ID: tnHumanID, Email: "human@acme.example", Status: StatusActive}
	assert.Equal(t, requireEligibleTenantAdmin(unverified), eligibleTenantAdmin(allowed, unverified))
}
