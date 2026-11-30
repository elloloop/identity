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
)

// invalidations counts the times the session cache was dropped whole.
type invalidations struct{ all int }

func (i *invalidations) Invalidate(string) {}
func (i *invalidations) InvalidateAll()    { i.all++ }

// tenantIdentityFixture is a tenant with a human owner and a plain member,
// a project admin outside it, two active non-human identities and a
// deactivated one, in a project that has non-human identities on.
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
	for id, user := range map[string]*User{
		tnOwnerID:   {ID: tnOwnerID, Email: "owner@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnMemberID:  {ID: tnMemberID, Email: "member@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnAdminID:   {ID: tnAdminID, Email: "admin@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleAdmin},
		tnHumanID:   {ID: tnHumanID, Email: "human@acme.example", EmailVerified: true, Status: StatusActive, Role: RoleMember},
		tnBotID:     {ID: tnBotID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Builder", Role: RoleMember, Status: StatusActive},
		tnBotTwoID:  {ID: tnBotTwoID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Reviewer", Role: RoleMember, Status: StatusActive},
		tnBotGoneID: {ID: tnBotGoneID, Kind: UserKindNonHuman, OwnerUserID: tnOwnerID, Name: "Retired", Role: RoleMember, Status: StatusDeactivated},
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

// The operator, a tenant's owner and a project admin each add a non-human
// identity to a tenant by its id, as an active member with the member role,
// and each add is audited under who made it.
func TestAddNonHumanIdentityTenantMember_AdmittedCallers(t *testing.T) {
	for name, tc := range map[string]struct {
		caller NonHumanIdentityCaller
		actor  string
	}{
		"operator":      {operatorOfTenants, OperatorActorID},
		"tenant owner":  {NonHumanIdentityCaller{UserID: tnOwnerID, IP: "203.0.113.9", UserAgent: "console"}, tnOwnerID},
		"project admin": {NonHumanIdentityCaller{UserID: tnAdminID}, tnAdminID},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTenantIdentityFixture(t)

			m, err := f.svc.AddNonHumanIdentityTenantMember(f.ctx, tc.caller, " "+mTestTenant+" ", " "+tnBotID+" ")
			require.NoError(t, err)
			assert.Equal(t, tnBotID, m.UserID)
			assert.Equal(t, RoleMember, m.Role)
			assert.Equal(t, MembershipStatusActive, m.Status)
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
		"a human target":            {f.ctx, asOwner, mTestTenant, tnMemberID, ErrIneligibleTenantMember},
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
	require.Len(t, steps, 2, "the two targets that were not active identities")
	for _, d := range steps {
		assert.Equal(t, "not_an_active_non_human_identity", d["step"])
	}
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
	require.NoError(t, err, "a project admin may throw it for a tenant they are not in")
	assert.Equal(t, MembershipStatusSuspended, f.membershipOf(tnBotID).Status)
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

	f.svc.sessions = nil
	f.users.getErr = nil
	assert.NoError(t, f.svc.forgetNonHumanIdentityTenantSessions(f.ctx, mTestProject, tnBotID), "no cache, nothing to drop")
}

// A non-human identity is a tenant's admin only while the project allows
// admin roles for identities and the identity is active; a human is judged as
// ever.
func TestEligibleTenantAdmin_NonHumanIdentities(t *testing.T) {
	allowed := WithProjectScope(context.Background(), &ProjectScope{ProjectID: mTestProject, NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}})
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
