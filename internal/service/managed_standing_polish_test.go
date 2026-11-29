package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A managed standing that cannot be read fails closed and is retryable: it is
// ErrUnavailable as well as ErrAccountNotActive, on sign-in, on an non-human
// identity key exchange and in non-human identity OAuth admission, which keeps
// the grant.
func TestManagedStandingUnread_IsUnavailableEverywhere(t *testing.T) {
	require.ErrorIs(t, errManagedStandingUnread, ErrUnavailable)
	require.ErrorIs(t, errManagedStandingUnread, ErrAccountNotActive)
	require.False(t, isNonHumanIdentityOAuthAdmissionRefusal(errManagedStandingUnread), "an unread standing ends no grant or machine")

	failing := &managedMembershipsMock{get: func(string, string, string) (*TenantMembership, error) { return nil, errors.New("db down") }}
	svc, _, _ := managedSignedIn(t)
	svc.WithManagedMemberships(failing, tenantIn(TenantStatusClaimed))
	_, err := svc.PasswordLogin(managedScope(admitted()), maAddress, signupPassword, "", "")
	require.ErrorIs(t, err, ErrUnavailable, "sign-in")

	repo := newFakeRepo()
	approver := seedPerson(repo, "admin@acme.example.com")
	repo.mu.Lock()
	approver.Role, approver.ManagedByTenantID, approver.SetUpAtMs = RoleAdmin, mTestTenant, 1
	repo.mu.Unlock()
	lead := seedPerson(repo, "lead@example.com")
	nonHumanIdentity := seedNonHumanIdentity(repo, lead.ID)
	keys := &NonHumanIdentityKeyService{auth: newTestAuthService(t, repo).WithManagedMemberships(failing, tenantIn(TenantStatusClaimed)), base: repo}
	_, err = keys.standingBehind(managedScope(admitted()), &NonHumanIdentityKey{ApprovedByUserID: approver.ID, NonHumanIdentityOwnerUserID: lead.ID, NonHumanIdentityID: nonHumanIdentity.ID})
	require.ErrorIs(t, err, ErrUnavailable, "non-human identity key exchange")
}

// A grant or machine whose owner is refused admission for good is revoked at
// that exchange and stays revoked: once the owner is admitted again, they
// authorize the non-human identity anew. A standing that could not be read
// revokes nothing.
func TestNonHumanIdentityMachine_RevokedOnAnOwnerRefusalStaysRevoked(t *testing.T) {
	oauth, base, raw := machineAdmissionFixture(t)
	repo := &revokingMachineRepo{machineAdmissionRepo: base}
	oauth.base = repo
	oauth.auth.cfg.IDVRequired = true

	_, _, _, err := oauth.machineAccess(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: base.stale.ID, Operation: NonHumanIdentityMachineRoster}, raw)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	require.Equal(t, 1, repo.revoked, "the machine is revoked at the refused exchange")

	base.authority.Owner.IDVVerified = true
	_, _, _, err = oauth.machineAccess(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: base.stale.ID, Operation: NonHumanIdentityMachineRoster}, raw)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant, "the owner admitted again does not bring the machine back")
	require.Equal(t, 1, repo.revoked)
}

// revokingMachineRepo records a machine's revocation and keeps it revoked.
type revokingMachineRepo struct {
	*machineAdmissionRepo
	revoked int
}

func (r *revokingMachineRepo) WithProject(string) Repository { return r }

func (r *revokingMachineRepo) MutateNonHumanIdentityMachine(_ context.Context, _ string, m NonHumanIdentityMachineMutation) (*NonHumanIdentityMachine, error) {
	if m.Operation == NonHumanIdentityMachineRevoke {
		r.revoked++
		r.authority.Machine.RevokedAtMs = m.AtMs
		r.stale.RevokedAtMs = m.AtMs
	}
	return r.authority.Machine.Clone(), nil
}

// The refusal log names the calling surface, once per refusal.
func TestManagedStanding_RefusalLogNamesTheSurfaceOnce(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	j := managedStanding{memberships: &managedMembershipsMock{get: membershipIn(MembershipStatusSuspended)}, tenants: tenantIn(TenantStatusClaimed), logger: zap.New(core)}
	user := &User{ID: "m", Status: StatusActive, ManagedByTenantID: mTestTenant, SetUpAtMs: 1}
	surfaces := []string{"session", "refresh", "non_human_identity_owner"}
	for _, surface := range surfaces {
		require.ErrorIs(t, j.refuse(context.Background(), mTestProject, user, surface), ErrAccountNotActive)
	}
	entries := logs.FilterMessage("managed_account_refused").All()
	require.Len(t, entries, len(surfaces), "one line per refusal")
	for i, surface := range surfaces {
		require.Equal(t, surface, entries[i].ContextMap()["surface"])
	}
}

// A non-human identity key a project admin approved needs the non-human
// identity's owner to be an active person, and, when a tenant manages the
// owner's account, in standing in it: an owner suspended, deactivated or
// deleted, or out of standing in its tenant, stands behind no token.
func TestNonHumanIdentityKeyStandingBehind_AdminApprovalNeedsAnActivePersonalOwner(t *testing.T) {
	ctx := managedScope(admitted())
	for name, mutate := range map[string]func(repo *fakeRepo, owner *User, reader *managedMembershipsMock){
		"owner suspended":   func(_ *fakeRepo, o *User, _ *managedMembershipsMock) { o.Status = "suspended" },
		"owner deactivated": func(_ *fakeRepo, o *User, _ *managedMembershipsMock) { o.Status = StatusDeactivated },
		"owner deleted":     func(r *fakeRepo, o *User, _ *managedMembershipsMock) { delete(r.users, o.ID) },
		"managed owner out of standing": func(_ *fakeRepo, o *User, m *managedMembershipsMock) {
			o.ManagedByTenantID, o.SetUpAtMs = mTestTenant, 1
			m.get = membershipIn(MembershipStatusSuspended)
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			admin := seedPerson(repo, "admin@example.com")
			owner := seedPerson(repo, "owner@example.com")
			repo.mu.Lock()
			admin.Role = RoleAdmin
			repo.mu.Unlock()
			nonHumanIdentity := seedNonHumanIdentity(repo, owner.ID)
			reader := &managedMembershipsMock{get: membershipIn(MembershipStatusActive)}
			keys := &NonHumanIdentityKeyService{auth: newTestAuthService(t, repo).WithManagedMemberships(reader, tenantIn(TenantStatusClaimed)), base: repo}
			key := &NonHumanIdentityKey{ApprovedByUserID: admin.ID, NonHumanIdentityOwnerUserID: owner.ID, NonHumanIdentityID: nonHumanIdentity.ID}
			_, err := keys.standingBehind(ctx, key)
			require.NoError(t, err, "an active personal owner")
			repo.mu.Lock()
			mutate(repo, owner, reader)
			repo.mu.Unlock()
			_, err = keys.standingBehind(ctx, key)
			require.ErrorIs(t, err, ErrUnauthenticated)
		})
	}
}
