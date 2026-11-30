package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A managed standing that cannot be read fails closed and is retryable: it
// is ErrUnavailable as well as ErrAccountNotActive, on sign-in and in agent
// OAuth admission, which keeps the grant.
func TestManagedStandingUnread_IsUnavailableEverywhere(t *testing.T) {
	require.ErrorIs(t, errManagedStandingUnread, ErrUnavailable)
	require.ErrorIs(t, errManagedStandingUnread, ErrAccountNotActive)
	require.False(t, isAgentOAuthAdmissionRefusal(errManagedStandingUnread), "an unread standing ends no grant or machine")

	failing := &managedMembershipsMock{get: func(string, string, string) (*TenantMembership, error) { return nil, errors.New("db down") }}
	svc, _, _ := managedSignedIn(t)
	svc.WithManagedMemberships(failing, tenantIn(TenantStatusClaimed))
	_, err := svc.PasswordLogin(managedScope(admitted()), maAddress, signupPassword, "", "")
	require.ErrorIs(t, err, ErrUnavailable, "sign-in")
}

// A grant or machine whose owner is refused admission for good is revoked at
// that exchange and stays revoked: once the owner is admitted again, they
// authorize the agent anew. A standing that could not be read revokes
// nothing.
func TestAgentMachine_RevokedOnAnOwnerRefusalStaysRevoked(t *testing.T) {
	oauth, base, raw := machineAdmissionFixture(t)
	repo := &revokingMachineRepo{machineAdmissionRepo: base}
	oauth.base = repo
	oauth.auth.cfg.IDVRequired = true

	_, _, _, err := oauth.machineAccess(t.Context(), AgentMachineChallengeRequest{MachineID: base.stale.ID, Operation: AgentMachineRoster}, raw)
	require.ErrorIs(t, err, ErrAgentOAuthGrant)
	require.Equal(t, 1, repo.revoked, "the machine is revoked at the refused exchange")

	base.authority.Owner.IDVVerified = true
	_, _, _, err = oauth.machineAccess(t.Context(), AgentMachineChallengeRequest{MachineID: base.stale.ID, Operation: AgentMachineRoster}, raw)
	require.ErrorIs(t, err, ErrAgentOAuthGrant, "the owner admitted again does not bring the machine back")
	require.Equal(t, 1, repo.revoked)
}

// revokingMachineRepo records a machine's revocation and keeps it revoked.
type revokingMachineRepo struct {
	*machineAdmissionRepo
	revoked int
}

func (r *revokingMachineRepo) WithProject(string) Repository { return r }

func (r *revokingMachineRepo) MutateAgentMachine(_ context.Context, _ string, m AgentMachineMutation) (*AgentMachine, error) {
	if m.Operation == AgentMachineRevoke {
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
	surfaces := []string{"session", "refresh", "agent_owner"}
	for _, surface := range surfaces {
		require.ErrorIs(t, j.refuse(context.Background(), mTestProject, user, surface), ErrAccountNotActive)
	}
	entries := logs.FilterMessage("managed_account_refused").All()
	require.Len(t, entries, len(surfaces), "one line per refusal")
	for i, surface := range surfaces {
		require.Equal(t, surface, entries[i].ContextMap()["surface"])
	}
}
