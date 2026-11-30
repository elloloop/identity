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
// ErrUnavailable as well as ErrAccountNotActive, on sign-in and in non-human
// identity OAuth admission, which keeps the grant.
func TestManagedStandingUnread_IsUnavailableEverywhere(t *testing.T) {
	require.ErrorIs(t, errManagedStandingUnread, ErrUnavailable)
	require.ErrorIs(t, errManagedStandingUnread, ErrAccountNotActive)
	require.False(t, isNonHumanIdentityDelegationAdmissionRefusal(errManagedStandingUnread), "an unread standing ends no grant")

	failing := &managedMembershipsMock{get: func(string, string, string) (*TenantMembership, error) { return nil, errors.New("db down") }}
	svc, _, _ := managedSignedIn(t)
	svc.WithManagedMemberships(failing, tenantIn(TenantStatusClaimed))
	_, err := svc.PasswordLogin(managedScope(admitted()), maAddress, signupPassword, "", "")
	require.ErrorIs(t, err, ErrUnavailable, "sign-in")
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
