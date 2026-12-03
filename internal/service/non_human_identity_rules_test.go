package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// A deployment with no membership store cannot tell whether an identity is
// a member of the tenant its assertion names, so the sign-in is refused.
func TestNonHumanIdentitySignIn_TenantFailsClosedWithoutMemberships(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	_, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.Tenant = "tenant-1" }), "", "")
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	assert.Equal(t, 1, f.refusals(string(refusal.TenantNotMember)))
}

// memberTenants answers every membership read with an active membership.
type memberTenants struct{}

func (memberTenants) ListActiveTenantsForUser(context.Context, string, string, string) ([]*UserTenant, error) {
	return nil, nil
}

func (memberTenants) ListTenantRolesForUser(context.Context, string, string) ([]*TenantRole, error) {
	return nil, nil
}

func (memberTenants) GetActiveTenantForUser(_ context.Context, _, tenantID, _, _ string) (*UserTenant, error) {
	return &UserTenant{TenantID: tenantID, Role: RoleMember}, nil
}

// A membership that ended, or was changing, after the sign-in read it and
// before its session was stored refuses the sign-in where the session is
// stored: no session, no token, the same refusal as any other, recorded
// with its own reason.
func TestNonHumanIdentitySignIn_MembershipEndedBeforeTheSessionIsStored(t *testing.T) {
	for stored, reason := range map[error]string{
		ErrNonHumanIdentityTenantRefused:  string(refusal.TenantNotMember),
		ErrNonHumanIdentityTenantChanging: string(refusal.TenantConcurrentChange),
		// Suspended between the sign-in's read and the session's insert.
		ErrNonHumanIdentityNotActive: string(refusal.IdentityNotActive),
	} {
		t.Run(reason, func(t *testing.T) {
			f := newNHIFixture(t)
			f.svc.tenantSelection = memberTenants{}
			f.repo.nhiTenantRefused = map[string]error{"tenant-1": stored}
			k := newNHIKey(t, false)
			f.enroll(t, k)
			token, err := f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.Tenant = "tenant-1" }), "", "")
			assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
			assert.Nil(t, token)
			assert.Equal(t, 1, f.refusals(reason))
			assert.Empty(t, f.repo.nhiSessions)
		})
	}
}

// A refresh token found for a non-human identity, one no human session left
// a session id on, renews nothing and is deleted, and the sessions the
// identity's own key opened stay live: it is not theirs to end.
func TestNonHumanIdentity_StrayRefreshTokenEndsNoSessionOfItsKey(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)

	const raw = "stray-refresh-token"
	sum := sha256.Sum256([]byte(raw))
	now := f.svc.nowMs()
	_, err := f.repo.CreateRefreshToken(f.ctx, &RefreshTokenRecord{
		TokenHash: hex.EncodeToString(sum[:]), UserID: f.identity.ID, ExpiresAt: now + time.Hour.Milliseconds(),
		CreatedAt: now, LastUsedAt: now, SessionStartedAt: now,
	})
	require.NoError(t, err)

	_, access, refresh, err := f.svc.RefreshToken(f.ctx, raw, "", "203.0.113.9", "ua")
	require.ErrorIs(t, err, ErrNonHumanIdentitySignIn)
	assert.Empty(t, access)
	assert.Empty(t, refresh)
	record, err := f.repo.GetSessionBySid(f.ctx, token.Session.SID)
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Zero(t, record.RevokedAtMs, "the session the identity's key opened is still live")
	_, _, _, err = f.svc.RefreshToken(f.ctx, raw, "", "203.0.113.9", "ua")
	require.Error(t, err, "the stray token is gone")
	assert.NotErrorIs(t, err, ErrNonHumanIdentitySignIn)
}

// A call refused to a non-human identity's token is recorded with the
// identity, the call and why, and nothing of the request.
func TestNonHumanIdentity_RefusedCallIsRecorded(t *testing.T) {
	f := newNHIFixture(t)
	const procedure = "/identity.v1.IdentityService/ChangePassword"
	f.svc.RecordRefusedNonHumanIdentityCall(f.ctx, f.identity.ID, procedure, "203.0.113.7", "runner/1")
	event := string(audit.EventNonHumanIdentityCallRefused)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(event, f.identity.ID, f.identity.ID))
	details := f.writer.detailsOf(event)
	require.Len(t, details, 1)
	assert.Equal(t, map[string]any{"procedure": procedure, "reason": "call_not_allowed"}, details[0])
}

// An admin role takes effect only while the project allows it: off, the
// identity acts and is minted as a member, and its stored role comes back
// when the setting does.
func TestNonHumanIdentity_AdminRoleOnlyWhileAllowed(t *testing.T) {
	f := newNHIFixture(t)
	f.scope.NonHumanIdentities.AllowAdminRoles = true
	_, err := f.svc.SetNonHumanIdentityRole(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, RoleAdmin)
	require.NoError(t, err)
	stored, err := f.repo.GetUser(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, f.svc.accessTokenClaims(f.ctx, stored, 0).Role)

	f.scope.NonHumanIdentities.AllowAdminRoles = false
	assert.Equal(t, RoleMember, f.svc.accessTokenClaims(f.ctx, stored, 0).Role, "switched off: a member in its tokens")
	assert.Equal(t, RoleMember, effectiveRole(f.ctx, stored))
	assert.Equal(t, RoleAdmin, stored.Role, "the stored role is kept")
	assert.Equal(t, RoleAdmin, effectiveRole(f.ctx, f.admin), "a human's role is its own")

	f.scope.NonHumanIdentities.AllowAdminRoles = true
	assert.Equal(t, RoleAdmin, effectiveRole(f.ctx, stored), "switched back on: the stored role again")
}

// A member who owns an identity with an admin role may narrow it, never
// widen it.
func TestNonHumanIdentity_NobodyWidensAnIdentityAboveThem(t *testing.T) {
	f := newNHIFixture(t)
	f.scope.NonHumanIdentities.AllowAdminRoles = true
	k := newNHIKey(t, false)
	f.enroll(t, k)
	_, err := f.svc.SetNonHumanIdentityRole(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, RoleAdmin)
	require.NoError(t, err)
	_, err = f.svc.SetNonHumanIdentityAllowedNetworks(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, []string{"203.0.113.0/24"})
	require.NoError(t, err)

	owner := f.human(f.owner, nhiOwnerSID)
	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, owner, NonHumanIdentityKeyRequest{IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der})
	assert.ErrorIs(t, err, errReachAboveCaller, "no key")
	_, err = f.svc.SetNonHumanIdentityAllowedNetworks(f.ctx, owner, f.identity.ID, nil)
	assert.ErrorIs(t, err, errReachAboveCaller, "no wider networks")
	_, err = f.svc.TransferNonHumanIdentity(f.ctx, owner, f.identity.ID, f.stranger.ID)
	assert.ErrorIs(t, err, errReachAboveCaller, "no transfer")

	_, err = f.svc.SetNonHumanIdentityAllowedNetworks(f.ctx, owner, f.identity.ID, []string{"203.0.113.128/25"})
	assert.NoError(t, err, "narrower networks")
	_, err = f.svc.RevokeNonHumanIdentityKey(f.ctx, owner, f.identity.ID, k.id, "")
	assert.NoError(t, err, "a key revoked")
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "narrowing"))
	assert.ErrorIs(t, f.svc.ReactivateNonHumanIdentity(f.ctx, owner, f.identity.ID), errReachAboveCaller, "no reactivation")
	assert.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID))
	assert.Positive(t, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityKeyAdded), "step", "reach_above_caller"))
}

func TestNetworksWiden(t *testing.T) {
	for _, c := range []struct {
		current, next []string
		widens        bool
	}{
		{nil, []string{"10.0.0.0/8"}, false},
		{[]string{"10.0.0.0/8"}, nil, true},
		{[]string{"10.0.0.0/8"}, []string{"10.1.0.0/16"}, false},
		{[]string{"10.1.0.0/16"}, []string{"10.0.0.0/8"}, true},
		{[]string{"10.0.0.0/8"}, []string{"10.1.0.0/16", "192.0.2.0/24"}, true},
		{[]string{"2001:db8::/32", "10.0.0.0/8"}, []string{"2001:db8:1::/48"}, false},
	} {
		assert.Equal(t, c.widens, networksWiden(c.current, c.next), "%v -> %v", c.current, c.next)
	}
}

// Every kill switch leaves one record of its own, even when it suspends
// nothing.
func TestNonHumanIdentitySuspend_RecordsEachKillSwitch(t *testing.T) {
	f := newNHIFixture(t)
	_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.stranger, ""), f.stranger.ID, "drill")
	require.NoError(t, err)
	ids, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.admin, nhiAdminSID), "", "drill")
	require.NoError(t, err)
	assert.Len(t, ids, 1)
	details := f.writer.detailsOf(string(audit.EventNonHumanIdentityKillSwitch))
	require.Len(t, details, 2)
	assert.EqualValues(t, 0, details[0]["suspended"])
	assert.EqualValues(t, 1, details[1]["suspended"])
}
