//go:build integration && realpostgres

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// The controls over a non-human identity (ADR-0025 §4, §8; decisions D4,
// D8 and the owner's rulings on reach, use-time role and recovery holds),
// attacked over the wire.

func addKeyRequest(identity string, key *jwttest.AssertionKey) *identitypb.AddNonHumanIdentityKeyRequest {
	alg := identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
	if key.Algorithm == jwttest.AssertionAlgEdDSA {
		alg = identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519
	}
	return &identitypb.AddNonHumanIdentityKeyRequest{NonHumanIdentityId: identity, Name: "ci", Algorithm: alg, PublicKey: key.PublicKeyDER}
}

func addKey(h *stackHuman, req *identitypb.AddNonHumanIdentityKeyRequest) error {
	_, err := h.client.AddNonHumanIdentityKey(context.Background(), connect.NewRequest(req))
	return err
}

// ── Enrollment (D4, G2) ───────────────────────────────────────────────

func TestNonHumanIdentityEnrollment_RequiresAuthorityAndAFreshSecondFactorSession(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", true)
	identity := s.identity(t, owner)

	noSecondFactor := s.human(t, "no-second-factor", "member", false)
	itsIdentity := s.identity(t, noSecondFactor)
	requireRefusedAs(t, "an owner without a second factor", addKey(noSecondFactor, addKeyRequest(itsIdentity, newKey(t))), connect.CodeFailedPrecondition)

	stranger := s.human(t, "stranger", "member", true)
	requireRefusedAs(t, "a member who is not the owner", addKey(stranger, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)

	key := s.enroll(t, identity, newKey(t))
	self := &stackHuman{client: s.AuthedClient(s.mustSignIn(t, identity, key).GetAccessToken())}
	requireRefusedAs(t, "an identity adding a key to itself", addKey(self, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)
	requireRefusedAs(t, "an identity adding a key to another", addKey(self, addKeyRequest(itsIdentity, newKey(t))), connect.CodePermissionDenied)

	// A human's Logout ends the session its refresh token names.
	_, err := owner.client.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: owner.refresh}))
	require.NoError(t, err)
	requireRefusedAs(t, "a session that ended", addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodeUnauthenticated, connect.CodeFailedPrecondition)

	keys, err := s.store.ListNonHumanIdentityKeys(ctx, identity)
	require.NoError(t, err)
	assert.Len(t, keys, 1, "a refused enrollment stored a key")
}

func TestNonHumanIdentityEnrollment_StaleSignInIsRefused(t *testing.T) {
	var offset atomic.Int64
	s := startNonHumanIdentityStackClocked(t, func() time.Time {
		return time.Now().Add(time.Duration(offset.Load()))
	})
	s.settings(t, map[string]any{"enrollment_reauth_max_age_seconds": 60})
	owner := s.human(t, "owner", "member", true)
	identity := s.identity(t, owner)
	offset.Store(int64(61 * time.Second))
	requireRefusedAs(t, "a sign-in older than the window", addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodeFailedPrecondition)
}

func TestNonHumanIdentityEnrollment_RefusesBadKeysAndAThirdKey(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", true)
	identity, other := s.identity(t, owner), s.identity(t, owner)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384DER, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	require.NoError(t, err)
	smallOrder, err := hex.DecodeString("302a300506032b6570032100" + "0100000000000000000000000000000000000000000000000000000000000000")
	require.NoError(t, err)
	for name, req := range map[string]*identitypb.AddNonHumanIdentityKeyRequest{
		"unspecified_algorithm":  {NonHumanIdentityId: identity, Name: "ci", PublicKey: newKey(t).PublicKeyDER},
		"p384_as_p256":           {NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: p384DER},
		"small_order_ed25519":    {NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: smallOrder},
		"p256_as_ed25519":        {NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: newKey(t).PublicKeyDER},
		"blank_name":             {NonHumanIdentityId: identity, Name: " ", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: newKey(t).PublicKeyDER},
		"lifetime_over_the_cap":  {NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: newKey(t).PublicKeyDER, ExpiresAt: timestamppb.New(time.Now().Add(400 * 24 * time.Hour))},
		"lifetime_under_an_hour": {NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: newKey(t).PublicKeyDER, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	} {
		requireRefusedAs(t, name, addKey(owner, req), connect.CodeInvalidArgument)
	}

	first := newKey(t)
	require.NoError(t, addKey(owner, addKeyRequest(identity, first)))
	copied := addKeyRequest(other, first)
	requireRefusedAs(t, "the same public key for another identity", addKey(owner, copied), connect.CodeAlreadyExists)
	require.NoError(t, addKey(owner, addKeyRequest(identity, newKey(t))))
	requireRefusedAs(t, "a third key", addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodeFailedPrecondition)
}

func TestNonHumanIdentityEnrollment_OwnerIsToldWhenSomeoneElseAddsAKey(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", true)
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, owner)
	s.Mailer.Reset()
	require.NoError(t, addKey(admin, addKeyRequest(identity, newKey(t))))
	var told bool
	for _, m := range s.Mailer.Sent() {
		told = told || m.To == owner.email
	}
	assert.True(t, told, "the owner was not emailed when an admin added a key")
}

// ── Roles: nobody gives a role above their own; allow_admin_roles ─────

func setRole(h *stackHuman, identity, role string) error {
	_, err := h.client.SetNonHumanIdentityRole(context.Background(), connect.NewRequest(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identity, Role: role}))
	return err
}

func TestNonHumanIdentityControls_NobodyGivesARoleAboveTheirOwn(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", true)
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, owner)

	requireRefusedAs(t, "admin while allow_admin_roles is off, by an admin", setRole(admin, identity, "admin"), connect.CodePermissionDenied)
	s.settings(t, map[string]any{"allow_admin_roles": true})
	requireRefusedAs(t, "a member owner making its identity an admin", setRole(owner, identity, "admin"), connect.CodePermissionDenied)
	require.NoError(t, setRole(admin, identity, "admin"))
	requireRefusedAs(t, "an unknown role", setRole(admin, identity, "owner"), connect.CodeInvalidArgument)
}

// While allow_admin_roles is off an admin-role identity is a member
// everywhere: authorization and its token. The stored role comes back
// with the setting.
func TestNonHumanIdentityControls_AllowAdminRolesIsEnforcedAtUse(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, admin)
	key := s.enroll(t, identity, newKey(t))
	s.settings(t, map[string]any{"allow_admin_roles": true})
	require.NoError(t, setRole(admin, identity, "admin"))
	assert.Equal(t, "admin", tokenClaims(t, s.mustSignIn(t, identity, key).GetAccessToken())["role"])

	s.settings(t, map[string]any{"allow_admin_roles": false})
	token := s.mustSignIn(t, identity, key).GetAccessToken()
	assert.NotEqual(t, "admin", tokenClaims(t, token)["role"], "a token claims admin while admin roles are off")
	_, err := s.AuthedClient(token).ListUsers(ctx, connect.NewRequest(&identitypb.ListUsersRequest{}))
	requireRefusedAs(t, "admin power while admin roles are off", err, connect.CodePermissionDenied)

	s.settings(t, map[string]any{"allow_admin_roles": true})
	assert.Equal(t, "admin", tokenClaims(t, s.mustSignIn(t, identity, key).GetAccessToken())["role"], "the stored role came back")
}

// A caller whose role is below an identity's may reduce its power, never
// extend its reach.
func TestNonHumanIdentityControls_LowerRoleCannotExtendReach(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	admin := s.human(t, "admin", "admin", true)
	recipient := s.human(t, "recipient", "member", true)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	require.NoError(t, setRole(admin, identity, "admin"))
	networks := func(h *stackHuman, cidrs ...string) error {
		_, err := h.client.SetNonHumanIdentityAllowedNetworks(ctx, connect.NewRequest(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: identity, AllowedNetworks: cidrs}))
		return err
	}
	require.NoError(t, networks(admin, "192.0.2.0/24"))

	requireRefusedAs(t, "a member adding a key to an admin identity", addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)
	_, err := owner.client.TransferNonHumanIdentity(ctx, connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identity, NewOwnerUserId: recipient.id}))
	requireRefusedAs(t, "a member transferring an admin identity", err, connect.CodePermissionDenied)
	requireRefusedAs(t, "a member widening an admin identity's networks", networks(owner, "192.0.2.0/24", "198.51.100.0/24"), connect.CodePermissionDenied)
	requireRefusedAs(t, "a member removing an admin identity's networks", networks(owner), connect.CodePermissionDenied)

	_, err = admin.client.TransferNonHumanIdentity(ctx, connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identity, NewOwnerUserId: recipient.id}))
	require.NoError(t, err)
	_, err = recipient.client.AcceptNonHumanIdentityTransfer(ctx, connect.NewRequest(&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: identity}))
	requireRefusedAs(t, "a member accepting an admin identity", err, connect.CodePermissionDenied)

	// Reducing its power is allowed.
	require.NoError(t, networks(owner, "192.0.2.0/25"))
	_, err = owner.client.RevokeNonHumanIdentitySessions(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
	_, err = owner.client.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: identity, KeyId: key.ID}))
	require.NoError(t, err)
	_, err = owner.client.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
	_, err = owner.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	requireRefusedAs(t, "a member reactivating an admin identity", err, connect.CodePermissionDenied)
	_, err = admin.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
}

// ── A non-human identity has authority over no other (G6) ─────────────

func TestNonHumanIdentityControls_NoAuthorityOverOtherIdentities(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", true)
	actor, target := s.identity(t, owner), s.identity(t, owner)
	key := s.enroll(t, actor, newKey(t))
	targetKey := s.enroll(t, target, newKey(t))
	c := s.AuthedClient(s.mustSignIn(t, actor, key).GetAccessToken())

	for name, call := range map[string]func() error{
		"CreateNonHumanIdentity": func() error {
			_, err := c.CreateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "spawn"}))
			return err
		},
		"ListNonHumanIdentityKeys": func() error {
			_, err := c.ListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: target}))
			return err
		},
		"RevokeNonHumanIdentityKey": func() error {
			_, err := c.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: target, KeyId: targetKey.ID}))
			return err
		},
		"RevokeNonHumanIdentitySessions": func() error {
			_, err := c.RevokeNonHumanIdentitySessions(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: target}))
			return err
		},
		"SetNonHumanIdentityRole": func() error {
			_, err := c.SetNonHumanIdentityRole(ctx, connect.NewRequest(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: target, Role: "member"}))
			return err
		},
		"SuspendNonHumanIdentities_project": func() error {
			_, err := c.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}}))
			return err
		},
		"DeactivateNonHumanIdentity": func() error {
			_, err := c.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: target}))
			return err
		},
		"DeleteNonHumanIdentity": func() error {
			_, err := c.DeleteNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: target}))
			return err
		},
	} {
		requireRefusedAs(t, name, call(), connect.CodePermissionDenied)
	}
	_, err := owner.client.TransferNonHumanIdentity(ctx, connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: target, NewOwnerUserId: actor}))
	requireRefusedAs(t, "offering an identity to a non-human identity", err, connect.CodeInvalidArgument, connect.CodePermissionDenied, connect.CodeFailedPrecondition)
	s.mustSignIn(t, target, targetKey)
}

// ── Tenants ───────────────────────────────────────────────────────────

// tenantOf makes a tenant owned by owner and returns its id.
func tenantOf(t *testing.T, owner *stackHuman, name string) string {
	t.Helper()
	res, err := owner.client.CreateTenant(context.Background(), connect.NewRequest(&identitypb.CreateTenantRequest{Name: name}))
	require.NoError(t, err)
	return res.Msg.GetTenantId()
}

func addToTenant(t *testing.T, by *stackHuman, tenant, identity string) {
	t.Helper()
	_, err := by.client.AddNonHumanIdentityTenantMember(context.Background(), connect.NewRequest(&identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: tenant, NonHumanIdentityId: identity}))
	require.NoError(t, err)
}

func (s *nonHumanIdentityStack) signInToTenant(t *testing.T, identity string, key *jwttest.AssertionKey, tenant string) *identitypb.NonHumanIdentitySessionToken {
	t.Helper()
	a := s.assertion(identity, key)
	a.Claims["tenant"] = tenant
	session, err := s.signIn(key.Sign(t, a))
	require.NoError(t, err)
	return session
}

// A non-human tenant admin acts on human members, and on no other identity:
// every generic tenant RPC that names a member refuses it when the member
// is a non-human identity, and it never transfers the tenant.
func TestNonHumanIdentityTenantAdmin_HasNoAuthorityOverOtherIdentities(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	tenant := tenantOf(t, owner, "acme-ops")
	adminIdentity, memberIdentity := s.identity(t, owner), s.identity(t, owner)
	addToTenant(t, owner, tenant, adminIdentity)
	addToTenant(t, owner, tenant, memberIdentity)
	_, err := owner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: adminIdentity, Role: "admin"}))
	require.NoError(t, err)
	key := s.enroll(t, adminIdentity, newKey(t))
	c := s.AuthedClient(s.signInToTenant(t, adminIdentity, key, tenant).GetAccessToken())

	for name, call := range map[string]func() error{
		"SetTenantMemberRole": func() error {
			_, err := c.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: memberIdentity, Role: "admin"}))
			return err
		},
		"SuspendTenantMember": func() error {
			_, err := c.SuspendTenantMember(ctx, connect.NewRequest(&identitypb.SuspendTenantMemberRequest{TenantId: tenant, UserId: memberIdentity}))
			return err
		},
		"RestoreTenantMember": func() error {
			_, err := c.RestoreTenantMember(ctx, connect.NewRequest(&identitypb.RestoreTenantMemberRequest{TenantId: tenant, UserId: memberIdentity}))
			return err
		},
		"RemoveTenantMember": func() error {
			_, err := c.RemoveTenantMember(ctx, connect.NewRequest(&identitypb.RemoveTenantMemberRequest{TenantId: tenant, UserId: memberIdentity}))
			return err
		},
		"TransferTenantOwnership_to_an_identity": func() error {
			_, err := c.TransferTenantOwnership(ctx, connect.NewRequest(&identitypb.TransferTenantOwnershipRequest{TenantId: tenant, UserId: memberIdentity}))
			return err
		},
		"TransferTenantOwnership_to_a_human": func() error {
			_, err := c.TransferTenantOwnership(ctx, connect.NewRequest(&identitypb.TransferTenantOwnershipRequest{TenantId: tenant, UserId: owner.id}))
			return err
		},
	} {
		requireRefusedAs(t, name, call(), connect.CodePermissionDenied)
	}

	// Each refusal is audited with its reason.
	admin := s.human(t, "auditor", "admin", false)
	events, err := admin.client.ListAuditEvents(ctx, connect.NewRequest(&identitypb.ListAuditEventsRequest{ActorUserId: adminIdentity, Limit: 100}))
	require.NoError(t, err)
	refused := 0
	for _, e := range events.Msg.GetEvents() {
		if !e.GetSuccess() && e.GetDetails() != "" {
			refused++
		}
	}
	assert.GreaterOrEqual(t, refused, 6, "every tenant-path refusal is audited with its reason")
}

// Suspending or removing an identity's membership, or suspending its
// tenant, ends that tenant's sessions of the identity in the same step: its
// other tenants' sessions and its tenantless sessions stay live, and so does
// a human member.
func TestNonHumanIdentityTenantSessions_EndWithTheMembership(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", true)
	operator := s.adminClient(harnessAdminSecret)

	for name, end := range map[string]func(tenant, identity string) error{
		"tenant_kill_switch": func(tenant, _ string) error {
			_, err := owner.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: tenant}}))
			return err
		},
		"member_suspended": func(tenant, identity string) error {
			_, err := owner.client.SuspendTenantMember(ctx, connect.NewRequest(&identitypb.SuspendTenantMemberRequest{TenantId: tenant, UserId: identity}))
			return err
		},
		"member_removed": func(tenant, identity string) error {
			_, err := owner.client.RemoveTenantMember(ctx, connect.NewRequest(&identitypb.RemoveTenantMemberRequest{TenantId: tenant, UserId: identity}))
			return err
		},
		"tenant_suspended": func(tenant, _ string) error {
			_, err := operator.AdminSuspendTenant(ctx, connect.NewRequest(&identitypb.AdminSuspendTenantRequest{ProjectId: s.ProjectID, TenantId: tenant, Reason: "test"}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ended, kept := tenantOf(t, owner, "ended-"+name), tenantOf(t, owner, "kept-"+name)
			identity := s.identity(t, owner)
			addToTenant(t, owner, ended, identity)
			addToTenant(t, owner, kept, identity)
			key := s.enroll(t, identity, newKey(t))
			inEnded := s.signInToTenant(t, identity, key, ended)
			inKept := s.signInToTenant(t, identity, key, kept)
			tenantless := s.mustSignIn(t, identity, key)

			require.NoError(t, end(ended, identity))

			_, err := s.AuthedClient(inEnded.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			requireRefusedAs(t, "the ended tenant's session, at once", err, connect.CodeUnauthenticated, connect.CodePermissionDenied)
			_, err = s.renew(t, identity, key, inEnded.GetSessionId())
			requireRefusedAs(t, "renewing the ended tenant's session", err, connect.CodeUnauthenticated)
			a := s.assertion(identity, key)
			a.Claims["tenant"] = ended
			_, err = s.signIn(key.Sign(t, a))
			requireRefusedAs(t, "signing in to the ended tenant", err, connect.CodeUnauthenticated)

			for what, session := range map[string]*identitypb.NonHumanIdentitySessionToken{"another tenant's": inKept, "a tenantless": tenantless} {
				_, err := s.renew(t, identity, key, session.GetSessionId())
				require.NoError(t, err, "%s session ended with the tenant", what)
			}
			_, err = owner.client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			require.NoError(t, err, "the human owner was signed out")
		})
	}
}

// ── Kill switches (G9) ────────────────────────────────────────────────

func TestNonHumanIdentityControls_KillSwitchScopes(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	alice, bob := s.human(t, "alice", "member", true), s.human(t, "bob", "member", true)
	admin := s.human(t, "admin", "admin", true)
	alices, bobs := s.identity(t, alice), s.identity(t, bob)
	aliceKey, bobKey := s.enroll(t, alices, newKey(t)), s.enroll(t, bobs, newKey(t))
	suspend := func(h *stackHuman, scope any) (*identitypb.SuspendNonHumanIdentitiesResponse, error) {
		req := &identitypb.SuspendNonHumanIdentitiesRequest{Reason: "test"}
		switch v := scope.(type) {
		case bool:
			req.Scope = &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: v}
		case string:
			req.Scope = &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: v}
		}
		res, err := h.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}

	_, err := suspend(alice, bob.id)
	requireRefusedAs(t, "a member suspending another owner's identities", err, connect.CodePermissionDenied)
	_, err = suspend(alice, true)
	requireRefusedAs(t, "a member suspending the project's identities", err, connect.CodePermissionDenied)

	res, err := suspend(alice, alice.id)
	require.NoError(t, err)
	assert.Equal(t, []string{alices}, res.GetNonHumanIdentityIds())
	_, err = s.signIn(aliceKey.Sign(t, s.assertion(alices, aliceKey)))
	requireRefusedAs(t, "a suspended identity signing in", err, connect.CodeUnauthenticated)
	s.mustSignIn(t, bobs, bobKey)

	res, err = suspend(admin, true)
	require.NoError(t, err)
	// The project switch also takes the identity its owner had suspended: it is
	// now held by the project admin, who outranks the owner.
	assert.ElementsMatch(t, []string{alices, bobs}, res.GetNonHumanIdentityIds())
	_, err = alice.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: alices}))
	requireRefusedAs(t, "an owner lifting a suspension a project admin raised", err, connect.CodePermissionDenied)
	empty, err := suspend(admin, true)
	require.NoError(t, err)
	assert.Empty(t, empty.GetNonHumanIdentityIds())
	for _, h := range []*stackHuman{alice, bob, admin} {
		_, err := h.client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
		require.NoError(t, err, "a kill switch reached a human")
	}

	// Audit writes flush asynchronously; poll briefly rather than racing a single read.
	require.Eventually(t, func() bool {
		events, err := admin.client.ListAuditEvents(ctx, connect.NewRequest(&identitypb.ListAuditEventsRequest{ActorUserId: admin.id, Limit: 100}))
		if err != nil {
			return false
		}
		invocations := 0
		for _, e := range events.Msg.GetEvents() {
			var details map[string]any
			_ = json.Unmarshal([]byte(e.GetDetails()), &details)
			if _, counted := details["suspended"]; counted && e.GetEventType() == "non_human_identity_kill_switch" && e.GetSuccess() {
				invocations++
			}
		}
		return invocations == 2
	}, 5*time.Second, 50*time.Millisecond, "each kill switch run writes one record of its own, with its count")
}

// ── Recovery-hold sessions ────────────────────────────────────────────

var sixDigits = regexp.MustCompile(`\b\d{6}\b`)

func (s *nonHumanIdentityStack) codeMailedTo(t *testing.T, address string) string {
	t.Helper()
	sent := s.Mailer.Sent()
	for i := len(sent) - 1; i >= 0; i-- {
		if strings.EqualFold(sent[i].To, address) {
			if code := sixDigits.FindString(sent[i].Text); code != "" {
				return code
			}
		}
	}
	t.Fatalf("no code mailed to %s", address)
	return ""
}

// A session opened by a recovery email changes no control over a non-human
// identity; it may still read them.
func TestNonHumanIdentityControls_RecoveryHoldRefusesStateChanges(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.projectConfig(t, map[string]any{"recovery_emails": map[string]any{"enabled": true, "sign_in": true}})
	owner := s.human(t, "owner", "member", true)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))

	spare := "spare-" + owner.email
	_, err := owner.client.RequestRecoveryEmail(ctx, connect.NewRequest(&identitypb.RequestRecoveryEmailRequest{Email: spare}))
	require.NoError(t, err)
	_, err = owner.client.VerifyRecoveryEmail(ctx, connect.NewRequest(&identitypb.VerifyRecoveryEmailRequest{Email: spare, Code: s.codeMailedTo(t, spare)}))
	require.NoError(t, err)
	_, err = s.Client.RequestEmailLoginCode(ctx, connect.NewRequest(&identitypb.RequestEmailLoginCodeRequest{Email: spare}))
	require.NoError(t, err)
	held, err := s.Client.VerifyEmailLoginCode(ctx, connect.NewRequest(&identitypb.VerifyEmailLoginCodeRequest{Email: spare, Code: s.codeMailedTo(t, spare)}))
	require.NoError(t, err)
	// The owner has TOTP: the code proved the recovery address, and the
	// second factor completes the sign-in, into a session the hold binds.
	require.True(t, held.Msg.GetTotpRequired())
	signedIn, err := s.Client.VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: held.Msg.GetLoginChallengeId(),
		Code:             owner.recoveryCodes[0],
	}))
	require.NoError(t, err)
	c := s.AuthedClient(signedIn.Msg.GetAccessToken())

	_, err = c.ListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err, "a held session may read")
	for name, call := range map[string]func() error{
		"RevokeNonHumanIdentityKey": func() error {
			_, err := c.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: identity, KeyId: key.ID}))
			return err
		},
		"SetNonHumanIdentityRole": func() error {
			_, err := c.SetNonHumanIdentityRole(ctx, connect.NewRequest(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identity, Role: "member"}))
			return err
		},
		"SetNonHumanIdentityAllowedNetworks": func() error {
			_, err := c.SetNonHumanIdentityAllowedNetworks(ctx, connect.NewRequest(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: identity, AllowedNetworks: []string{"192.0.2.0/24"}}))
			return err
		},
		"RevokeNonHumanIdentitySessions": func() error {
			_, err := c.RevokeNonHumanIdentitySessions(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: identity}))
			return err
		},
		"SuspendNonHumanIdentities_owner": func() error {
			_, err := c.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: owner.id}}))
			return err
		},
		"DeactivateNonHumanIdentity": func() error {
			_, err := c.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
			return err
		},
		"DeleteNonHumanIdentity": func() error {
			_, err := c.DeleteNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: identity}))
			return err
		},
	} {
		requireRefusedAs(t, name, call(), connect.CodeFailedPrecondition, connect.CodePermissionDenied)
	}
	s.mustSignIn(t, identity, key)
}

// A sign-in to a tenant racing the suspension of the identity's membership
// there leaves no live session in the tenant once both have committed,
// whichever ran first.
func TestNonHumanIdentityTenantSessions_SignInRacingASuspensionLeavesNoSession(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", true)
	for round := range 10 {
		tenant := tenantOf(t, owner, "race-"+strconv.Itoa(round))
		identity := s.identity(t, owner)
		addToTenant(t, owner, tenant, identity)
		key := s.enroll(t, identity, newKey(t))
		a := s.assertion(identity, key)
		a.Claims["tenant"] = tenant
		assertion := key.Sign(t, a)

		var token *identitypb.NonHumanIdentitySessionToken
		race(2, func(i int) error {
			if i == 0 {
				token, _ = s.signIn(assertion)
				return nil
			}
			_, err := owner.client.SuspendTenantMember(ctx, connect.NewRequest(&identitypb.SuspendTenantMemberRequest{TenantId: tenant, UserId: identity}))
			return err
		})
		sessions, err := s.store.ListNonHumanIdentitySessions(ctx, identity)
		require.NoError(t, err)
		for _, session := range sessions {
			require.NotEqual(t, tenant, session.TenantID, "round %d: a session in the tenant outlived the suspension", round)
		}
		if token != nil {
			_, err := s.AuthedClient(token.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			requireRefusedAs(t, "the racing sign-in's token", err, connect.CodeUnauthenticated, connect.CodePermissionDenied)
		}
	}
}

// An admin-role identity's generic user-admin calls reach humans only: it
// cannot reactivate an identity the kill switch suspended, nor deactivate
// or delete another identity.
func TestNonHumanIdentityAdmin_GenericUserAdminCannotReachOtherIdentities(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	admin := s.human(t, "admin", "admin", true)
	owner := s.human(t, "owner", "member", true)
	actor := s.identity(t, admin)
	require.NoError(t, setRole(admin, actor, "admin"))
	c := s.AuthedClient(s.mustSignIn(t, actor, s.enroll(t, actor, newKey(t))).GetAccessToken())

	killed, other := s.identity(t, owner), s.identity(t, owner)
	_, err := owner.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: owner.id}}))
	require.NoError(t, err)
	_, err = admin.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: other}))
	require.NoError(t, err)

	_, err = c.ReactivateUser(ctx, connect.NewRequest(&identitypb.ReactivateUserRequest{UserId: killed}))
	requireRefusedAs(t, "an identity reactivating one the kill switch suspended", err, connect.CodePermissionDenied)
	_, err = c.DeactivateUser(ctx, connect.NewRequest(&identitypb.DeactivateUserRequest{UserId: other}))
	requireRefusedAs(t, "an identity deactivating another", err, connect.CodePermissionDenied)
	_, err = c.DeleteUser(ctx, connect.NewRequest(&identitypb.DeleteUserRequest{UserId: other}))
	requireRefusedAs(t, "an identity deleting another", err, connect.CodePermissionDenied)

	stillKilled, err := s.users.GetUser(ctx, killed)
	require.NoError(t, err)
	assert.NotEqual(t, "active", stillKilled.Status)
	stillThere, err := s.users.GetUser(ctx, other)
	require.NoError(t, err)
	require.NotNil(t, stillThere)
	assert.Equal(t, "active", stillThere.Status)
}

// An invitation never grants owner, and never a role above its inviter's
// effective one; a non-human inviter invites only as member. The same holds
// for a project's invitations (InviteUser).
func TestInvitations_GrantNoRoleAboveTheInviters(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	tenant := tenantOf(t, owner, "acme-invites")
	adminIdentity := s.identity(t, owner)
	addToTenant(t, owner, tenant, adminIdentity)
	_, err := owner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: adminIdentity, Role: "admin"}))
	require.NoError(t, err)
	identity := s.AuthedClient(s.signInToTenant(t, adminIdentity, s.enroll(t, adminIdentity, newKey(t)), tenant).GetAccessToken())
	invite := func(c interface {
		CreateTenantInvitation(context.Context, *connect.Request[identitypb.CreateTenantInvitationRequest]) (*connect.Response[identitypb.CreateTenantInvitationResponse], error)
	}, email, role string,
	) error {
		_, err := c.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{TenantId: tenant, Email: email, Role: role}))
		return err
	}

	requireRefusedAs(t, "an identity inviting an owner", invite(identity, "a@example.com", "owner"), connect.CodePermissionDenied, connect.CodeInvalidArgument)
	requireRefusedAs(t, "an identity inviting an admin", invite(identity, "b@example.com", "admin"), connect.CodePermissionDenied, connect.CodeInvalidArgument)
	require.NoError(t, invite(identity, "c@example.com", "member"), "an identity tenant admin may invite a member")
	requireRefusedAs(t, "the tenant's owner inviting an owner", invite(owner.client, "d@example.com", "owner"), connect.CodePermissionDenied, connect.CodeInvalidArgument)
	require.NoError(t, invite(owner.client, "e@example.com", "admin"), "the owner may invite an admin")

	// The project's own invitations.
	s.settings(t, map[string]any{"allow_admin_roles": true})
	admin := s.human(t, "project-admin", "admin", true)
	projectIdentity := s.identity(t, admin)
	require.NoError(t, setRole(admin, projectIdentity, "admin"))
	pc := s.AuthedClient(s.mustSignIn(t, projectIdentity, s.enroll(t, projectIdentity, newKey(t))).GetAccessToken())
	_, err = pc.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: "f@example.com", Role: "admin"}))
	requireRefusedAs(t, "an admin identity inviting a project admin", err, connect.CodePermissionDenied, connect.CodeInvalidArgument)
	member := s.human(t, "project-member", "member", true)
	_, err = member.client.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: "g@example.com", Role: "admin"}))
	requireRefusedAs(t, "a member inviting an admin", err, connect.CodePermissionDenied)
}

// A machine issues no credential for a human: an admin identity gets no
// password, reset token, sign-in link or session for another account.
func TestNonHumanIdentityAdmin_IssuesNoCredentialForAHuman(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	admin := s.human(t, "admin", "admin", true)
	victim := s.human(t, "victim", "admin", false)
	actor := s.identity(t, admin)
	require.NoError(t, setRole(admin, actor, "admin"))
	token := s.mustSignIn(t, actor, s.enroll(t, actor, newKey(t))).GetAccessToken()
	c := s.AuthedClient(token)

	for _, temp := range []bool{true, false} {
		_, err := c.ResetUserPassword(ctx, connect.NewRequest(&identitypb.ResetUserPasswordRequest{UserId: victim.id, GenerateTempPassword: temp}))
		requireRefusedAs(t, "an identity resetting a human's password", err, connect.CodePermissionDenied)
	}
	_, err := c.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: "invitee@example.com", Role: "member", CreateImmediately: true}))
	requireRefusedAs(t, "an identity creating an account with a password or setup link", err, connect.CodePermissionDenied)
	got := s.rawCall(t, "/identity.v1.IdentityService/ResetUserPassword", map[string]any{"userId": victim.id, "generateTempPassword": true}, bearer(token))
	require.NotEqual(t, 200, got.status)
	assert.NotContains(t, got.body, "tempPassword")
	_, err = victim.client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err)
}
