package connect

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// create makes an identity owned by r.owner and returns its id.
func (r *nonHumanIdentityRuntime) create(t *testing.T, marks map[string]string) string {
	t.Helper()
	created, err := r.h.CreateNonHumanIdentity(r.ctx, marked(&identitypb.CreateNonHumanIdentityRequest{Name: "Builder"}, marks))
	require.NoError(t, err)
	return created.Msg.GetNonHumanIdentity().GetId()
}

// enroll adds k to identityID as the account marks name, and sets k.id.
func (r *nonHumanIdentityRuntime) enroll(t *testing.T, marks map[string]string, identityID string, k *identityKey) *identitypb.NonHumanIdentityKey {
	t.Helper()
	added, err := r.h.AddNonHumanIdentityKey(r.ctx, marked(&identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, Name: "runtime", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: k.der,
	}, marks))
	require.NoError(t, err)
	k.id = added.Msg.GetKey().GetKeyId()
	return added.Msg.GetKey()
}

// An owner enrolls a key, lists it and revokes it; the key carries what the
// owner enrolled and what its fingerprint says.
func TestNonHumanIdentityKeyRPCs_EnrollListRevoke(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)
	k := newIdentityKey(t)

	key := r.enroll(t, marks, identityID, k)
	assert.Equal(t, identityID, key.GetNonHumanIdentityId())
	assert.Equal(t, "runtime", key.GetName())
	assert.Equal(t, identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, key.GetAlgorithm())
	assert.Equal(t, k.der, key.GetPublicKey())
	assert.Len(t, key.GetFingerprint(), 64)
	assert.Equal(t, r.owner.ID, key.GetCreatedBy())
	assert.NotNil(t, key.GetCreatedAt())
	assert.NotNil(t, key.GetExpiresAt())
	assert.Nil(t, key.GetRevokedAt())

	listed, err := r.h.ListNonHumanIdentityKeys(r.ctx, marked(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identityID}, marks))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetKeys(), 1)
	assert.Equal(t, key.GetKeyId(), listed.Msg.GetKeys()[0].GetKeyId())

	revoked, err := r.h.RevokeNonHumanIdentityKey(r.ctx, marked(&identitypb.RevokeNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, KeyId: key.GetKeyId(),
		Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
	}, marks))
	require.NoError(t, err)
	assert.NotNil(t, revoked.Msg.GetKey().GetRevokedAt())
	assert.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED, revoked.Msg.GetKey().GetRevocationReason())
}

// A revocation gives a reason an owner may give, or none; expiry is not one,
// and the key is left working.
func TestRevokeNonHumanIdentityKey_RefusesExpiredAsAReason(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)
	k := newIdentityKey(t)
	key := r.enroll(t, marks, identityID, k)

	_, err := r.h.RevokeNonHumanIdentityKey(r.ctx, marked(&identitypb.RevokeNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, KeyId: key.GetKeyId(),
		Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
	}, marks))
	requireCode(t, err, connect.CodeInvalidArgument)

	listed, err := r.h.ListNonHumanIdentityKeys(r.ctx, marked(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identityID}, marks))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetKeys(), 1)
	assert.Nil(t, listed.Msg.GetKeys()[0].GetRevokedAt(), "the refused revocation changed nothing")

	unspecified, err := r.h.RevokeNonHumanIdentityKey(r.ctx, marked(&identitypb.RevokeNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, KeyId: key.GetKeyId(),
	}, marks))
	require.NoError(t, err)
	assert.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED, unspecified.Msg.GetKey().GetRevocationReason(), "no reason is revoked")
}

// A key the wire names with an algorithm the server does not take is refused
// by the service, not stored.
func TestAddNonHumanIdentityKey_RefusesAnUnknownAlgorithm(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)

	_, err := r.h.AddNonHumanIdentityKey(r.ctx, marked(&identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, Name: "runtime", PublicKey: newIdentityKey(t).der,
	}, marks))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// A key's own expiry is read from the request.
func TestAddNonHumanIdentityKey_TakesTheRequestedExpiry(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)
	k := newIdentityKey(t)

	expires := timestamppb.Now().AsTime().AddDate(0, 0, 30)
	added, err := r.h.AddNonHumanIdentityKey(r.ctx, marked(&identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, Name: "runtime", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519,
		PublicKey: k.der, ExpiresAt: timestamppb.New(expires),
	}, marks))
	require.NoError(t, err)
	assert.WithinDuration(t, expires, added.Msg.GetKey().GetExpiresAt().AsTime(), time.Second)
}

// The key and the session calls take their caller from the session, and a
// call with none is refused.
func TestNonHumanIdentityRuntimeRPCs_RequireASession(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	calls := map[string]func() error{
		"AddNonHumanIdentityKey": func() error {
			_, err := r.h.AddNonHumanIdentityKey(r.ctx, marked(&identitypb.AddNonHumanIdentityKeyRequest{NonHumanIdentityId: "x"}, nil))
			return err
		},
		"ListNonHumanIdentityKeys": func() error {
			_, err := r.h.ListNonHumanIdentityKeys(r.ctx, marked(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: "x"}, nil))
			return err
		},
		"RevokeNonHumanIdentityKey": func() error {
			_, err := r.h.RevokeNonHumanIdentityKey(r.ctx, marked(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: "x", KeyId: "k"}, nil))
			return err
		},
		"ListNonHumanIdentitySessions": func() error {
			_, err := r.h.ListNonHumanIdentitySessions(r.ctx, marked(&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: "x"}, nil))
			return err
		},
		"RevokeNonHumanIdentitySessions": func() error {
			_, err := r.h.RevokeNonHumanIdentitySessions(r.ctx, marked(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: "x"}, nil))
			return err
		},
		"SetNonHumanIdentityRole": func() error {
			_, err := r.h.SetNonHumanIdentityRole(r.ctx, marked(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: "x", Role: "member"}, nil))
			return err
		},
		"SetNonHumanIdentityAllowedNetworks": func() error {
			_, err := r.h.SetNonHumanIdentityAllowedNetworks(r.ctx, marked(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: "x"}, nil))
			return err
		},
		"SuspendNonHumanIdentities": func() error {
			_, err := r.h.SuspendNonHumanIdentities(r.ctx, marked(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}}, nil))
			return err
		},
		"AddNonHumanIdentityTenantMember": func() error {
			_, err := r.h.AddNonHumanIdentityTenantMember(r.ctx, marked(&identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: "t", NonHumanIdentityId: "x"}, nil))
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) { requireCode(t, call(), connect.CodeUnauthenticated) })
	}
}

// An identity signs in on its assertion alone, renews the session on another,
// and its owner lists the session and ends it.
func TestNonHumanIdentitySessionRPCs_SignInRenewListRevoke(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)
	k := newIdentityKey(t)
	r.enroll(t, marks, identityID, k)

	signedIn, err := r.h.SignInNonHumanIdentity(r.ctx, marked(&identitypb.SignInNonHumanIdentityRequest{Assertion: r.assertion(t, k, identityID, "")}, map[string]string{"X-Client-IP": runtimeAddress, "User-Agent": "runtime/1"}))
	require.NoError(t, err)
	token := signedIn.Msg.GetToken()
	assert.NotEmpty(t, token.GetAccessToken())
	assert.Equal(t, "Bearer", token.GetTokenType())
	assert.Positive(t, token.GetExpiresIn())
	assert.NotEmpty(t, token.GetSessionId())
	assert.NotNil(t, token.GetIdleExpiresAt())

	renewed, err := r.h.RenewNonHumanIdentitySession(r.ctx, marked(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: r.assertion(t, k, identityID, token.GetSessionId())}, nil))
	require.NoError(t, err)
	assert.Equal(t, token.GetSessionId(), renewed.Msg.GetToken().GetSessionId())
	assert.NotEmpty(t, renewed.Msg.GetToken().GetAccessToken())

	sessions, err := r.h.ListNonHumanIdentitySessions(r.ctx, marked(&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: identityID}, marks))
	require.NoError(t, err)
	require.Len(t, sessions.Msg.GetSessions(), 1)
	session := sessions.Msg.GetSessions()[0]
	assert.Equal(t, token.GetSessionId(), session.GetSessionId())
	assert.Equal(t, k.id, session.GetKeyId())
	assert.Equal(t, runtimeAddress, session.GetIpAddress())
	assert.Equal(t, "runtime/1", session.GetUserAgent())
	assert.NotNil(t, session.GetCreatedAt())
	assert.NotNil(t, session.GetRenewedAt())
	assert.NotNil(t, session.GetIdleExpiresAt())

	ended, err := r.h.RevokeNonHumanIdentitySessions(r.ctx, marked(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: identityID, SessionId: token.GetSessionId()}, marks))
	require.NoError(t, err)
	assert.EqualValues(t, 1, ended.Msg.GetRevoked())

	_, err = r.h.RenewNonHumanIdentitySession(r.ctx, marked(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: r.assertion(t, k, identityID, token.GetSessionId())}, nil))
	requireCode(t, err, connect.CodeUnauthenticated)
}

// An assertion that does not verify is refused with no hint why, on each of
// the three calls that take one.
func TestNonHumanIdentityAssertionRPCs_RefuseAnAssertionThatDoesNotVerify(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	forged := "not.an.assertion"
	_, err := r.h.SignInNonHumanIdentity(r.ctx, marked(&identitypb.SignInNonHumanIdentityRequest{Assertion: forged}, nil))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = r.h.RenewNonHumanIdentitySession(r.ctx, marked(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: forged}, nil))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = r.h.RotateNonHumanIdentityKey(r.ctx, marked(&identitypb.RotateNonHumanIdentityKeyRequest{Assertion: forged}, nil))
	requireCode(t, err, connect.CodeUnauthenticated)
}

// An identity rotates to a next key on the word of the one it holds: the
// response carries the new key and the key that signed.
func TestRotateNonHumanIdentityKey_AddsTheNextKey(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)
	current, next := newIdentityKey(t), newIdentityKey(t)
	r.enroll(t, marks, identityID, current)

	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	now := timestamppb.Now().AsTime()
	rotation, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityRotationType, KeyID: current.id, Issuer: identityID, Subject: identityID,
		Audience: jwt.NonHumanIdentityAudience(runtimeIssuer, runtimeProject),
		IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 30, JWTID: jti,
		NewKey: &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: jwt.NonHumanIdentityAlgEdDSA, PublicKey: next.der},
	}, current.signer)
	require.NoError(t, err)

	rotated, err := r.h.RotateNonHumanIdentityKey(r.ctx, marked(&identitypb.RotateNonHumanIdentityKeyRequest{Assertion: rotation}, nil))
	require.NoError(t, err)
	assert.Equal(t, "next", rotated.Msg.GetKey().GetName())
	assert.Equal(t, next.der, rotated.Msg.GetKey().GetPublicKey())
	assert.Equal(t, identityID, rotated.Msg.GetKey().GetCreatedBy(), "the identity added it")
	assert.Equal(t, current.id, rotated.Msg.GetPreviousKey().GetKeyId())
}

// A role and the networks an identity may call from are set by its owner, and
// the answer carries both.
func TestNonHumanIdentityControlRPCs_SetRoleAndAllowedNetworks(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)

	withRole, err := r.h.SetNonHumanIdentityRole(r.ctx, marked(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identityID, Role: service.RoleMember}, marks))
	require.NoError(t, err)
	assert.Equal(t, identityID, withRole.Msg.GetNonHumanIdentity().GetId())
	assert.Equal(t, service.RoleMember, withRole.Msg.GetNonHumanIdentity().GetRole())

	_, err = r.h.SetNonHumanIdentityRole(r.ctx, marked(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identityID, Role: "superuser"}, marks))
	requireCode(t, err, connect.CodeInvalidArgument)

	confined, err := r.h.SetNonHumanIdentityAllowedNetworks(r.ctx, marked(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{
		NonHumanIdentityId: identityID, AllowedNetworks: []string{"203.0.113.0/24"},
	}, marks))
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.0/24"}, confined.Msg.GetNonHumanIdentity().GetAllowedNetworks())

	_, err = r.h.SetNonHumanIdentityAllowedNetworks(r.ctx, marked(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{
		NonHumanIdentityId: identityID, AllowedNetworks: []string{"not-a-network"},
	}, marks))
	requireCode(t, err, connect.CodeInvalidArgument)

	// From an address outside the network it signs in nowhere.
	k := newIdentityKey(t)
	r.enroll(t, marks, identityID, k)
	_, err = r.h.SignInNonHumanIdentity(r.ctx, marked(&identitypb.SignInNonHumanIdentityRequest{Assertion: r.assertion(t, k, identityID, "")}, map[string]string{"X-Client-IP": "198.51.100.1"}))
	requireCode(t, err, connect.CodeUnauthenticated)
}

// The kill switch names exactly one scope, and an owner's switch suspends
// that owner's identities and no one else's.
func TestSuspendNonHumanIdentities_ByOwner(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	ownerMarks := r.signIn(t, r.owner.ID)
	ownerIdentity := r.create(t, ownerMarks)
	peerMarks := r.signIn(t, r.peer.ID)
	peerIdentity := r.create(t, peerMarks)

	_, err := r.h.SuspendNonHumanIdentities(r.ctx, marked(&identitypb.SuspendNonHumanIdentitiesRequest{}, ownerMarks))
	requireCode(t, err, connect.CodeInvalidArgument)

	suspended, err := r.h.SuspendNonHumanIdentities(r.ctx, marked(&identitypb.SuspendNonHumanIdentitiesRequest{
		Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: r.owner.ID}, Reason: "drill",
	}, ownerMarks))
	require.NoError(t, err)
	assert.Equal(t, []string{ownerIdentity}, suspended.Msg.GetNonHumanIdentityIds())

	peer, err := r.store.GetUser(r.ctx, peerIdentity)
	require.NoError(t, err)
	assert.Equal(t, service.StatusActive, peer.Status, "another owner's identity is left running")
}

// A server with no membership service has no tenants to add an identity to.
func TestAddNonHumanIdentityTenantMember_NoMembershipService(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	_, err := r.h.AddNonHumanIdentityTenantMember(r.ctx, marked(&identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: "tenant-1", NonHumanIdentityId: "x"}, marks))
	requireCode(t, err, connect.CodeUnimplemented)
}

// The native bridge judges a non-human identity's call from its account: it
// reads the account's kind and role, and a refused call is audited.
func TestNonHumanIdentityNativeBridgeCalls(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	identityID := r.create(t, marks)

	kind, role, err := r.h.AccountKindAndRole(r.ctx, identityID)
	require.NoError(t, err)
	assert.Equal(t, service.UserKindNonHuman, kind)
	assert.Equal(t, service.RoleMember, role)

	kind, _, err = r.h.AccountKindAndRole(r.ctx, r.owner.ID)
	require.NoError(t, err)
	assert.Equal(t, service.UserKindHuman, kind)

	r.h.RecordRefusedNonHumanIdentityCall(r.ctx, identityID, "/identity.v1.IdentityService/ListUsers", runtimeAddress, "runtime/1")
	refused := r.audit.of(audit.EventNonHumanIdentityCallRefused)
	require.Len(t, refused, 1)
	assert.Equal(t, identityID, refused[0].actor)
	assert.Equal(t, identityID, refused[0].target)
	assert.False(t, refused[0].success)
	assert.Contains(t, refused[0].details, "/identity.v1.IdentityService/ListUsers")
}

// An identity that does not exist and one another owner holds are refused
// alike, so a caller cannot tell the two apart.
func TestNonHumanIdentityRPCs_UnknownAndForeignIdentitiesAreRefusedAlike(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	marks := r.signIn(t, r.owner.ID)
	foreign := r.create(t, r.signIn(t, r.peer.ID))
	for _, id := range []string{"missing", foreign} {
		calls := map[string]func() error{
			"ListNonHumanIdentityKeys": func() error {
				_, err := r.h.ListNonHumanIdentityKeys(r.ctx, marked(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id}, marks))
				return err
			},
			"RevokeNonHumanIdentityKey": func() error {
				_, err := r.h.RevokeNonHumanIdentityKey(r.ctx, marked(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: id, KeyId: "k"}, marks))
				return err
			},
			"ListNonHumanIdentitySessions": func() error {
				_, err := r.h.ListNonHumanIdentitySessions(r.ctx, marked(&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id}, marks))
				return err
			},
			"RevokeNonHumanIdentitySessions": func() error {
				_, err := r.h.RevokeNonHumanIdentitySessions(r.ctx, marked(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id}, marks))
				return err
			},
		}
		for name, call := range calls {
			assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(call()), "%s on %s", name, id)
		}
	}
}

// An owner offers an identity to another account; the offeree may decline it,
// and the owner may withdraw an offer. Neither moves the identity.
func TestNonHumanIdentityTransferRPCs_DeclineAndCancel(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	owner, peer := r.signIn(t, r.owner.ID), r.signIn(t, r.peer.ID)
	identityID := r.create(t, owner)

	offered, err := r.h.TransferNonHumanIdentity(r.ctx, marked(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identityID, NewOwnerUserId: r.peer.ID}, owner))
	require.NoError(t, err)
	assert.Equal(t, r.peer.ID, offered.Msg.GetNonHumanIdentity().GetPendingOwnerUserId())

	declined, err := r.h.DeclineNonHumanIdentityTransfer(r.ctx, marked(&identitypb.DeclineNonHumanIdentityTransferRequest{NonHumanIdentityId: identityID}, peer))
	require.NoError(t, err)
	assert.Equal(t, r.owner.ID, declined.Msg.GetNonHumanIdentity().GetOwnerUserId())
	assert.Empty(t, declined.Msg.GetNonHumanIdentity().GetPendingOwnerUserId())
	assert.Len(t, r.audit.of(audit.EventNonHumanIdentityTransferDeclined), 1)

	_, err = r.h.TransferNonHumanIdentity(r.ctx, marked(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identityID, NewOwnerUserId: r.peer.ID}, owner))
	require.NoError(t, err)
	cancelled, err := r.h.CancelNonHumanIdentityTransfer(r.ctx, marked(&identitypb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: identityID}, owner))
	require.NoError(t, err)
	assert.Equal(t, r.owner.ID, cancelled.Msg.GetNonHumanIdentity().GetOwnerUserId())
	assert.Empty(t, cancelled.Msg.GetNonHumanIdentity().GetPendingOwnerUserId())
	assert.Len(t, r.audit.of(audit.EventNonHumanIdentityTransferCancelled), 1)
}

// A key's algorithm and revocation reason cross the wire as the enums the
// proto names, and what the server does not know is left unspecified.
func TestNonHumanIdentityKeyConverters(t *testing.T) {
	assert.Equal(t, identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, keyAlgorithmToProto(service.NonHumanIdentityKeyES256))
	assert.Equal(t, identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, keyAlgorithmToProto(service.NonHumanIdentityKeyEdDSA))
	assert.Equal(t, identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED, keyAlgorithmToProto("RS256"))
	assert.Nil(t, nonHumanIdentityKeyToProto(nil))

	key := nonHumanIdentityKeyToProto(&service.NonHumanIdentityKey{
		ID: "key-1", IdentityID: "identity-1", Name: "ci", Algorithm: service.NonHumanIdentityKeyES256, PublicKey: []byte{1, 2, 3},
		CreatedBy: "owner", CreatedAtMs: 1_700_000_000_000, RevokedAtMs: 1_700_000_100_000, RevocationReason: service.NonHumanIdentityKeyExpired,
	})
	assert.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED, key.GetRevocationReason())
	assert.Equal(t, int64(1_700_000_000), key.GetCreatedAt().GetSeconds())
	assert.Nil(t, key.GetExpiresAt(), "an unset time is absent, not the epoch")
	assert.Nil(t, key.GetLastUsedAt())
}
