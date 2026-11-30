package connect

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identities: keys, sign-in and controls ──────────────────────
//
// SignInNonHumanIdentity, RenewNonHumanIdentitySession and
// RotateNonHumanIdentityKey are the only calls of this surface that carry no
// Bearer token: each is authenticated by the assertion in its body alone,
// and any token the request carries is ignored. Every other call takes its
// caller from the verified token, never from the body.

// bearerTokenType is the token_type a sign-in and a renewal return.
const bearerTokenType = "Bearer"

// keyAlgorithmsFromProto maps a key's algorithm on the wire to the stored
// one; anything else maps to "", which the service refuses.
var keyAlgorithmsFromProto = map[identitypb.KeyAlgorithm]string{
	identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256: service.NonHumanIdentityKeyES256,
	identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519:    service.NonHumanIdentityKeyEdDSA,
}

func keyAlgorithmToProto(stored string) identitypb.KeyAlgorithm {
	for wire, s := range keyAlgorithmsFromProto {
		if s == stored {
			return wire
		}
	}
	return identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED
}

var revocationReasonsToProto = map[string]identitypb.NonHumanIdentityKeyRevocationReason{
	service.NonHumanIdentityKeyRevoked:      identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED,
	service.NonHumanIdentityKeyCompromised:  identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
	service.NonHumanIdentityKeyExpired:      identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
	service.NonHumanIdentityKeyOwnerChanged: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED,
}

// revocationReasonFromProto is the reason a revocation asks for: revoked
// when unspecified, or compromised. Any other value, expired and owner changed
// included, is not a reason a caller gives, and is refused.
func revocationReasonFromProto(r identitypb.NonHumanIdentityKeyRevocationReason) (string, error) {
	switch r {
	case identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED:
		return service.NonHumanIdentityKeyRevoked, nil
	case identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED:
		return service.NonHumanIdentityKeyCompromised, nil
	}
	return "", fmt.Errorf("%w: reason must be revoked or compromised", service.ErrInvalidArgument)
}

func nonHumanIdentityKeyToProto(k *service.NonHumanIdentityKey) *identitypb.NonHumanIdentityKey {
	if k == nil {
		return nil
	}
	return &identitypb.NonHumanIdentityKey{
		KeyId: k.ID, NonHumanIdentityId: k.IdentityID, Name: k.Name,
		Algorithm: keyAlgorithmToProto(k.Algorithm), PublicKey: k.PublicKey, Fingerprint: k.Fingerprint(),
		CreatedBy: k.CreatedBy, CreatedAt: optionalTimestamp(k.CreatedAtMs), ExpiresAt: optionalTimestamp(k.ExpiresAtMs),
		LastUsedAt: optionalTimestamp(k.LastUsedAtMs), RevokedAt: optionalTimestamp(k.RevokedAtMs),
		RevocationReason: revocationReasonsToProto[k.RevocationReason],
	}
}

func nonHumanIdentityKeysToProto(keys []*service.NonHumanIdentityKey) []*identitypb.NonHumanIdentityKey {
	out := make([]*identitypb.NonHumanIdentityKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, nonHumanIdentityKeyToProto(k))
	}
	return out
}

func nonHumanIdentitySessionsToProto(sessions []*service.NonHumanIdentitySession) []*identitypb.NonHumanIdentitySession {
	out := make([]*identitypb.NonHumanIdentitySession, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, &identitypb.NonHumanIdentitySession{
			SessionId: s.SID, KeyId: s.KeyID, TenantId: s.TenantID, IpAddress: s.IPAddress, UserAgent: s.UserAgent,
			CreatedAt: optionalTimestamp(s.CreatedAtMs), RenewedAt: optionalTimestamp(s.RenewedAtMs),
			IdleExpiresAt: optionalTimestamp(s.IdleExpiresAtMs), ExpiresAt: optionalTimestamp(s.ExpiresAtMs),
		})
	}
	return out
}

func nonHumanIdentityTokenToProto(t *service.NonHumanIdentityToken) *identitypb.NonHumanIdentitySessionToken {
	return &identitypb.NonHumanIdentitySessionToken{
		AccessToken: t.AccessToken, ExpiresIn: t.ExpiresIn, TokenType: bearerTokenType,
		SessionId: t.Session.SID, IdleExpiresAt: optionalTimestamp(t.Session.IdleExpiresAtMs),
		SessionExpiresAt: optionalTimestamp(t.Session.ExpiresAtMs),
	}
}

// keyRequestFromProto is the service's form of a key to add.
func keyRequestFromProto(m *identitypb.AddNonHumanIdentityKeyRequest) service.NonHumanIdentityKeyRequest {
	req := service.NonHumanIdentityKeyRequest{
		IdentityID: m.GetNonHumanIdentityId(), Name: m.GetName(),
		Algorithm: keyAlgorithmsFromProto[m.GetAlgorithm()], PublicKey: m.GetPublicKey(),
	}
	if m.GetExpiresAt() != nil {
		req.ExpiresAt = m.GetExpiresAt().AsTime()
	}
	return req
}

// suspensionFromProto is the scope a kill switch names.
func suspensionFromProto(m *identitypb.SuspendNonHumanIdentitiesRequest) service.NonHumanIdentitySuspension {
	return service.NonHumanIdentitySuspension{
		Project: m.GetProject(), OwnerUserID: m.GetOwnerUserId(), TenantID: m.GetTenantId(), Reason: m.GetReason(),
	}
}

// VerifiedCaller is the kind and effective role of the account a verified
// token names, for a transport that judges a call from the account rather than
// the token (the native gRPC bridge). A token project other than the request's,
// and an account that does not exist, are refused.
func (h *IdentityHandler) VerifiedCaller(ctx context.Context, userID, tokenProject string) (kind, role string, err error) {
	return h.auth.VerifiedCaller(ctx, userID, tokenProject)
}

// RecordRefusedNonHumanIdentityCall audits a non-human identity's call the
// native gRPC bridge refused, as the HTTP gate does.
func (h *IdentityHandler) RecordRefusedNonHumanIdentityCall(ctx context.Context, identityID, procedure, ip, userAgent string) {
	h.auth.RecordRefusedNonHumanIdentityCall(ctx, identityID, procedure, ip, userAgent)
}

// AddNonHumanIdentityKey enrolls a key for an identity.
func (h *IdentityHandler) AddNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AddNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddNonHumanIdentityKeyResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	key, err := h.auth.AddNonHumanIdentityKey(ctx, c, keyRequestFromProto(req.Msg))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

// ListNonHumanIdentityKeys lists an identity's keys.
func (h *IdentityHandler) ListNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListNonHumanIdentityKeysResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	keys, err := h.auth.ListNonHumanIdentityKeys(ctx, c, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentityKeysResponse{Keys: nonHumanIdentityKeysToProto(keys)}), nil
}

// RevokeNonHumanIdentityKey revokes one of an identity's keys.
func (h *IdentityHandler) RevokeNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityKeyResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	reason, err := revocationReasonFromProto(req.Msg.GetReason())
	if err != nil {
		return nil, toConnectError(err)
	}
	key, err := h.auth.RevokeNonHumanIdentityKey(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetKeyId(), reason)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

// RotateNonHumanIdentityKey adds an identity's next key on the word of a key
// it holds: the assertion is all the caller presents.
func (h *IdentityHandler) RotateNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RotateNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RotateNonHumanIdentityKeyResponse], error) {
	rotated, err := h.auth.RotateNonHumanIdentityKey(ctx, req.Msg.GetAssertion(), clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RotateNonHumanIdentityKeyResponse{
		Key: nonHumanIdentityKeyToProto(rotated.Next), PreviousKey: nonHumanIdentityKeyToProto(rotated.Previous),
	}), nil
}

// SignInNonHumanIdentity signs an identity in on its assertion alone.
func (h *IdentityHandler) SignInNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.SignInNonHumanIdentityRequest]) (*connect.Response[identitypb.SignInNonHumanIdentityResponse], error) {
	token, err := h.auth.SignInNonHumanIdentity(ctx, req.Msg.GetAssertion(), clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SignInNonHumanIdentityResponse{Token: nonHumanIdentityTokenToProto(token)}), nil
}

// RenewNonHumanIdentitySession renews a session on a new assertion alone.
func (h *IdentityHandler) RenewNonHumanIdentitySession(ctx context.Context, req *connect.Request[identitypb.RenewNonHumanIdentitySessionRequest]) (*connect.Response[identitypb.RenewNonHumanIdentitySessionResponse], error) {
	token, err := h.auth.RenewNonHumanIdentitySession(ctx, req.Msg.GetAssertion(), clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RenewNonHumanIdentitySessionResponse{Token: nonHumanIdentityTokenToProto(token)}), nil
}

// ListNonHumanIdentitySessions lists an identity's live sessions.
func (h *IdentityHandler) ListNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListNonHumanIdentitySessionsResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	sessions, err := h.auth.ListNonHumanIdentitySessions(ctx, c, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitySessionsResponse{Sessions: nonHumanIdentitySessionsToProto(sessions)}), nil
}

// RevokeNonHumanIdentitySessions ends one or all of an identity's sessions.
func (h *IdentityHandler) RevokeNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentitySessionsResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	n, err := h.auth.RevokeNonHumanIdentitySessions(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetSessionId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(n)}), nil
}

// SetNonHumanIdentityRole sets an identity's project role.
func (h *IdentityHandler) SetNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.SetNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetNonHumanIdentityRoleResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	identity, err := h.auth.SetNonHumanIdentityRole(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetRole())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityRoleResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

// SetNonHumanIdentityAllowedNetworks confines the networks an identity may
// call from.
func (h *IdentityHandler) SetNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.SetNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetNonHumanIdentityAllowedNetworksResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	identity, err := h.auth.SetNonHumanIdentityAllowedNetworks(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetAllowedNetworks())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

// SuspendNonHumanIdentities runs a kill switch of the caller's project.
func (h *IdentityHandler) SuspendNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.SuspendNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendNonHumanIdentitiesResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	ids, err := service.SuspendNonHumanIdentitiesIn(ctx, h.auth, h.members, c, suspensionFromProto(req.Msg))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SuspendNonHumanIdentitiesResponse{NonHumanIdentityIds: ids}), nil
}

// AddNonHumanIdentityTenantMember adds an identity to a tenant by its id.
func (h *IdentityHandler) AddNonHumanIdentityTenantMember(ctx context.Context, req *connect.Request[identitypb.AddNonHumanIdentityTenantMemberRequest]) (*connect.Response[identitypb.AddNonHumanIdentityTenantMemberResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if h.members == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	m, err := h.members.AddNonHumanIdentityTenantMember(ctx, c, req.Msg.GetTenantId(), req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityTenantMemberResponse{Membership: membershipToProto(m)}), nil
}
