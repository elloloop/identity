package connect

import (
	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// nonHumanProto is a non-human identity as an answer shows it. A person's names its owner and a company's own its
// company, never both. Who suspended it is not said. It has no address, phone, password or age, so none is ever set.
func nonHumanProto(i nonhuman.Identity) *identitypb.User {
	return &identitypb.User{
		Id:                 i.ID,
		Name:               i.Name,
		AvatarUrl:          i.AvatarURL,
		Role:               i.Role,
		EffectiveRole:      i.EffectiveRole,
		Status:             userStatusToProto(i.Status),
		Kind:               identitypb.UserKind_USER_KIND_NON_HUMAN,
		CreatedAt:          msToTimestamp(i.CreatedAtMs),
		UpdatedAt:          msToTimestamp(i.UpdatedAtMs),
		IsAnonymous:        i.IsAnonymous,
		MergedIntoUserId:   i.MergedInto,
		OwnerUserId:        i.OwnerUserID,
		OwnerTenantId:      i.OwnerTenantID,
		PendingOwnerUserId: i.PendingOwnerUserID,
		AllowedNetworks:    i.Networks,
		UnownedSince:       msToTimestamp(i.UnownedSinceMs),
		LastActiveAt:       msToTimestamp(i.LastActiveAtMs),
	}
}

// nonHumansProto writes identities in the order they came in.
func nonHumansProto(found []nonhuman.Identity) []*identitypb.User {
	users := make([]*identitypb.User, len(found))
	for i, one := range found {
		users[i] = nonHumanProto(one)
	}
	return users
}

// nonHumanKeyProto is a key as an answer shows it. Who added it first and when stay the same through every rotation, so
// an admin sees whose key it is and since when.
func nonHumanKeyProto(k identity.NonHumanKey) *identitypb.NonHumanIdentityKey {
	return &identitypb.NonHumanIdentityKey{
		KeyId:              k.ID,
		NonHumanIdentityId: k.IdentityID,
		Name:               k.Name,
		Algorithm:          keyAlgorithmToProto(k.Algorithm),
		PublicKey:          k.PublicKey,
		Fingerprint:        nonhuman.Fingerprint(k.PublicKey),
		CreatedBy:          k.CreatedBy,
		CreatedAt:          msToTimestamp(k.CreatedAtMs),
		FirstAddedBy:       k.FirstAddedBy,
		FirstAddedAt:       msToTimestamp(k.FirstAddedAtMs),
		ExpiresAt:          msToTimestamp(k.ExpiresAtMs),
		LastUsedAt:         msToTimestamp(k.LastUsedAtMs),
		RevokedAt:          msToTimestamp(k.RevokedAtMs),
		RevocationReason:   keyReasonProto(k.RevocationReason),
	}
}

// nonHumanKeysProto writes keys in the order they came in.
func nonHumanKeysProto(found []identity.NonHumanKey) []*identitypb.NonHumanIdentityKey {
	keys := make([]*identitypb.NonHumanIdentityKey, len(found))
	for i, one := range found {
		keys[i] = nonHumanKeyProto(one)
	}
	return keys
}

// keyReasonProto is why a key stopped, as the contract has it. A key that works has no reason.
func keyReasonProto(reason string) identitypb.NonHumanIdentityKeyRevocationReason {
	switch reason {
	case nonhuman.RevokedByHand:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED
	case nonhuman.RevokedCompromised:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED
	case nonhuman.KeyExpired:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED
	case nonhuman.RevokedOwner:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED
	case nonhuman.RevokedLeft:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT
	default:
		return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED
	}
}

// nonHumanSessionProto is a session of an identity as an answer shows it: where it is signed in, and until when.
func nonHumanSessionProto(s store.NonHumanSession) *identitypb.NonHumanIdentitySession {
	return &identitypb.NonHumanIdentitySession{
		SessionId:     s.SID,
		KeyId:         s.KeyID,
		TenantId:      s.TenantID,
		IpAddress:     s.IPAddress,
		UserAgent:     s.UserAgent,
		CreatedAt:     msToTimestamp(s.CreatedAtMs),
		RenewedAt:     msToTimestamp(s.RenewedAtMs),
		IdleExpiresAt: msToTimestamp(idleEndMs(s)),
		ExpiresAt:     msToTimestamp(s.ExpiresAtMs),
	}
}

// nonHumanSessionsProto writes sessions in the order they came in.
func nonHumanSessionsProto(found []store.NonHumanSession) []*identitypb.NonHumanIdentitySession {
	sessions := make([]*identitypb.NonHumanIdentitySession, len(found))
	for i, one := range found {
		sessions[i] = nonHumanSessionProto(one)
	}
	return sessions
}

// idleEndMs is when a session ends if nobody renews it, and 0 where it may go unused for as long as it lasts.
func idleEndMs(s store.NonHumanSession) int64 {
	if s.IdleTimeoutMs == 0 {
		return 0
	}
	return s.RenewedAtMs + s.IdleTimeoutMs
}

// nonHumanTokenProto is what an identity gets for a good assertion.
func nonHumanTokenProto(t nonhuman.Token) *identitypb.NonHumanIdentitySessionToken {
	return &identitypb.NonHumanIdentitySessionToken{
		AccessToken:      t.AccessToken,
		ExpiresIn:        intToProtoInt32(int(t.LastsSeconds)),
		TokenType:        bearerTokenType,
		SessionId:        t.Session.SID,
		IdleExpiresAt:    msToTimestamp(idleEndMs(t.Session)),
		SessionExpiresAt: msToTimestamp(t.Session.ExpiresAtMs),
	}
}

// newNonHumanOf reads a request to make an identity. Nothing is checked here: the Service does.
func newNonHumanOf(m *identitypb.CreateNonHumanIdentityRequest) nonhuman.NewIdentity {
	return nonhuman.NewIdentity{
		Name:        m.GetName(),
		AvatarURL:   m.GetAvatarUrl(),
		OwnerUserID: m.GetOwnerUserId(),
		TenantID:    m.GetTenantId(),
		RequestID:   m.GetClientRequestId(),
	}
}

// newNonHumanKeyOf reads a request to add a key. An algorithm nobody knows is empty, which the Service refuses.
func newNonHumanKeyOf(m *identitypb.AddNonHumanIdentityKeyRequest) nonhuman.NewKey {
	key := nonhuman.NewKey{
		IdentityID: m.GetNonHumanIdentityId(),
		Name:       m.GetName(),
		Algorithm:  keyAlgorithmsFromProto[m.GetAlgorithm()],
		PublicKey:  m.GetPublicKey(),
	}
	if m.GetExpiresAt() != nil {
		// 0 is the word for no end asked for. An end in 1970 or before is one that was asked for, and is refused as over.
		key.ExpiresAtMs = max(m.GetExpiresAt().AsTime().UnixMilli(), 1)
	}
	return key
}

// nonHumanScopeOf reads which identities a request to suspend them all means. That it means one of the three is the
// Service's to check.
func nonHumanScopeOf(m *identitypb.SuspendNonHumanIdentitiesRequest) nonhuman.Scope {
	return nonhuman.Scope{
		Project:     m.GetProject(),
		OwnerUserID: m.GetOwnerUserId(),
		TenantID:    m.GetTenantId(),
	}
}

// keyReasonOf reads why a caller revokes a key. No reason is the plain one, and the reasons this server gives by itself
// are nobody's to give.
func keyReasonOf(r identitypb.NonHumanIdentityKeyRevocationReason) (string, error) {
	switch r {
	case identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED:
		return nonhuman.RevokedByHand, nil
	case identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED:
		return nonhuman.RevokedCompromised, nil
	default:
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "reason must be revoked or compromised")
	}
}
