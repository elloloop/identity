package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// accountProto is an account as an answer shows it. language is the one its holder is written to in, where the reader
// may know it. Of a non-human identity it says who owns it and who may come to; nonHumanProto shows those with all they
// have.
//
// Whether an address is verified is said apart from when: a session that a company opened reads the address it was
// proved with and no time.
func accountProto(u *identity.User, language string) *identitypb.User {
	if u == nil {
		return nil
	}
	pb := &identitypb.User{
		Id:                     u.ID,
		Email:                  u.Email,
		Name:                   u.Name,
		AvatarUrl:              u.AvatarURL,
		Role:                   u.Role,
		TotpRequired:           u.TotpRequired,
		Status:                 userStatusToProto(u.Status),
		QuotaBytes:             u.QuotaBytes,
		LastLoginAtMs:          u.LastLoginAtMs,
		EmailVerified:          u.EmailVerified,
		EmailVerifiedAt:        u.EmailVerifiedAt,
		FailedLoginCount:       intToProtoInt32(u.FailedLoginCount),
		LockedUntil:            u.LockedUntil,
		IdvVerified:            u.IDVVerified,
		IdvVerifiedAt:          u.IDVVerifiedAt,
		PhoneNumber:            u.PhoneNumber,
		PhoneVerified:          u.PhoneVerified,
		PhoneVerifiedAt:        u.PhoneVerifiedAt,
		DateOfBirthUnixMs:      u.DateOfBirthMs,
		IsMinor:                u.IsMinor,
		AgeBand:                ageBandToProto(u.AgeBand),
		ExternalId:             u.ExternalID,
		IsAnonymous:            u.IsAnonymous,
		Market:                 u.Market,
		Username:               u.Username,
		AccountAddress:         u.AccountAddress,
		MergedIntoUserId:       u.MergedIntoUserID,
		PasswordChangeRequired: u.PasswordChangeRequired,
		Kind:                   userKindToProto(u),
		OwnerUserId:            u.OwnerUserID,
		PendingOwnerUserId:     u.PendingOwnerUserID,
		EffectiveRole:          u.Role,
		Language:               language,
	}
	if u.DateOfBirthMs != nil {
		pb.DateOfBirthMs = *u.DateOfBirthMs
	}
	if !u.CreatedAt.IsZero() {
		pb.CreatedAt = msToTimestamp(u.CreatedAt.UnixMilli())
	}
	if !u.UpdatedAt.IsZero() {
		pb.UpdatedAt = msToTimestamp(u.UpdatedAt.UnixMilli())
	}
	return pb
}

// identifierProto is one name of the caller's account. unusedDays is how long an attached login may go unused. An address
// that is kept as a digest has no value.
func identifierProto(l account.Listed, unusedDays int) *identitypb.Identifier {
	if l.Attached != nil {
		return attachedIdentifierProto(*l.Attached, unusedDays)
	}
	pb := &identitypb.Identifier{
		Id:            l.ID,
		Kind:          identifierKindProto(l.Kind),
		Value:         account.Shown(l.Identifier),
		Use:           useProto(l.Use),
		Main:          l.IsMain,
		TenantId:      l.TenantID,
		TenantName:    l.TenantName,
		AddedAt:       msToTimestamp(l.AddedAtMs),
		LastUsedAt:    msToTimestamp(l.LastUsedAtMs),
		TakenBackAt:   msToTimestamp(l.TakenBackAtMs),
		Findable:      l.Findable,
		Offered:       l.State == identity.IdentifierOffered,
		Suspended:     l.State == identity.IdentifierSuspended,
		FromBefore:    l.FromBefore,
		UnderTenantId: l.UnderTenantID,
		ReleaseAsked:  l.ReleaseAsked,
	}
	switch l.Kind {
	case identity.KindProvider:
		pb.Provider = l.Source
	case identity.KindCompany:
		pb.ConnectionId = l.Source
	}
	return pb
}

// identifierKindProto is a kind of identifier in the contract.
func identifierKindProto(kind string) identitypb.IdentifierKind {
	switch kind {
	case identity.KindEmail:
		return identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL
	case identity.KindPhone:
		return identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE
	case identity.KindUsername:
		return identitypb.IdentifierKind_IDENTIFIER_KIND_USERNAME
	case identity.KindProvider:
		return identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER
	case identity.KindCompany:
		return identitypb.IdentifierKind_IDENTIFIER_KIND_COMPANY
	}
	return identitypb.IdentifierKind_IDENTIFIER_KIND_UNSPECIFIED
}

// useFromProto is what an identifier is for, as the service writes it. Where it was not said it is empty, which leaves the
// choice to the service. ok is false for a value the contract does not know.
func useFromProto(use identitypb.IdentifierUse) (kept string, ok bool) {
	switch use {
	case identitypb.IdentifierUse_IDENTIFIER_USE_UNSPECIFIED:
		return "", true
	case identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN:
		return identity.ForSignIn, true
	case identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY:
		return identity.ForRecovery, true
	}
	return "", false
}

// useProto is what an identifier is for in the contract.
func useProto(use string) identitypb.IdentifierUse {
	switch use {
	case identity.ForSignIn:
		return identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN
	case identity.ForRecovery:
		return identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY
	case identity.ForName:
		return identitypb.IdentifierUse_IDENTIFIER_USE_NAME
	}
	return identitypb.IdentifierUse_IDENTIFIER_USE_UNSPECIFIED
}

// passkeyInfoProto is a passkey as its holder sees it. Neither its public key nor its count of signatures is shown.
func passkeyInfoProto(p account.ListedPasskey) *identitypb.PasskeyCredentialInfo {
	return &identitypb.PasskeyCredentialInfo{
		CredentialId:             p.CredentialID,
		DeviceName:               p.DeviceName,
		CreatedAt:                msToTimestamp(p.CreatedAt),
		LastUsedAt:               msToTimestamp(p.LastUsedAt),
		ReauthenticationEligible: p.ReauthenticationEligible,
		UnderTenantId:            p.UnderTenantID,
	}
}

// storedSessionProto is a session in an export. asking is the one that asked for it.
func storedSessionProto(s store.LiveSession, asking string) *identitypb.Session {
	return &identitypb.Session{
		SessionId:  s.ID,
		DeviceName: s.DeviceName,
		IpAddress:  s.IPAddress,
		UserAgent:  s.UserAgent,
		CreatedAt:  msToTimestamp(s.StartedAtMs),
		LastUsedAt: msToTimestamp(s.LastUsedAtMs),
		ExpiresAt:  msToTimestamp(s.ExpiresAtMs),
		Current:    s.SID == asking,
	}
}

// projectUserProto is an account as the owner of its project sees it in the console. What an owner may not see of it was
// left out before.
func projectUserProto(u account.ProjectUser) *identitypb.ProjectUser {
	pb := &identitypb.ProjectUser{
		UserId:           u.ID,
		Email:            u.Email,
		Username:         u.Username,
		Name:             u.Name,
		Role:             u.Role,
		Status:           userStatusToProto(u.Status),
		EmailVerified:    u.EmailVerified,
		NonHumanIdentity: u.IsNonHumanIdentity(),
		Child:            u.Child,
		LastLoginAt:      msToTimestamp(u.LastLoginAtMs),
	}
	if !u.CreatedAt.IsZero() {
		pb.CreatedAt = msToTimestamp(u.CreatedAt.UnixMilli())
	}
	return pb
}

// classificationProto is one answer of ClassifyAccounts. Whatever is not known to be allowed is denied.
func classificationProto(c account.Classified) *identitypb.ClassifiedAccount {
	is := identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED
	switch c.Is {
	case account.ClassActiveKnownAdult:
		is = identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT
	case account.ClassActiveKnownMinor:
		is = identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_MINOR
	}
	return &identitypb.ClassifiedAccount{UserId: c.UserID, Classification: is}
}
