package connect

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// convertAccountUser is an account with something in every field an answer may show, and in every one it may not.
func convertAccountUser() identity.User {
	return identity.User{
		ID: "alice", Email: "alice@example.com", Name: "Alice Smith", AvatarURL: "https://example.com/alice.png",
		Role: identity.RoleMember, CreatedAt: time.UnixMilli(1000), UpdatedAt: time.UnixMilli(2000), TotpRequired: true,
		Status: identity.StatusActive, RecoveryEmail: "spare@example.com", QuotaBytes: 3, LastLoginAtMs: 4000,
		PasswordHash: profileCallsSecret, FailedLoginCount: 5, LockedUntil: 6000, EmailVerified: true, EmailVerifiedAt: 7000,
		IDVVerified: true, IDVVerifiedAt: 8000, PhoneNumber: "+15550101", PhoneVerified: true, PhoneVerifiedAt: 9000,
		DateOfBirthMs: new(int64(10_000)), Market: "US", Username: "alice", AccountAddress: "alice@accounts.example.com",
		MergedIntoUserID: "bob", PasswordChangeRequired: true, Kind: identity.UserKindNonHuman, OwnerUserID: "carol",
		PendingOwnerUserID: "dave", ManagedByTenantID: "acme", SetUpAtMs: 11_000,
		SetupEpoch: 12, DeletionScheduledAtMs: 13_000, IsMinor: true, AgeBand: "TEEN", ExternalID: "their-id",
		IsAnonymous: true, AnonymousLastSeenMs: 14_000,
	}
}

func TestAccountProto(t *testing.T) {
	t.Parallel()
	alice := convertAccountUser()
	got := accountProto(&alice, "de")
	callsSame(t, &identitypb.User{
		Id: "alice", Email: "alice@example.com", Name: "Alice Smith", AvatarUrl: "https://example.com/alice.png",
		Role: identity.RoleMember, CreatedAt: identifierCallsAt(1000), UpdatedAt: identifierCallsAt(2000), TotpRequired: true,
		Status: identitypb.UserStatus_USER_STATUS_ACTIVE, QuotaBytes: 3, LastLoginAtMs: 4000, FailedLoginCount: 5,
		LockedUntil: 6000, EmailVerified: true, EmailVerifiedAt: 7000, IdvVerified: true, IdvVerifiedAt: 8000,
		PhoneNumber: "+15550101", PhoneVerified: true, PhoneVerifiedAt: 9000, DateOfBirthMs: 10_000,
		DateOfBirthUnixMs: new(int64(10_000)), Market: "US", Username: "alice", AccountAddress: "alice@accounts.example.com",
		MergedIntoUserId: "bob", PasswordChangeRequired: true, Kind: identitypb.UserKind_USER_KIND_NON_HUMAN,
		OwnerUserId: "carol", PendingOwnerUserId: "dave", IsMinor: true, AgeBand: identitypb.AgeBand_AGE_BAND_TEEN,
		ExternalId: "their-id", IsAnonymous: true, EffectiveRole: identity.RoleMember, Language: "de",
	}, got)
	callsAllSet(t, got, "allowed_networks", "unowned_since", "last_active_at", "owner_tenant_id")
	callsAllArrive(t, alice, func(u identity.User) proto.Message { return accountProto(&u, "de") },
		"RecoveryEmail", "PasswordHash", "ManagedByTenantID", "SetUpAtMs", "SetupEpoch",
		"DeletionScheduledAtMs", "AnonymousLastSeenMs")

	assert.Nil(t, accountProto(nil, "de"))
	callsSame(t, &identitypb.User{Kind: identitypb.UserKind_USER_KIND_HUMAN}, accountProto(&identity.User{}, ""))

	for name, tt := range map[string]struct {
		of   identity.User
		want *identitypb.User
	}{
		"verified, and nobody says when": {
			of:   identity.User{Email: "alice@acme.example", EmailVerified: true},
			want: &identitypb.User{Email: "alice@acme.example", EmailVerified: true},
		},
		"a time, and not verified": {
			of:   identity.User{Email: "alice@example.com", EmailVerifiedAt: 7000},
			want: &identitypb.User{Email: "alice@example.com", EmailVerifiedAt: 7000},
		},
		"an address that is kept as a digest": {
			of:   identity.User{EmailVerified: true, EmailVerifiedAt: 7000},
			want: &identitypb.User{EmailVerified: true, EmailVerifiedAt: 7000},
		},
		"born on the first of January 1970": {
			of:   identity.User{DateOfBirthMs: new(int64(0))},
			want: &identitypb.User{DateOfBirthUnixMs: new(int64(0))},
		},
		"a child": {
			of:   identity.User{Username: "sam", IsMinor: true, AgeBand: "CHILD"},
			want: &identitypb.User{Username: "sam", IsMinor: true, AgeBand: identitypb.AgeBand_AGE_BAND_CHILD},
		},
		"merged into another": {
			of: identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: "bob"},
			want: &identitypb.User{
				Status: identitypb.UserStatus_USER_STATUS_DEACTIVATED, MergedIntoUserId: "bob",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tt.want.Kind = identitypb.UserKind_USER_KIND_HUMAN
			callsSame(t, tt.want, accountProto(&tt.of, ""))
		})
	}
}

func TestIdentifierProto(t *testing.T) {
	t.Parallel()
	signIn := identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN
	attached := attachedOf(identity.KindPhone, "+15550101")
	seen := map[protoreflect.Name]bool{}
	for name, tt := range map[string]struct {
		of   account.Listed
		want *identitypb.Identifier
	}{
		"an address, as it was typed": {
			of: account.Listed{
				Identifier: identity.Identifier{
					ID: "one", ProjectID: "project", UserID: "alice", Kind: identity.KindEmail, Value: "alice@acme.example",
					Address: "Alice@acme.example", Domain: "acme.example", Use: identity.ForSignIn, IsMain: true,
					State: identity.IdentifierActive, AddedAtMs: 1000, ProvedAtMs: 2000, LastUsedAtMs: 3000, HoldStartedAtMs: 4000,
				},
				TenantID: "acme", TenantName: "Acme", FromBefore: true,
			},
			want: &identitypb.Identifier{
				Id: "one", Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "Alice@acme.example", Use: signIn,
				Main: true, TenantId: "acme", TenantName: "Acme", AddedAt: identifierCallsAt(1000),
				LastUsedAt: identifierCallsAt(3000), FromBefore: true,
			},
		},
		"an address that is kept as a digest": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindEmail, Value: "a-digest", Domain: "example.com", Use: identity.ForRecovery, ValueKeyVersion: 1,
				State: identity.IdentifierActive,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Use: identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
			},
		},
		"an address that a company offers": {
			of: account.Listed{
				Identifier: identity.Identifier{
					Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Use: identity.ForSignIn,
					State: identity.IdentifierOffered, OfferedByTenantID: "acme", OfferMovesPlace: true,
				},
				TenantID: "acme", TenantName: "Acme",
			},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@acme.example", Use: signIn, TenantId: "acme",
				TenantName: "Acme", Offered: true,
			},
		},
		"an address that its company switched off": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindEmail, Address: "alice@acme.example", Use: identity.ForSignIn,
				State: identity.IdentifierSuspended, SuspendedAtMs: 5000,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@acme.example", Use: signIn, Suspended: true,
			},
		},
		"an address that a company took back": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindEmail, Address: "alice@acme.example", Use: identity.ForSignIn,
				State: identity.IdentifierTakenBack, TakenBackAtMs: 6000, TakenBackByTenantID: "acme", TakenBackReason: "address",
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL, Value: "alice@acme.example", Use: signIn,
				TakenBackAt: identifierCallsAt(6000),
			},
		},
		"a number that counts as a company's way, which is asked to let it go": {
			of: account.Listed{
				Identifier: identity.Identifier{
					Kind: identity.KindPhone, Value: "+15550101", Use: identity.ForSignIn, State: identity.IdentifierActive,
					Findable: true,
				},
				UnderTenantID: "acme", ReleaseAsked: true,
			},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE, Value: "+15550101", Use: signIn, Findable: true,
				UnderTenantId: "acme", ReleaseAsked: true,
			},
		},
		"a username": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindUsername, Value: "alice", Use: identity.ForSignIn, State: identity.IdentifierActive,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_USERNAME, Value: "alice", Use: signIn,
			},
		},
		"an account at a provider": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindProvider, Source: "google", Value: "10769", Address: "alice@example.com",
				Use: identity.ForSignIn, State: identity.IdentifierActive,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Provider: "google", Value: "alice@example.com",
				Use: signIn,
			},
		},
		"an account at a provider that names no address": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindProvider, Source: "google", Value: "10769", Use: identity.ForSignIn,
				State: identity.IdentifierActive,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER, Provider: "google", Use: signIn,
			},
		},
		"a company's own sign-in": {
			of: account.Listed{Identifier: identity.Identifier{
				Kind: identity.KindCompany, Source: "connection", Value: "00u1", Address: "alice@acme.example",
				Use: identity.ForSignIn, State: identity.IdentifierActive,
			}},
			want: &identitypb.Identifier{
				Kind: identitypb.IdentifierKind_IDENTIFIER_KIND_COMPANY, ConnectionId: "connection", Value: "alice@acme.example",
				Use: signIn,
			},
		},
		"a login attached to an account that a company made": {
			of:   account.Listed{Attached: &attached},
			want: attachedIdentifierProto(attached, 90),
		},
	} {
		tt.want.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			seen[field.Name()] = true
			return true
		})
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, tt.want, identifierProto(tt.of, 90))
		})
	}
	fields := (&identitypb.Identifier{}).ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		assert.True(t, seen[fields.Get(i).Name()], "none of these has %s", fields.Get(i).Name())
	}
}

func TestIdentifierKindProto(t *testing.T) {
	t.Parallel()
	made := map[identitypb.IdentifierKind]bool{}
	for kind, want := range map[string]identitypb.IdentifierKind{
		identity.KindEmail:    identitypb.IdentifierKind_IDENTIFIER_KIND_EMAIL,
		identity.KindPhone:    identitypb.IdentifierKind_IDENTIFIER_KIND_PHONE,
		identity.KindUsername: identitypb.IdentifierKind_IDENTIFIER_KIND_USERNAME,
		identity.KindProvider: identitypb.IdentifierKind_IDENTIFIER_KIND_PROVIDER,
		identity.KindCompany:  identitypb.IdentifierKind_IDENTIFIER_KIND_COMPANY,
		"another":             identitypb.IdentifierKind_IDENTIFIER_KIND_UNSPECIFIED,
	} {
		assert.Equal(t, want, identifierKindProto(kind), kind)
		made[want] = true
	}
	assert.Len(t, made, len(identitypb.IdentifierKind_name), "every kind of the contract is one of ours")
}

func TestUseFromProto(t *testing.T) {
	t.Parallel()
	for use, want := range map[identitypb.IdentifierUse]string{
		identitypb.IdentifierUse_IDENTIFIER_USE_UNSPECIFIED: "",
		identitypb.IdentifierUse_IDENTIFIER_USE_SIGN_IN:     identity.ForSignIn,
		identitypb.IdentifierUse_IDENTIFIER_USE_RECOVERY:    identity.ForRecovery,
	} {
		got, ok := useFromProto(use)
		assert.True(t, ok, use)
		assert.Equal(t, want, got, use)
		assert.Equal(t, use, useProto(got), "and back")
	}
	for number := range identitypb.IdentifierUse_name {
		use := identitypb.IdentifierUse(number)
		_, ok := useFromProto(use)
		assert.Equal(t, use != identitypb.IdentifierUse_IDENTIFIER_USE_NAME, ok, "the contract has %v", use)
	}
	// Only a company gives a non-human identity its name. Nobody asks for one that signs nobody in.
	for _, use := range []identitypb.IdentifierUse{identitypb.IdentifierUse_IDENTIFIER_USE_NAME, 99} {
		got, ok := useFromProto(use)
		assert.False(t, ok, use)
		assert.Empty(t, got, use)
	}
	assert.Equal(t, identitypb.IdentifierUse_IDENTIFIER_USE_NAME, useProto(identity.ForName))
}

func TestPasskeyInfoProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[account.ListedPasskey]()
	filled.CreatedAt, filled.LastUsedAt = 1000, 2000
	got := passkeyInfoProto(filled)
	callsSame(t, &identitypb.PasskeyCredentialInfo{
		CredentialId: "CredentialID", DeviceName: "DeviceName", CreatedAt: identifierCallsAt(1000),
		LastUsedAt: identifierCallsAt(2000), ReauthenticationEligible: true, UnderTenantId: "UnderTenantID",
	}, got)
	callsAllSet(t, got)
	callsAllArrive(t, filled, func(p account.ListedPasskey) proto.Message { return passkeyInfoProto(p) },
		"NodeID", "UserID", "PublicKey", "SignCount", "AAGUID", "Transports", "BackupEligible", "BackupState")

	assert.Nil(t, passkeyInfoProto(account.ListedPasskey{}).GetLastUsedAt(), "it was never used")
}

func TestStoredSessionProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.LiveSession]()
	filled.StartedAtMs, filled.LastUsedAtMs, filled.ExpiresAtMs = 1000, 2000, 3000
	got := storedSessionProto(filled, "SID")
	callsSame(t, &identitypb.Session{
		SessionId: "ID", DeviceName: "DeviceName", IpAddress: "IPAddress", UserAgent: "UserAgent",
		CreatedAt: identifierCallsAt(1000), LastUsedAt: identifierCallsAt(2000), ExpiresAt: identifierCallsAt(3000), Current: true,
	}, got)
	callsAllSet(t, got)
	callsAllArrive(t, filled, func(s store.LiveSession) proto.Message { return storedSessionProto(s, "SID") })
	assert.False(t, storedSessionProto(filled, "another").GetCurrent())
}

func TestProjectUserProto(t *testing.T) {
	t.Parallel()
	got := projectUserProto(account.ProjectUser{User: convertAccountUser(), Child: true})
	callsSame(t, &identitypb.ProjectUser{
		UserId: "alice", Email: "alice@example.com", Username: "alice", Name: "Alice Smith", Role: identity.RoleMember,
		Status: identitypb.UserStatus_USER_STATUS_ACTIVE, EmailVerified: true, NonHumanIdentity: true, Child: true,
		CreatedAt: identifierCallsAt(1000), LastLoginAt: identifierCallsAt(4000),
	}, got)
	callsAllSet(t, got)

	for name, tt := range map[string]struct {
		of   account.ProjectUser
		want *identitypb.ProjectUser
	}{
		"nothing": {want: &identitypb.ProjectUser{}},
		"a child, of whom an owner sees little": {
			of: account.ProjectUser{Child: true, User: identity.User{
				ID: "sam", Username: "sam", Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
				CreatedAt: time.UnixMilli(1000),
			}},
			want: &identitypb.ProjectUser{
				UserId: "sam", Username: "sam", Role: identity.RoleMember, Status: identitypb.UserStatus_USER_STATUS_ACTIVE,
				Child: true, CreatedAt: identifierCallsAt(1000),
			},
		},
		"verified, and nobody says when": {
			of: account.ProjectUser{User: identity.User{
				Email: "alice@example.com", EmailVerified: true, Kind: identity.UserKindHuman,
			}},
			want: &identitypb.ProjectUser{Email: "alice@example.com", EmailVerified: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, tt.want, projectUserProto(tt.of))
		})
	}
}

func TestClassificationProto(t *testing.T) {
	t.Parallel()
	denied := identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED
	for is, want := range map[string]identitypb.AccountClassification{
		account.ClassDenied:           denied,
		account.ClassActiveKnownAdult: identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT,
		account.ClassActiveKnownMinor: identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_MINOR,
		"":                            denied,
		"another":                     denied,
	} {
		callsSame(t, &identitypb.ClassifiedAccount{UserId: "alice", Classification: want},
			classificationProto(account.Classified{UserID: "alice", Is: is}))
	}
}
