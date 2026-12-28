package connect

import (
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// nonHumanCallsPrint is the SHA-256 of the public key of nonHumanCallsKept, as other programs print it.
const nonHumanCallsPrint = "2989eafc77ee0f21afd34ce201489b2d92aee9309278ab04560aa3f3a1b720d2"

// nonHumanCallsNever are the fields of an account that a non-human identity has nothing for: it has no address, no
// phone, no password, no age and no language of its own.
var nonHumanCallsNever = []protoreflect.Name{
	"email", "email_verified", "email_verified_at", "username", "account_address", "external_id", "market", "language",
	"phone_number", "phone_verified", "phone_verified_at", "idv_verified", "idv_verified_at",
	"totp_required", "failed_login_count", "locked_until", "last_login_at_ms", "password_change_required",
	"date_of_birth_ms", "date_of_birth_unix_ms", "is_minor", "age_band", "quota_bytes",
}

// nonHumanCallsRead is an identity with something in every field, which no real one has: both a person and a company
// own it.
func nonHumanCallsRead() nonhuman.Identity {
	return nonhuman.Identity{
		NonHumanAccount: store.NonHumanAccount{
			ID: "reports", Kind: identity.UserKindNonHuman, Name: "Reports", AvatarURL: "https://example.com/reports.png",
			Role: identity.RoleAdmin, Status: identity.StatusDeactivated, IsAnonymous: true, MergedInto: "carol", AtHome: true,
			CreatedAtMs: 1001, UpdatedAtMs: 1002, DeactivatedMs: 1003,
			OwnerUserID: "alice", OwnerTenantID: "acme", PendingOwnerUserID: "bob",
			AllowedNetworks: json.RawMessage(`["192.0.2.0/24"]`), UnownedSinceMs: 1004, LastActiveAtMs: 1005, LastRotatedAtMs: 1006,
			SuspendedAuthority: int16(identity.NonHumanIdentityAuthorityOperator),
		},
		EffectiveRole: identity.RoleMember,
		Networks:      []string{"192.0.2.0/24"},
	}
}

func TestNonHumanProto(t *testing.T) {
	t.Parallel()
	whole := nonHumanProto(nonHumanCallsRead())
	callsAllArrive(t, nonHumanCallsRead(), func(i nonhuman.Identity) proto.Message { return nonHumanProto(i) },
		// The first is the same for all of them, and the networks arrive as the Service read them. The rest is for the
		// server alone: above all who suspended it, which would say who watches it.
		"Kind", "AllowedNetworks", "AtHome", "DeactivatedMs", "LastRotatedAtMs", "SuspendedAuthority")
	callsAllSet(t, whole, nonHumanCallsNever...)

	active := store.NonHumanAccount{
		ID: "reports", Name: "Reports", Role: identity.RoleMember, Status: identity.StatusActive, CreatedAtMs: 1001, UpdatedAtMs: 1002,
	}
	said := func(change func(*identitypb.User)) *identitypb.User {
		u := &identitypb.User{
			Id: "reports", Name: "Reports", Role: "member", EffectiveRole: "member",
			Status: identitypb.UserStatus_USER_STATUS_ACTIVE, Kind: identitypb.UserKind_USER_KIND_NON_HUMAN,
			CreatedAt: &timestamppb.Timestamp{Seconds: 1, Nanos: 1_000_000}, UpdatedAt: &timestamppb.Timestamp{Seconds: 1, Nanos: 2_000_000},
		}
		change(u)
		return u
	}
	for name, c := range map[string]struct {
		change   func(*store.NonHumanAccount)
		networks []string
		want     *identitypb.User
	}{
		"a person's, which was never used": {
			change: func(a *store.NonHumanAccount) { a.OwnerUserID = "alice" },
			want:   said(func(u *identitypb.User) { u.OwnerUserId = "alice" }),
		},
		"a company's own names no person": {
			change: func(a *store.NonHumanAccount) { a.OwnerTenantID = "acme" },
			want:   said(func(u *identitypb.User) { u.OwnerTenantId = "acme" }),
		},
		"suspended, and not by whom": {
			change: func(a *store.NonHumanAccount) {
				a.OwnerUserID, a.Status, a.DeactivatedMs, a.SuspendedAuthority = "alice", identity.StatusDeactivated, 1003, 5
			},
			want: said(func(u *identitypb.User) {
				u.OwnerUserId, u.Status = "alice", identitypb.UserStatus_USER_STATUS_DEACTIVATED
			}),
		},
		"offered to somebody": {
			change: func(a *store.NonHumanAccount) { a.OwnerUserID, a.PendingOwnerUserID = "alice", "bob" },
			want:   said(func(u *identitypb.User) { u.OwnerUserId, u.PendingOwnerUserId = "alice", "bob" }),
		},
		"two networks, in their order": {
			change:   func(a *store.NonHumanAccount) { a.OwnerUserID = "alice" },
			networks: []string{"198.51.100.0/24", "192.0.2.0/24"},
			want: said(func(u *identitypb.User) {
				u.OwnerUserId, u.AllowedNetworks = "alice", []string{"198.51.100.0/24", "192.0.2.0/24"}
			}),
		},
		"used, and its owner is gone": {
			change: func(a *store.NonHumanAccount) {
				a.OwnerUserID, a.LastActiveAtMs, a.UnownedSinceMs = "alice", 2000, 3000
			},
			want: said(func(u *identitypb.User) {
				u.OwnerUserId = "alice"
				u.LastActiveAt, u.UnownedSince = &timestamppb.Timestamp{Seconds: 2}, &timestamppb.Timestamp{Seconds: 3}
			}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			account := active
			c.change(&account)
			callsSame(t, c.want, nonHumanProto(nonhuman.Identity{
				NonHumanAccount: account, EffectiveRole: identity.RoleMember, Networks: c.networks,
			}))
		})
	}
}

// nonHumanCallsKept is a key with something in every field, which no real one has: it stopped and is still used.
func nonHumanCallsKept() identity.NonHumanKey {
	return identity.NonHumanKey{
		ProjectID: "the project", ID: "k2", IdentityID: "reports", Name: "server", Algorithm: "eddsa", PublicKey: []byte("the public key"),
		CreatedBy: "reports", FirstAddedBy: "alice", FirstAddedAtMs: 1000, CreatedAtMs: 2000, ExpiresAtMs: 6000, LastUsedAtMs: 4000,
		RevokedAtMs: 5000, RevocationReason: nonhuman.RevokedCompromised,
	}
}

func TestNonHumanKeyProto(t *testing.T) {
	t.Parallel()
	whole := nonHumanKeyProto(nonHumanCallsKept())
	callsAllArrive(t, nonHumanCallsKept(), func(k identity.NonHumanKey) proto.Message { return nonHumanKeyProto(k) }, "ProjectID")
	callsAllSet(t, whole)
	assert.Equal(t, nonHumanCallsPrint, whole.GetFingerprint())

	working := &identitypb.NonHumanIdentityKey{
		KeyId: "k1", NonHumanIdentityId: "reports", Name: "server", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256,
		PublicKey: []byte("the public key"), Fingerprint: nonHumanCallsPrint, CreatedBy: "alice", FirstAddedBy: "alice",
		CreatedAt: &timestamppb.Timestamp{Seconds: 1}, FirstAddedAt: &timestamppb.Timestamp{Seconds: 1}, ExpiresAt: &timestamppb.Timestamp{Seconds: 9},
	}
	for name, c := range map[string]struct {
		change func(*identity.NonHumanKey)
		want   func(*identitypb.NonHumanIdentityKey)
	}{
		"it works, and nobody used it yet": {func(*identity.NonHumanKey) {}, func(*identitypb.NonHumanIdentityKey) {}},
		"the other algorithm": {
			func(k *identity.NonHumanKey) { k.Algorithm = "eddsa" },
			func(m *identitypb.NonHumanIdentityKey) { m.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519 },
		},
		"rotated: whoever added the first is still named, and since when": {
			func(k *identity.NonHumanKey) { k.CreatedBy, k.CreatedAtMs = "reports", 5000 },
			func(m *identitypb.NonHumanIdentityKey) {
				m.CreatedBy, m.CreatedAt = "reports", &timestamppb.Timestamp{Seconds: 5}
			},
		},
		"it ran out": {
			func(k *identity.NonHumanKey) { k.RevokedAtMs, k.RevocationReason = 9000, nonhuman.KeyExpired },
			func(m *identitypb.NonHumanIdentityKey) {
				m.RevokedAt = &timestamppb.Timestamp{Seconds: 9}
				m.RevocationReason = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED
			},
		},
		"used": {
			func(k *identity.NonHumanKey) { k.LastUsedAtMs = 7000 },
			func(m *identitypb.NonHumanIdentityKey) { m.LastUsedAt = &timestamppb.Timestamp{Seconds: 7} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, want := identity.NonHumanKey{
				ProjectID: "the project", ID: "k1", IdentityID: "reports", Name: "server", Algorithm: "es256", PublicKey: []byte("the public key"),
				CreatedBy: "alice", FirstAddedBy: "alice", FirstAddedAtMs: 1000, CreatedAtMs: 1000, ExpiresAtMs: 9000,
			}, proto.CloneOf(working)
			c.change(&key)
			c.want(want)
			callsSame(t, want, nonHumanKeyProto(key))
		})
	}
}

func TestKeyReasonProto(t *testing.T) {
	t.Parallel()
	said := map[identitypb.NonHumanIdentityKeyRevocationReason]string{
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED: "",
	}
	for reason, want := range map[string]identitypb.NonHumanIdentityKeyRevocationReason{
		nonhuman.RevokedByHand:      identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED,
		nonhuman.RevokedCompromised: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
		nonhuman.KeyExpired:         identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
		nonhuman.RevokedOwner:       identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED,
		nonhuman.RevokedLeft:        identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT,
	} {
		assert.Equal(t, want, keyReasonProto(reason), reason)
		said[want] = reason
	}
	assert.Len(t, said, len(identitypb.NonHumanIdentityKeyRevocationReason_name), "a reason of the contract is never said")
	assert.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED,
		keyReasonProto(""), "a key that works")
}

func TestNonHumanSessionProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.NonHumanSession]()
	// The answer is about the one identity that was asked for.
	callsAllArrive(t, filled, func(s store.NonHumanSession) proto.Message { return nonHumanSessionProto(s) }, "ProjectID", "IdentityID")
	callsAllSet(t, nonHumanSessionProto(filled))

	for name, c := range map[string]struct {
		change func(*store.NonHumanSession)
		want   *identitypb.NonHumanIdentitySession
	}{
		"in no company, without limits": {
			func(*store.NonHumanSession) {},
			&identitypb.NonHumanIdentitySession{},
		},
		"in a company": {
			func(s *store.NonHumanSession) { s.TenantID = "acme" },
			&identitypb.NonHumanIdentitySession{TenantId: "acme"},
		},
		"it may go unused for as long as it lasts": {
			func(s *store.NonHumanSession) { s.ExpiresAtMs = 90_000 },
			&identitypb.NonHumanIdentitySession{ExpiresAt: &timestamppb.Timestamp{Seconds: 90}},
		},
		"it has no end while it is used": {
			func(s *store.NonHumanSession) { s.IdleTimeoutMs = 30_000 },
			&identitypb.NonHumanIdentitySession{IdleExpiresAt: &timestamppb.Timestamp{Seconds: 32}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			session := store.NonHumanSession{
				ProjectID: "the project", SID: "s1", IdentityID: "reports", KeyID: "k1", IPAddress: "192.0.2.7", UserAgent: "reports/2.1",
				CreatedAtMs: 1000, RenewedAtMs: 2000,
			}
			c.change(&session)
			c.want.SessionId, c.want.KeyId, c.want.IpAddress, c.want.UserAgent = "s1", "k1", "192.0.2.7", "reports/2.1"
			c.want.CreatedAt, c.want.RenewedAt = &timestamppb.Timestamp{Seconds: 1}, &timestamppb.Timestamp{Seconds: 2}
			callsSame(t, c.want, nonHumanSessionProto(session))
		})
	}
}

func TestIdleEndMs(t *testing.T) {
	t.Parallel()
	assert.Zero(t, idleEndMs(store.NonHumanSession{RenewedAtMs: 2000}), "no limit")
	assert.Equal(t, int64(2500), idleEndMs(store.NonHumanSession{CreatedAtMs: 1000, RenewedAtMs: 2000, IdleTimeoutMs: 500}),
		"it counts from the last renewal")
}

func TestNonHumanTokenProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[nonhuman.Token]()
	callsAllArrive(t, filled, func(token nonhuman.Token) proto.Message { return nonHumanTokenProto(token) })
	callsAllSet(t, nonHumanTokenProto(filled))

	callsSame(t, &identitypb.NonHumanIdentitySessionToken{
		AccessToken: "the token", ExpiresIn: 300, TokenType: "Bearer", SessionId: "s1",
		IdleExpiresAt: &timestamppb.Timestamp{Seconds: 32}, SessionExpiresAt: &timestamppb.Timestamp{Seconds: 90},
	}, nonHumanTokenProto(nonhuman.Token{
		AccessToken: "the token", LastsSeconds: 300,
		Session: store.NonHumanSession{SID: "s1", RenewedAtMs: 2000, IdleTimeoutMs: 30_000, ExpiresAtMs: 90_000},
	}))
	callsSame(t, &identitypb.NonHumanIdentitySessionToken{
		AccessToken: "the token", ExpiresIn: 300, TokenType: "Bearer", SessionId: "s1",
	}, nonHumanTokenProto(nonhuman.Token{
		AccessToken: "the token", LastsSeconds: 300, Session: store.NonHumanSession{SID: "s1", RenewedAtMs: 2000},
	}))
}

func TestNonHumanListsProto(t *testing.T) {
	t.Parallel()
	t.Run("identities", func(t *testing.T) {
		t.Parallel()
		first, second := nonHumanCallsRead(), nonHumanCallsRead()
		second.ID = "backup"
		both := nonHumansProto([]nonhuman.Identity{second, first})
		require.Len(t, both, 2)
		callsSame(t, nonHumanProto(second), both[0])
		callsSame(t, nonHumanProto(first), both[1])
		assert.Empty(t, nonHumansProto(nil))
	})
	t.Run("keys", func(t *testing.T) {
		t.Parallel()
		first, second := nonHumanCallsKept(), nonHumanCallsKept()
		second.ID = "k3"
		both := nonHumanKeysProto([]identity.NonHumanKey{second, first})
		require.Len(t, both, 2)
		callsSame(t, nonHumanKeyProto(second), both[0])
		callsSame(t, nonHumanKeyProto(first), both[1])
		assert.Empty(t, nonHumanKeysProto(nil))
	})
	t.Run("sessions", func(t *testing.T) {
		t.Parallel()
		first, second := callsFilled[store.NonHumanSession](), callsFilled[store.NonHumanSession]()
		second.SID = "s2"
		both := nonHumanSessionsProto([]store.NonHumanSession{second, first})
		require.Len(t, both, 2)
		callsSame(t, nonHumanSessionProto(second), both[0])
		callsSame(t, nonHumanSessionProto(first), both[1])
		assert.Empty(t, nonHumanSessionsProto(nil))
	})
}

func TestNewNonHumanOf(t *testing.T) {
	t.Parallel()
	filled := &identitypb.CreateNonHumanIdentityRequest{}
	tenantCallsFill(filled)
	tenantCallsAllRead(t, filled, func(m *identitypb.CreateNonHumanIdentityRequest) (any, error) { return newNonHumanOf(m), nil })
	tenantCallsNoneEmpty(t, newNonHumanOf(filled))
	assert.Equal(t, nonhuman.NewIdentity{
		Name: "name", AvatarURL: "avatar_url", OwnerUserID: "owner_user_id", TenantID: "tenant_id", RequestID: "client_request_id",
	}, newNonHumanOf(filled))

	// A console's or an operator's request that has no request in it.
	assert.Equal(t, nonhuman.NewIdentity{}, newNonHumanOf(nil))
}

func TestNewNonHumanKeyOf(t *testing.T) {
	t.Parallel()
	ends := time.Date(2030, time.January, 2, 3, 4, 5, 6_000_000, time.UTC)
	filled := &identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: "reports", Name: "server", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519,
		PublicKey: []byte("the public key"), ExpiresAt: timestamppb.New(ends),
	}
	callsAllSet(t, filled)
	tenantCallsAllRead(t, filled, func(m *identitypb.AddNonHumanIdentityKeyRequest) (any, error) { return newNonHumanKeyOf(m), nil })
	tenantCallsNoneEmpty(t, newNonHumanKeyOf(filled))

	whole := nonhuman.NewKey{
		IdentityID: "reports", Name: "server", Algorithm: "eddsa", PublicKey: []byte("the public key"), ExpiresAtMs: ends.UnixMilli(),
	}
	for name, c := range map[string]struct {
		change func(*identitypb.AddNonHumanIdentityKeyRequest)
		want   func(*nonhuman.NewKey)
	}{
		"every field": {func(*identitypb.AddNonHumanIdentityKeyRequest) {}, func(*nonhuman.NewKey) {}},
		"no end asked for": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) { m.ExpiresAt = nil },
			func(k *nonhuman.NewKey) { k.ExpiresAtMs = 0 },
		},
		"an end in 1969 is not no end": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) {
				m.ExpiresAt = timestamppb.New(time.Date(1969, time.July, 20, 20, 17, 0, 0, time.UTC))
			},
			func(k *nonhuman.NewKey) { k.ExpiresAtMs = 1 },
		},
		"nor is the first moment of 1970": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) { m.ExpiresAt = &timestamppb.Timestamp{} },
			func(k *nonhuman.NewKey) { k.ExpiresAtMs = 1 },
		},
		"the other algorithm": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) {
				m.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
			},
			func(k *nonhuman.NewKey) { k.Algorithm = "es256" },
		},
		"no algorithm": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) {
				m.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED
			},
			func(k *nonhuman.NewKey) { k.Algorithm = "" },
		},
		"an algorithm nobody knows": {
			func(m *identitypb.AddNonHumanIdentityKeyRequest) { m.Algorithm = tenantCallsUnknown },
			func(k *nonhuman.NewKey) { k.Algorithm = "" },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked, want := proto.CloneOf(filled), whole
			c.change(asked)
			c.want(&want)
			assert.Equal(t, want, newNonHumanKeyOf(asked))
		})
	}
	assert.Equal(t, nonhuman.NewKey{}, newNonHumanKeyOf(nil))
}

func TestNonHumanScopeOf(t *testing.T) {
	t.Parallel()
	project := &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}}
	owner := &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: "alice"}}
	company := &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: "acme"}}
	// both is the bytes of one request after those of another, as a client sends them that sets two of the three.
	both := func(first, second *identitypb.SuspendNonHumanIdentitiesRequest) *identitypb.SuspendNonHumanIdentitiesRequest {
		sent, err := proto.Marshal(first)
		require.NoError(t, err)
		more, err := proto.Marshal(second)
		require.NoError(t, err)
		m := &identitypb.SuspendNonHumanIdentitiesRequest{}
		require.NoError(t, proto.Unmarshal(append(sent, more...), m))
		return m
	}
	for name, c := range map[string]struct {
		m    *identitypb.SuspendNonHumanIdentitiesRequest
		want nonhuman.Scope
	}{
		"the whole project": {project, nonhuman.Scope{Project: true}},
		"one person's":      {owner, nonhuman.Scope{OwnerUserID: "alice"}},
		"a company's":       {company, nonhuman.Scope{TenantID: "acme"}},
		"nobody's":          {&identitypb.SuspendNonHumanIdentitiesRequest{Reason: "a drill"}, nonhuman.Scope{}},
		"a project that is not meant": {
			&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{}}, nonhuman.Scope{},
		},
		// The contract has room for one of the three, so of two only the last arrives and never both.
		"two at once":          {both(project, owner), nonhuman.Scope{OwnerUserID: "alice"}},
		"the other way round":  {both(owner, project), nonhuman.Scope{Project: true}},
		"no request to it all": {nil, nonhuman.Scope{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, nonHumanScopeOf(c.m))
		})
	}
	ways := (&identitypb.SuspendNonHumanIdentitiesRequest{}).ProtoReflect().Descriptor().Oneofs()
	require.Equal(t, 1, ways.Len())
	assert.Equal(t, 3, ways.Get(0).Fields().Len(), "another way to say whom is not read")
}

func TestKeyReasonOf(t *testing.T) {
	t.Parallel()
	for reason, want := range map[identitypb.NonHumanIdentityKeyRevocationReason]string{
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED: nonhuman.RevokedByHand,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED:     nonhuman.RevokedByHand,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED: nonhuman.RevokedCompromised,
	} {
		t.Run(reason.String(), func(t *testing.T) {
			t.Parallel()
			got, err := keyReasonOf(reason)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
	for _, reason := range []identitypb.NonHumanIdentityKeyRevocationReason{
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED,
		identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT,
		tenantCallsUnknown,
	} {
		t.Run(reason.String(), func(t *testing.T) {
			t.Parallel()
			got, err := keyReasonOf(reason)
			refused := tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
			assert.Equal(t, "reason must be revoked or compromised", refused.Say)
			assert.Empty(t, got)
		})
	}
}

func TestNonHumanAnswersSayNothingSecret(t *testing.T) {
	t.Parallel()
	// Who suspended an identity is for those above it alone.
	i := nonHumanCallsRead()
	higher := nonHumanProto(i)
	i.SuspendedAuthority = int16(identity.NonHumanIdentityAuthorityOwner)
	assert.Equal(t, prototext.Format(higher), prototext.Format(nonHumanProto(i)))
}
