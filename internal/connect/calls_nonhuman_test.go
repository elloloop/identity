package connect

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	nonHumanCallsPicture     = "https://example.com/reports.png"
	nonHumanCallsRevoked     = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED
	nonHumanCallsCompromised = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED
	nonHumanCallsExpired     = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED
	nonHumanCallsNewOwner    = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED
	nonHumanCallsLeft        = identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT
)

func TestCreateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("every field of the request arrives", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		by := nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin, nonHumanCallsInside(acme))
		nonHumanCallsEachCounts(t, func(asked *identitypb.CreateNonHumanIdentityRequest) string {
			return b.makes(ctx, t, alice, asked, func(asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error) {
				a, err := nonHumanCallsAsk(by, b.CreateNonHumanIdentity, asked)
				return a.GetNonHumanIdentity(), err
			})
		}, &identitypb.CreateNonHumanIdentityRequest{
			Name: "Reports", AvatarUrl: nonHumanCallsPicture, OwnerUserId: bob, ClientRequestId: "one of its own each time",
		}, &identitypb.CreateNonHumanIdentityRequest{
			Name: "Payroll", AvatarUrl: nonHumanCallsPicture, TenantId: acme, ClientRequestId: "one of its own each time",
		})
	})
	t.Run("the same request again answers the same identity", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		asked := &identitypb.CreateNonHumanIdentityRequest{Name: "Reports", ClientRequestId: "once"}
		first, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CreateNonHumanIdentity, asked)
		require.NoError(t, err)
		again, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CreateNonHumanIdentity, asked)
		require.NoError(t, err)
		assert.Equal(t, first.GetNonHumanIdentity().GetId(), again.GetNonHumanIdentity().GetId())
	})
	t.Run("a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), b.CreateNonHumanIdentity,
			&identitypb.CreateNonHumanIdentityRequest{Name: "Payroll", TenantId: acme})
		require.NoError(t, err)
		made := a.GetNonHumanIdentity()
		assert.Equal(t, acme, made.GetOwnerTenantId())
		assert.Empty(t, made.GetOwnerUserId(), "nobody owns it")
		assert.Equal(t, identitypb.UserKind_USER_KIND_NON_HUMAN, made.GetKind())
		place := b.placeOf(ctx, t, acme, made.GetId())
		require.NotNil(t, place)
		assert.Equal(t, identity.RoleMember, place.Role)
	})
	t.Run("a limit is RESOURCE_EXHAUSTED with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, _ := b.aHumans(ctx, t)
		b.policies.change(ctx, func(p *nonhuman.Policy) { p.MaxPerOwner = 1 })
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CreateNonHumanIdentity, &identitypb.CreateNonHumanIdentityRequest{Name: "One more"})
		tenantCallsRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
	})
}

// makes asks for a new identity, and says what the tables have of it, or why there is none. maker is whose the receipt
// of the request is.
func (b *nonHumanCallsBench) makes(
	ctx context.Context, t *testing.T, maker string, asked *identitypb.CreateNonHumanIdentityRequest,
	create func(asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error),
) string {
	t.Helper()
	asked = proto.CloneOf(asked)
	if asked.GetClientRequestId() != "" {
		asked.ClientRequestId = identity.NewID() // The same again would answer with what it made before.
	}
	made, err := create(asked)
	if err != nil {
		return nonHumanCallsWhy(t, err)
	}
	row := b.row(ctx, t, made.GetId())
	require.NotNil(t, row)
	assert.Equal(t, asked.GetName(), row.Name)
	assert.Equal(t, asked.GetAvatarUrl(), row.AvatarURL)
	assert.Equal(t, asked.GetTenantId(), row.OwnerTenantID)
	if asked.GetOwnerUserId() != "" {
		assert.Equal(t, asked.GetOwnerUserId(), row.OwnerUserID)
	}
	receipt, err := store.NewNonHumanReceipts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, maker, asked.GetClientRequestId())
	require.NoError(t, err)
	comes := []string{row.Name, row.AvatarURL, row.OwnerUserID, row.OwnerTenantID}
	if receipt != nil {
		comes = append(comes, "and a receipt")
	}
	return strings.Join(comes, "\n")
}

func TestUpdateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("both fields arrive", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.UpdateNonHumanIdentity, &identitypb.UpdateNonHumanIdentityRequest{
			NonHumanIdentityId: reports, Name: "Monthly reports", AvatarUrl: nonHumanCallsPicture,
		})
		require.NoError(t, err)
		assert.Equal(t, reports, a.GetNonHumanIdentity().GetId())
		assert.Equal(t, "Monthly reports", a.GetNonHumanIdentity().GetName())
		assert.Equal(t, nonHumanCallsPicture, a.GetNonHumanIdentity().GetAvatarUrl())
		row := b.row(ctx, t, reports)
		assert.Equal(t, "Monthly reports", row.Name)
		assert.Equal(t, nonHumanCallsPicture, row.AvatarURL)
	})
	t.Run("a bad picture is INVALID_ARGUMENT", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.UpdateNonHumanIdentity, &identitypb.UpdateNonHumanIdentityRequest{
			NonHumanIdentityId: reports, Name: "Monthly reports", AvatarUrl: "http://example.com/reports.png",
		})
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		assert.Equal(t, "Reports", b.row(ctx, t, reports).Name, "nothing is changed")
	})
}

func TestDeactivateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	other := b.existing(ctx, t, alice, "Invoices")
	b.session(ctx, t, b.key(ctx, t, reports, alice), "", 0)
	asked := &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: reports, Reason: "the month is over"}

	first, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.DeactivateNonHumanIdentity, asked)
	require.NoError(t, err)
	assert.Equal(t, identity.NonHumanIdentityAuthorityOwner, b.held(ctx, t, reports))
	assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, other), "only the one named")
	assert.Zero(t, b.open(ctx, t, reports))
	assert.Equal(t, "the month is over", nonHumanCallsDetail(t, b.line(ctx, t, audit.EventNonHumanIdentityDeactivated), "reason"))

	again, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.DeactivateNonHumanIdentity, asked)
	require.NoError(t, err)
	callsSame(t, first, again)
	assert.Equal(t, identity.NonHumanIdentityAuthorityOwner, b.held(ctx, t, reports))
}

func TestReactivateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("opened", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		b.suspended(ctx, t, reports, identity.NonHumanIdentityAuthorityOwner)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ReactivateNonHumanIdentity,
			&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, reports))
	})
	t.Run("suspended by somebody above is refused with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		b.suspended(ctx, t, reports, identity.NonHumanIdentityAuthorityProjectAdmin)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ReactivateNonHumanIdentity,
			&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: reports})
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
		assert.Equal(t, identity.NonHumanIdentityAuthorityProjectAdmin, b.held(ctx, t, reports))
	})
}

func TestDeleteNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	asked := &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: reports}

	_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.DeleteNonHumanIdentity, asked)
	require.NoError(t, err)
	assert.Nil(t, b.row(ctx, t, reports))

	_, err = nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.DeleteNonHumanIdentity, asked)
	tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
}

func TestTransferNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("the answer names the pending owner", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.TransferNonHumanIdentity,
			&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: reports, NewOwnerUserId: bob})
		require.NoError(t, err)
		assert.Equal(t, bob, a.GetNonHumanIdentity().GetPendingOwnerUserId())
		assert.Equal(t, alice, a.GetNonHumanIdentity().GetOwnerUserId(), "it stays alice's until bob accepts")
		assert.Equal(t, bob, b.row(ctx, t, reports).PendingOwnerUserID)
	})
	t.Run("a company's own is FAILED_PRECONDITION", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme, payroll := b.aCompanys(ctx, t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), b.TransferNonHumanIdentity,
			&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: payroll, NewOwnerUserId: bob})
		nonHumanCallsCompanysOwn(t, err)
	})
}

func TestAddNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	// adds asks for a key of an identity as somebody.
	adds := func(by context.Context, asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(by, b.AddNonHumanIdentityKey, asked)
		return a.GetKey(), err
	}
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		b.addsEach(ctx, t, alice, func(asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
			return adds(nonHumanCallsBy(ctx, alice), asked)
		})
	})
	t.Run("who added it", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		key, err := adds(nonHumanCallsBy(ctx, alice), nonHumanCallsNewKey(t, reports))
		require.NoError(t, err)
		assert.Equal(t, alice, key.GetCreatedBy())
		assert.Equal(t, alice, key.GetFirstAddedBy())
		assert.Equal(t, key.GetKeyId(), b.keys(ctx, t, reports)[0].ID)
		assert.Empty(t, b.teller.of(ctx), "nobody is told of what they did themselves")
	})
	t.Run("no expires_at is the longest the project lets one last", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		key, err := adds(nonHumanCallsBy(ctx, alice), nonHumanCallsNewKey(t, reports))
		require.NoError(t, err)
		assert.Equal(t, 365*24*time.Hour, key.GetExpiresAt().AsTime().Sub(key.GetCreatedAt().AsTime()))
	})
	t.Run("an algorithm nobody knows", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		for _, algorithm := range []identitypb.KeyAlgorithm{identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED, tenantCallsUnknown} {
			asked := nonHumanCallsNewKey(t, reports)
			asked.Algorithm = algorithm
			_, err := adds(nonHumanCallsBy(ctx, alice), asked)
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NewKeyInvalid)
		}
		assert.Empty(t, b.keys(ctx, t, reports))
	})
	t.Run("no recent sign-in is refused with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, err := adds(nonHumanCallsBy(ctx, alice, nonHumanCallsEarlier), nonHumanCallsNewKey(t, reports))
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanEnrolAgain)
	})
	t.Run("a sign-in of one step is refused with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, err := adds(nonHumanCallsBy(ctx, alice, nonHumanCallsOneStep), nonHumanCallsNewKey(t, reports))
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanEnrolTwoSteps)
	})
}

// nonHumanCallsEarlier is a caller who signed in two hours ago.
func nonHumanCallsEarlier(c *identity.Caller) { c.Claims.AuthTime -= 2 * nonHumanCallsHour / 1000 }

// nonHumanCallsOneStep is a caller who signed in with their password alone.
func nonHumanCallsOneStep(c *identity.Caller) { c.Claims.AMR = []string{"pwd"} }

// nonHumanCallsNewKey asks for a key of an identity as an app does that says nothing of its end.
func nonHumanCallsNewKey(t *testing.T, identityID string) *identitypb.AddNonHumanIdentityKeyRequest {
	t.Helper()
	public, _ := nonHumanCallsPair(t)
	return &identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identityID, Name: "runtime", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: public,
	}
}

// addsEach checks that each field of a request for a key changes the key that is answered. Every request is for an
// identity of ownerID that has none, and for a public key nobody has.
func (b *nonHumanCallsBench) addsEach(
	ctx context.Context, t *testing.T, ownerID string,
	add func(asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error),
) {
	t.Helper()
	whole := nonHumanCallsNewKey(t, "an identity of its own each time")
	whole.ExpiresAt = timestamppb.New(time.UnixMilli(time.Now().UnixMilli() + 48*nonHumanCallsHour))
	nonHumanCallsEachCounts(t, func(asked *identitypb.AddNonHumanIdentityKeyRequest) string {
		asked = proto.CloneOf(asked)
		if asked.GetNonHumanIdentityId() != "" {
			asked.NonHumanIdentityId = b.existing(ctx, t, ownerID, "Reports")
		}
		if asked.GetPublicKey() != nil {
			asked.PublicKey, _ = nonHumanCallsPair(t)
		}
		key, err := add(asked)
		if err != nil {
			return nonHumanCallsWhy(t, err)
		}
		assert.Equal(t, asked.GetNonHumanIdentityId(), key.GetNonHumanIdentityId())
		assert.Equal(t, asked.GetPublicKey(), key.GetPublicKey())
		assert.Equal(t, asked.GetAlgorithm(), key.GetAlgorithm())
		assert.Equal(t, asked.GetName(), key.GetName())
		if asked.GetExpiresAt() != nil {
			callsSame(t, asked.GetExpiresAt(), key.GetExpiresAt())
		}
		return key.GetName() + " " + key.GetAlgorithm().String() + " " + key.GetExpiresAt().AsTime().String()
	}, whole)
}

func TestListNonHumanIdentityKeysCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ListNonHumanIdentityKeys,
			&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		assert.Empty(t, a.GetKeys())
	})
	t.Run("two, one of them stopped, with who added each first", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		older := b.key(ctx, t, reports, reports, func(k *identity.NonHumanKey) {
			k.FirstAddedBy, k.CreatedAtMs, k.FirstAddedAtMs = bob, k.CreatedAtMs-nonHumanCallsHour, k.CreatedAtMs-2*nonHumanCallsHour
		})
		newer := b.key(ctx, t, reports, alice)
		b.stops(ctx, t, older, nonhuman.RevokedCompromised)

		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ListNonHumanIdentityKeys,
			&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		keys := a.GetKeys()
		require.Len(t, keys, 2)
		assert.Equal(t, []string{newer.id, older.id}, []string{keys[0].GetKeyId(), keys[1].GetKeyId()}, "the newest first")
		assert.Nil(t, keys[0].GetRevokedAt())
		assert.Equal(t, alice, keys[0].GetFirstAddedBy())
		assert.NotNil(t, keys[1].GetRevokedAt())
		assert.Equal(t, nonHumanCallsCompromised, keys[1].GetRevocationReason())
		assert.Equal(t, bob, keys[1].GetFirstAddedBy(), "and not the identity, which rotated it")
	})
}

func TestRevokeNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	for name, c := range map[string]struct {
		asked, said identitypb.NonHumanIdentityKeyRevocationReason
	}{
		"no reason is revoked": {said: nonHumanCallsRevoked},
		"revoked":              {asked: nonHumanCallsRevoked, said: nonHumanCallsRevoked},
		"compromised":          {asked: nonHumanCallsCompromised, said: nonHumanCallsCompromised},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice, reports := b.aHumans(ctx, t)
			k, stays := b.key(ctx, t, reports, alice), b.key(ctx, t, reports, alice)
			b.session(ctx, t, k, "", 0)
			b.session(ctx, t, stays, "", 0)
			a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.RevokeNonHumanIdentityKey,
				&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: reports, KeyId: k.id, Reason: c.asked})
			require.NoError(t, err)
			assert.Equal(t, k.id, a.GetKey().GetKeyId())
			assert.Equal(t, c.said, a.GetKey().GetRevocationReason())
			assert.NotNil(t, a.GetKey().GetRevokedAt())
			assert.Equal(t, 1, b.open(ctx, t, reports), "the session on the other key goes on")
		})
	}
	t.Run("a reason no caller may give is INVALID_ARGUMENT and nothing is asked of the Service", func(t *testing.T) {
		t.Parallel()
		for _, reason := range []identitypb.NonHumanIdentityKeyRevocationReason{
			nonHumanCallsExpired, nonHumanCallsNewOwner, nonHumanCallsLeft, tenantCallsUnknown,
		} {
			_, err := nonHumanCallsAsk(t.Context(), nonHumanCalls{}.RevokeNonHumanIdentityKey, &identitypb.RevokeNonHumanIdentityKeyRequest{Reason: reason})
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}
	})
}

func TestListNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ListNonHumanIdentitySessions,
			&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		assert.Empty(t, a.GetSessions())
	})
	t.Run("two, one in a company, and no token in the answer", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme, k := b.company(ctx, t, "acme"), b.key(ctx, t, reports, alice)
		b.place(ctx, t, acme, reports, identity.RoleMember)
		inside := b.session(ctx, t, k, acme, nonHumanCallsHour/2)
		signedIn, err := nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.SignInNonHumanIdentity,
			&identitypb.SignInNonHumanIdentityRequest{Assertion: k.signs(ctx, t)})
		require.NoError(t, err)

		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.ListNonHumanIdentitySessions,
			&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		open := a.GetSessions()
		require.Len(t, open, 2)
		assert.Equal(t, []string{signedIn.GetToken().GetSessionId(), inside}, []string{open[0].GetSessionId(), open[1].GetSessionId()}, "the newest first")
		assert.Empty(t, open[0].GetTenantId())
		assert.Equal(t, acme, open[1].GetTenantId())
		for _, one := range open {
			assert.Equal(t, k.id, one.GetKeyId())
			assert.Equal(t, nonHumanCallsNetwork, one.GetIpAddress())
			assert.Equal(t, nonHumanCallsUserAgent, one.GetUserAgent())
		}
		assert.NotContains(t, prototext.Format(a), signedIn.GetToken().GetAccessToken())
	})
}

func TestRevokeNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	revokes := func(ctx context.Context, t *testing.T, userID, id, sid string) int32 {
		t.Helper()
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, userID), b.RevokeNonHumanIdentitySessions,
			&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id, SessionId: sid})
		require.NoError(t, err)
		return a.GetRevoked()
	}
	t.Run("one", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports, sids := b.signedIn(ctx, t, 3)
		assert.EqualValues(t, 1, revokes(ctx, t, alice, reports, sids[1]))
		assert.Equal(t, 2, b.open(ctx, t, reports))
	})
	t.Run("all of three", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports, _ := b.signedIn(ctx, t, 3)
		assert.EqualValues(t, 3, revokes(ctx, t, alice, reports, ""))
		assert.Zero(t, b.open(ctx, t, reports))
	})
	t.Run("one of another identity is 0", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports, _ := b.signedIn(ctx, t, 1)
		invoices := b.existing(ctx, t, alice, "Invoices")
		anothers := b.session(ctx, t, b.key(ctx, t, invoices, alice), "", 0)
		assert.Zero(t, revokes(ctx, t, alice, reports, anothers))
		assert.Equal(t, 1, b.open(ctx, t, invoices))
		assert.Equal(t, 1, b.open(ctx, t, reports))
	})
}

// signedIn adds alice with an identity that has n sessions open on one key, and returns their ids.
func (b *nonHumanCallsBench) signedIn(ctx context.Context, t *testing.T, n int) (alice, reports string, sids []string) {
	t.Helper()
	alice, reports = b.aHumans(ctx, t)
	k := b.key(ctx, t, reports, alice)
	for range n {
		sids = append(sids, b.session(ctx, t, k, "", 0))
	}
	return alice, reports, sids
}

func TestSetNonHumanIdentityRoleCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	sets := func(ctx context.Context, userID, id, role string) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, userID, nonHumanCallsAdmin), b.SetNonHumanIdentityRole,
			&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: id, Role: role})
		return a.GetNonHumanIdentity(), err
	}
	t.Run("admin, with the role it acts with in the answer", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		changed, err := sets(ctx, alice, reports, identity.RoleAdmin)
		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, changed.GetRole())
		assert.Equal(t, identity.RoleAdmin, changed.GetEffectiveRole())
		assert.Equal(t, identity.RoleAdmin, b.row(ctx, t, reports).Role)
	})
	t.Run("a role nobody knows", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		for _, role := range []string{"", "Admin", identity.RoleOwner} {
			_, err := sets(ctx, alice, reports, role)
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}
		assert.Equal(t, identity.RoleMember, b.row(ctx, t, reports).Role)
	})
	t.Run("the setting is off", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		b.policies.change(ctx, nonHumanCallsNoAdminRole)
		_, err := sets(ctx, alice, reports, identity.RoleAdmin)
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.AdminRolesOff)
	})
}

func TestSetNonHumanIdentityAllowedNetworksCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	sets := func(networks ...string) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.SetNonHumanIdentityAllowedNetworks,
			&identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: reports, AllowedNetworks: networks})
		return a.GetNonHumanIdentity(), err
	}

	two, err := sets("192.0.2.0/24", "2001:db8::/32")
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32"}, two.GetAllowedNetworks())
	assert.JSONEq(t, `["192.0.2.0/24", "2001:db8::/32"]`, string(b.row(ctx, t, reports).AllowedNetworks))

	_, err = sets("192.0.2.0/24", "the office")
	refused := tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanNetworksInvalid)
	assert.Contains(t, refused.Say, `"the office"`, "it is told which")
	assert.JSONEq(t, `["192.0.2.0/24", "2001:db8::/32"]`, string(b.row(ctx, t, reports).AllowedNetworks), "and nothing is changed")

	none, err := sets()
	require.NoError(t, err)
	assert.Empty(t, none.GetAllowedNetworks())
	assert.JSONEq(t, `[]`, string(b.row(ctx, t, reports).AllowedNetworks), "none lifts the limit")
}

func TestSuspendNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("the whole project", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, payroll := b.aCompanys(ctx, t)
		asked := &identitypb.SuspendNonHumanIdentitiesRequest{
			Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}, Reason: "a key was found in the open",
		}
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin), b.SuspendNonHumanIdentities, asked)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{reports, payroll}, a.GetNonHumanIdentityIds())
		assert.Equal(t, identity.NonHumanIdentityAuthorityProjectAdmin, b.held(ctx, t, reports))
		assert.Equal(t, identity.NonHumanIdentityAuthorityProjectAdmin, b.held(ctx, t, payroll))
		assert.Equal(t, asked.GetReason(), nonHumanCallsDetail(t, b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch), "reason"))

		again, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin), b.SuspendNonHumanIdentities, asked)
		require.NoError(t, err)
		assert.Empty(t, again.GetNonHumanIdentityIds(), "none is left to suspend")
	})
	t.Run("one person's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bobs := b.existing(ctx, t, b.person(ctx, t, "bob"), "Invoices")
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.SuspendNonHumanIdentities,
			&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: alice}})
		require.NoError(t, err)
		assert.Equal(t, []string{reports}, a.GetNonHumanIdentityIds())
		assert.Equal(t, identity.NonHumanIdentityAuthorityOwner, b.held(ctx, t, reports))
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, bobs))
	})
	t.Run("a company's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme, payroll := b.aCompanys(ctx, t)
		b.place(ctx, t, acme, reports, identity.RoleMember)
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), b.SuspendNonHumanIdentities,
			&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme}})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{reports, payroll}, a.GetNonHumanIdentityIds())
		b.stoppedIn(ctx, t, acme, reports, payroll)
	})
	t.Run("no scope is INVALID_ARGUMENT", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		for _, asked := range []*identitypb.SuspendNonHumanIdentitiesRequest{
			{},
			{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{}},
			{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{}},
			{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{}},
		} {
			_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin), b.SuspendNonHumanIdentities, asked)
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, reports))
	})
	t.Run("of two scopes at once only the last arrives", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bobs := b.existing(ctx, t, b.person(ctx, t, "bob"), "Invoices")
		var sent []byte
		for _, scope := range []*identitypb.SuspendNonHumanIdentitiesRequest{
			{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}},
			{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: alice}},
		} {
			more, err := proto.Marshal(scope)
			require.NoError(t, err)
			sent = append(sent, more...)
		}
		asked := &identitypb.SuspendNonHumanIdentitiesRequest{}
		require.NoError(t, proto.Unmarshal(sent, asked))
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin), b.SuspendNonHumanIdentities, asked)
		require.NoError(t, err)
		assert.Equal(t, []string{reports}, a.GetNonHumanIdentityIds())
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, bobs))
	})
	t.Run("none left to suspend is an empty list", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.SuspendNonHumanIdentities,
			&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: alice}})
		require.NoError(t, err)
		assert.Empty(t, a.GetNonHumanIdentityIds())
	})
}

// stoppedIn checks that identities work in a company no more, and are active everywhere else.
func (b *nonHumanCallsBench) stoppedIn(ctx context.Context, t *testing.T, tenantID string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		place := b.placeOf(ctx, t, tenantID, id)
		require.NotNil(t, place)
		assert.Equal(t, "suspended", place.Status)
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, id))
	}
}

func TestListNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	lists := func(by context.Context, t *testing.T, asked *identitypb.ListNonHumanIdentitiesRequest) []*identitypb.User {
		t.Helper()
		a, err := nonHumanCallsAsk(by, b.ListNonHumanIdentities, asked)
		require.NoError(t, err)
		return a.GetNonHumanIdentities()
	}
	t.Run("the caller's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		b.existing(ctx, t, b.person(ctx, t, "bob"), "Invoices")
		found := lists(nonHumanCallsBy(ctx, alice), t, &identitypb.ListNonHumanIdentitiesRequest{})
		require.Len(t, found, 1)
		assert.Equal(t, reports, found[0].GetId())
		assert.Equal(t, alice, found[0].GetOwnerUserId())
		assert.Empty(t, found[0].GetOwnerTenantId())
	})
	t.Run("another's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, _ := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		bobs := b.existing(ctx, t, bob, "Invoices")
		found := lists(nonHumanCallsBy(ctx, alice, nonHumanCallsAdmin), t, &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: bob})
		require.Len(t, found, 1)
		assert.Equal(t, bobs, found[0].GetId())
	})
	t.Run("the company's own, each with its company", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme, payroll := b.aCompanys(ctx, t)
		b.place(ctx, t, acme, reports, identity.RoleMember) // It works there, and is still alice's.
		beta := b.company(ctx, t, "beta")
		b.existing(ctx, t, "", "Beta's own", nonHumanCallsOwnOf(beta))
		second := b.existing(ctx, t, "", "Shipping", nonHumanCallsOwnOf(acme), nonHumanCallsLater)
		found := lists(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), t, &identitypb.ListNonHumanIdentitiesRequest{TenantId: acme})
		require.Len(t, found, 2)
		assert.Equal(t, []string{payroll, second}, []string{found[0].GetId(), found[1].GetId()}, "the oldest first")
		for _, one := range found {
			assert.Equal(t, acme, one.GetOwnerTenantId())
			assert.Empty(t, one.GetOwnerUserId())
		}
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		assert.Empty(t, lists(nonHumanCallsBy(ctx, alice), t, &identitypb.ListNonHumanIdentitiesRequest{}))
	})
}

func TestListIncomingNonHumanIdentityTransfersCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	bob := b.person(ctx, t, "bob")
	second := b.existing(ctx, t, alice, "Invoices", nonHumanCallsLater)
	lists := func() []*identitypb.User {
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, bob), b.ListIncomingNonHumanIdentityTransfers,
			&identitypb.ListIncomingNonHumanIdentityTransfersRequest{})
		require.NoError(t, err)
		return a.GetNonHumanIdentities()
	}
	assert.Empty(t, lists(), "none")

	b.offered(ctx, t, reports, bob)
	b.offered(ctx, t, second, bob)
	two := lists()
	require.Len(t, two, 2)
	assert.Equal(t, []string{reports, second}, []string{two[0].GetId(), two[1].GetId()})
	for _, one := range two {
		assert.Equal(t, alice, one.GetOwnerUserId(), "bob sees whose each is")
		assert.Equal(t, bob, one.GetPendingOwnerUserId())
	}
}

func TestAcceptNonHumanIdentityTransferCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	accepts := func(ctx context.Context, userID, id string) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, userID), b.AcceptNonHumanIdentityTransfer,
			&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: id})
		return a.GetNonHumanIdentity(), err
	}
	t.Run("the caller is its owner in the answer", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		b.offered(ctx, t, reports, bob)
		taken, err := accepts(ctx, bob, reports)
		require.NoError(t, err)
		assert.Equal(t, bob, taken.GetOwnerUserId())
		assert.Empty(t, taken.GetPendingOwnerUserId())
		assert.Equal(t, bob, b.row(ctx, t, reports).OwnerUserID)
	})
	t.Run("an offer that was taken back", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		b.offered(ctx, t, reports, bob)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CancelNonHumanIdentityTransfer,
			&identitypb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: reports})
		require.NoError(t, err)
		_, err = accepts(ctx, bob, reports)
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		assert.Equal(t, alice, b.row(ctx, t, reports).OwnerUserID)
	})
	t.Run("at the limit", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		bob := b.person(ctx, t, "bob")
		b.existing(ctx, t, bob, "Invoices")
		b.offered(ctx, t, reports, bob)
		b.policies.change(ctx, func(p *nonhuman.Policy) { p.MaxPerOwner = 1 })
		_, err := accepts(ctx, bob, reports)
		tenantCallsRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
		row := b.row(ctx, t, reports)
		assert.Equal(t, alice, row.OwnerUserID)
		assert.Equal(t, bob, row.PendingOwnerUserID, "the offer still waits")
	})
}

func TestDeclineNonHumanIdentityTransferCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	bob := b.person(ctx, t, "bob")
	asked := &identitypb.DeclineNonHumanIdentityTransferRequest{NonHumanIdentityId: reports}

	_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, bob), b.DeclineNonHumanIdentityTransfer, asked)
	tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)

	b.offered(ctx, t, reports, bob)
	a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, bob), b.DeclineNonHumanIdentityTransfer, asked)
	require.NoError(t, err)
	assert.Empty(t, a.GetNonHumanIdentity().GetPendingOwnerUserId())
	assert.Equal(t, alice, a.GetNonHumanIdentity().GetOwnerUserId())
	assert.Empty(t, b.row(ctx, t, reports).PendingOwnerUserID)
}

func TestCancelNonHumanIdentityTransferCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	b.offered(ctx, t, reports, b.person(ctx, t, "bob"))
	asked := &identitypb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: reports}

	a, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CancelNonHumanIdentityTransfer, asked)
	require.NoError(t, err)
	assert.Empty(t, a.GetNonHumanIdentity().GetPendingOwnerUserId())
	assert.Equal(t, alice, a.GetNonHumanIdentity().GetOwnerUserId())
	before := b.row(ctx, t, reports)
	assert.Empty(t, before.PendingOwnerUserID)

	_, err = nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.CancelNonHumanIdentityTransfer, asked)
	require.NoError(t, err)
	assert.Equal(t, before, b.row(ctx, t, reports), "no offer changes nothing")
}

func TestAddNonHumanIdentityTenantMemberCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("the place, and again the same place", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, nonHumanCallsAnyMember)
		b.place(ctx, t, acme, alice, identity.RoleOwner)
		asked := &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: acme, NonHumanIdentityId: reports}
		first, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), b.AddNonHumanIdentityTenantMember, asked)
		require.NoError(t, err)
		assert.Equal(t, acme, first.GetMembership().GetTenantId())
		assert.Equal(t, reports, first.GetMembership().GetUserId())
		assert.Equal(t, identity.RoleMember, first.GetMembership().GetRole())
		assert.Equal(t, b.placeOf(ctx, t, acme, reports).ID, first.GetMembership().GetId())

		again, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, nonHumanCallsInside(acme)), b.AddNonHumanIdentityTenantMember, asked)
		require.NoError(t, err)
		assert.Equal(t, first.GetMembership().GetId(), again.GetMembership().GetId())
	})
	t.Run("a rule it does not meet is refused with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, `{"may_add": "owners_and_admins"}`)
		b.place(ctx, t, acme, alice, identity.RoleMember)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, func(c *identity.Caller) {
			c.Claims.Tenant, c.Claims.TenantRole = acme, identity.RoleMember
		}), b.AddNonHumanIdentityTenantMember, &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: acme, NonHumanIdentityId: reports})
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantRole)
		assert.Nil(t, b.placeOf(ctx, t, acme, reports))
	})
	t.Run("one the company removed does not come back by a member", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, nonHumanCallsAnyMember)
		b.companies.removes(acme, reports)
		b.place(ctx, t, acme, alice, identity.RoleMember)
		_, err := nonHumanCallsAsk(nonHumanCallsBy(ctx, alice, func(c *identity.Caller) {
			c.Claims.Tenant, c.Claims.TenantRole = acme, identity.RoleMember
		}), b.AddNonHumanIdentityTenantMember, &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: acme, NonHumanIdentityId: reports})
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanRemoved)
		assert.Nil(t, b.placeOf(ctx, t, acme, reports))
	})
}

func TestSignInNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)

	t.Run("the token, its life and both ends of the session", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		k := b.key(ctx, t, reports, alice)
		res, err := b.SignInNonHumanIdentity(nonHumanCallsProgram(ctx),
			connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: k.signs(ctx, t)}))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		token, now := res.Msg.GetToken(), time.Now()
		assert.NotEmpty(t, token.GetSessionId())
		assert.Equal(t, nonHumanCallsTokenOf(token.GetSessionId()), token.GetAccessToken())
		assert.Equal(t, bearerTokenType, token.GetTokenType())
		assert.EqualValues(t, 300, token.GetExpiresIn())
		assert.WithinDuration(t, now.Add(time.Hour), token.GetIdleExpiresAt().AsTime(), time.Minute)
		assert.WithinDuration(t, now.Add(24*time.Hour), token.GetSessionExpiresAt().AsTime(), time.Minute)
		assert.Equal(t, 1, b.open(ctx, t, reports))
	})
	t.Run("one refusal for every assertion that is not good", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		said := map[string]bool{}
		for name, bad := range nonHumanCallsBad() {
			assertion := bad(ctx, t, b)
			_, err := nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.SignInNonHumanIdentity, &identitypb.SignInNonHumanIdentityRequest{Assertion: assertion})
			require.Error(t, err, name)
			answer, _ := edgeAnswer(t, NewEdge(EdgeDeps{Log: b.log}).Answer(nonHumanCallsProgram(ctx), err))
			assert.Equal(t, connect.CodeUnauthenticated, answer.Code(), name)
			said[answer.Error()] = true

			everything := b.said(ctx, t) + answer.Error()
			for piece := range strings.SplitSeq(assertion, ".") {
				if piece != "" {
					assert.NotContains(t, everything, piece, "%s: nothing of the assertion is written down", name)
				}
			}
		}
		assert.Len(t, said, 1, "word for word the same")
	})
}

// nonHumanCallsBad are assertions that open nothing, each with what is wrong with it.
func nonHumanCallsBad() map[string]func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
	// of makes an identity with a key, and signs an assertion that is good but for what change does to it.
	of := func(change ...func(*jwt.NonHumanIdentityAssertion)) func(context.Context, *testing.T, *nonHumanCallsBench) string {
		return func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			return b.someones(ctx, t).signs(ctx, t, change...)
		}
	}
	return map[string]func(context.Context, *testing.T, *nonHumanCallsBench) string{
		"nothing": func(_ context.Context, t *testing.T, _ *nonHumanCallsBench) string {
			t.Helper()
			return ""
		},
		"no assertion": func(_ context.Context, t *testing.T, _ *nonHumanCallsBench) string {
			t.Helper()
			return "this-is-not.an-assertion-of.anybody-here"
		},
		"a key nobody has": of(func(says *jwt.NonHumanIdentityAssertion) { says.KeyID = identity.NewID() }),
		"signed by another": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			k := b.someones(ctx, t)
			_, k.private = nonHumanCallsPair(t)
			return k.signs(ctx, t)
		},
		"over": of(func(says *jwt.NonHumanIdentityAssertion) {
			says.IssuedAt -= 600
			says.ExpiresAt -= 600
		}),
		"to another project": of(func(says *jwt.NonHumanIdentityAssertion) {
			says.Audience = jwt.NonHumanIdentityAudience(nonHumanCallsIssuer, "another-project")
		}),
		"to another server": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			return b.someones(ctx, t).signs(ctx, t, func(says *jwt.NonHumanIdentityAssertion) {
				says.Audience = jwt.NonHumanIdentityAudience("https://id.acme.example", identity.ProjectOf(ctx).ID)
			})
		},
		"used before": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			assertion := b.someones(ctx, t).signs(ctx, t)
			_, err := nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.SignInNonHumanIdentity, &identitypb.SignInNonHumanIdentityRequest{Assertion: assertion})
			require.NoError(t, err)
			return assertion
		},
		"to renew with": of(nonHumanCallsRenewing("the-session-of-somebody")),
		"for a company it is not in": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			return b.someones(ctx, t).signs(ctx, t, nonHumanCallsIn(b.company(ctx, t, "acme")))
		},
		"a revoked key": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			k := b.someones(ctx, t)
			b.stops(ctx, t, k, nonhuman.RevokedByHand)
			return k.signs(ctx, t)
		},
		"a suspended identity": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			k := b.someones(ctx, t)
			b.suspended(ctx, t, k.identityID, identity.NonHumanIdentityAuthorityOwner)
			return k.signs(ctx, t)
		},
		"from another network": func(ctx context.Context, t *testing.T, b *nonHumanCallsBench) string {
			t.Helper()
			k := b.someones(ctx, t)
			require.NoError(t, store.NewNonHumanAccounts(b.db).SetNetworks(ctx, identity.ProjectOf(ctx).ID, k.identityID, []string{"198.51.100.0/24"}))
			return k.signs(ctx, t)
		},
	}
}

// someones adds a person with one identity of their own, and returns a key of it that works.
func (b *nonHumanCallsBench) someones(ctx context.Context, t *testing.T) nonHumanCallsKey {
	t.Helper()
	owner := b.person(ctx, t, identity.NewID())
	return b.key(ctx, t, b.existing(ctx, t, owner, "Reports"), owner)
}

func TestRenewNonHumanIdentitySessionCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	k := b.key(ctx, t, reports, alice)
	sid := b.session(ctx, t, k, "", nonHumanCallsHour/2)

	res, err := b.RenewNonHumanIdentitySession(nonHumanCallsProgram(ctx),
		connect.NewRequest(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: k.signs(ctx, t, nonHumanCallsRenewing(sid))}))
	require.NoError(t, err)
	proofCallsUnstored(t, res)
	token := res.Msg.GetToken()
	assert.Equal(t, sid, token.GetSessionId(), "the same session as before")
	assert.Equal(t, nonHumanCallsTokenOf(sid), token.GetAccessToken())
	assert.EqualValues(t, 300, token.GetExpiresIn())
	assert.WithinDuration(t, time.Now().Add(time.Hour), token.GetIdleExpiresAt().AsTime(), time.Minute, "it may go unused for an hour from now")

	_, err = nonHumanCallsAsk(nonHumanCallsBy(ctx, alice), b.RevokeNonHumanIdentitySessions,
		&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: reports, SessionId: sid})
	require.NoError(t, err)
	_, ended := nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.RenewNonHumanIdentitySession,
		&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: k.signs(ctx, t, nonHumanCallsRenewing(sid))})
	_, bad := nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.RenewNonHumanIdentitySession,
		&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: "this-is-not.an-assertion-of.anybody-here"})
	refused := tenantCallsRefused(t, ended, connect.CodeUnauthenticated, refusal.SessionEnded)
	require.Error(t, bad)
	assert.Equal(t, bad.Error(), refused.Error(), "a session that ended is refused as any other bad assertion is")
}

func TestRotateNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	rotates := func(ctx context.Context, assertion string) (*identitypb.RotateNonHumanIdentityKeyResponse, error) {
		return nonHumanCallsAsk(nonHumanCallsProgram(ctx), b.RotateNonHumanIdentityKey, &identitypb.RotateNonHumanIdentityKeyRequest{Assertion: assertion})
	}
	t.Run("both keys, and twice in a day is refused with its reason", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		older := b.key(ctx, t, reports, alice)
		public, private := nonHumanCallsPair(t)
		a, err := rotates(ctx, older.signs(ctx, t, nonHumanCallsRotating("next", public)))
		require.NoError(t, err)
		made, previous := a.GetKey(), a.GetPreviousKey()
		assert.Equal(t, public, made.GetPublicKey())
		assert.Equal(t, "next", made.GetName())
		assert.Equal(t, reports, made.GetCreatedBy())
		assert.Equal(t, older.id, previous.GetKeyId())
		assert.WithinDuration(t, time.Now().Add(time.Hour), previous.GetExpiresAt().AsTime(), time.Minute, "the older works on for an hour")
		assert.Equal(t, alice, previous.GetFirstAddedBy())
		assert.Equal(t, alice, made.GetFirstAddedBy(), "who added it first is the same in both")
		callsSame(t, previous.GetFirstAddedAt(), made.GetFirstAddedAt())

		newer := nonHumanCallsKey{id: made.GetKeyId(), identityID: reports, public: public, private: private}
		third, _ := nonHumanCallsPair(t)
		_, err = rotates(ctx, newer.signs(ctx, t, nonHumanCallsRotating("after that", third)))
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.RotatedRecently)
		assert.Len(t, b.keys(ctx, t, reports), 2)
	})
	t.Run("the setting is off", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		b.policies.change(ctx, func(p *nonhuman.Policy) { p.SelfRotation = false })
		k := b.someones(ctx, t)
		public, _ := nonHumanCallsPair(t)
		_, err := rotates(ctx, k.signs(ctx, t, nonHumanCallsRotating("next", public)))
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.SelfRotationOff)
		assert.Len(t, b.keys(ctx, t, k.identityID), 1)
	})
}

func TestCreateProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffCreate(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.CreateProjectNonHumanIdentity, &identitypb.CreateProjectNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestGetProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffGet(t, nonHumanCallsConsole(), func(ctx context.Context, id string) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.GetProjectNonHumanIdentity, &identitypb.GetProjectNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, NonHumanIdentityId: id,
		})
		return a.GetNonHumanIdentity(), err
	})
}

func TestUpdateProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffUpdate(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.UpdateNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.UpdateProjectNonHumanIdentity, &identitypb.UpdateProjectNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
	t.Run("the console without that right is refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		b.policies.change(ctx, nonHumanCallsNoAction)
		_, err := nonHumanCallsAsk(nonHumanCallsConsole().as(ctx), b.UpdateProjectNonHumanIdentity, &identitypb.UpdateProjectNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: reports, Name: "Ours"},
		})
		tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanConsoleOff)
		assert.Equal(t, "Reports", b.row(ctx, t, reports).Name)
	})
}

func TestDeactivateProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffDeactivate(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.DeactivateNonHumanIdentityRequest) error {
		_, err := nonHumanCallsAsk(ctx, b.DeactivateProjectNonHumanIdentity, &identitypb.DeactivateProjectNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return err
	})
}

func TestDeleteProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffDelete(t, nonHumanCallsConsole(), func(ctx context.Context, id string) error {
		_, err := nonHumanCallsAsk(ctx, b.DeleteProjectNonHumanIdentity, &identitypb.DeleteProjectNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: id},
		})
		return err
	})
}

func TestTransferProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffTransfer(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.TransferNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.TransferProjectNonHumanIdentity, &identitypb.TransferProjectNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAddProjectNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffAddKey(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.AddProjectNonHumanIdentityKey, &identitypb.AddProjectNonHumanIdentityKeyRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetKey(), err
	})
}

func TestListProjectNonHumanIdentityKeysCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffListKeys(t, nonHumanCallsConsole(), func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.ListProjectNonHumanIdentityKeys, &identitypb.ListProjectNonHumanIdentityKeysRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id},
		})
		return a.GetKeys(), err
	})
}

func TestRevokeProjectNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffRevokeKey(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.RevokeProjectNonHumanIdentityKey, &identitypb.RevokeProjectNonHumanIdentityKeyRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetKey(), err
	})
}

func TestListProjectNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffListSessions(t, nonHumanCallsConsole(), func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentitySession, error) {
		a, err := nonHumanCallsAsk(ctx, b.ListProjectNonHumanIdentitySessions, &identitypb.ListProjectNonHumanIdentitySessionsRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
		})
		return a.GetSessions(), err
	})
}

func TestRevokeProjectNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffRevokeSessions(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentitySessionsRequest) (int32, error) {
		a, err := nonHumanCallsAsk(ctx, b.RevokeProjectNonHumanIdentitySessions, &identitypb.RevokeProjectNonHumanIdentitySessionsRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetRevoked(), err
	})
}

func TestSetProjectNonHumanIdentityRoleCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSetRole(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.SetNonHumanIdentityRoleRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.SetProjectNonHumanIdentityRole, &identitypb.SetProjectNonHumanIdentityRoleRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestSetProjectNonHumanIdentityAllowedNetworksCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSetNetworks(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.SetNonHumanIdentityAllowedNetworksRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.SetProjectNonHumanIdentityAllowedNetworks, &identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestSuspendProjectNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSuspend(t, nonHumanCallsConsole(), func(ctx context.Context, asked *identitypb.SuspendNonHumanIdentitiesRequest) ([]string, error) {
		a, err := nonHumanCallsAsk(ctx, b.SuspendProjectNonHumanIdentities, &identitypb.SuspendProjectNonHumanIdentitiesRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentityIds(), err
	})
	t.Run("a company's is INVALID_ARGUMENT", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme, payroll := b.aCompanys(ctx, t)
		_, err := nonHumanCallsAsk(nonHumanCallsConsole().as(ctx), b.SuspendProjectNonHumanIdentities, &identitypb.SuspendProjectNonHumanIdentitiesRequest{
			ProjectId: identity.ProjectOf(ctx).ID,
			Request:   &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme}},
		})
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		assert.Equal(t, identity.PlaceActive, b.placeOf(ctx, t, acme, payroll).Status)
	})
}

func TestAdminCreateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffCreate(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.CreateNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminCreateNonHumanIdentity, &identitypb.AdminCreateNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminGetNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffGet(t, nonHumanCallsOperator(), func(ctx context.Context, id string) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminGetNonHumanIdentity, &identitypb.AdminGetNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, NonHumanIdentityId: id,
		})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminUpdateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffUpdate(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.UpdateNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminUpdateNonHumanIdentity, &identitypb.AdminUpdateNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminDeactivateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffDeactivate(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.DeactivateNonHumanIdentityRequest) error {
		_, err := nonHumanCallsAsk(ctx, b.AdminDeactivateNonHumanIdentity, &identitypb.AdminDeactivateNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return err
	})
}

func TestAdminDeleteNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffDelete(t, nonHumanCallsOperator(), func(ctx context.Context, id string) error {
		_, err := nonHumanCallsAsk(ctx, b.AdminDeleteNonHumanIdentity, &identitypb.AdminDeleteNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: id},
		})
		return err
	})
}

func TestAdminTransferNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffTransfer(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.TransferNonHumanIdentityRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminTransferNonHumanIdentity, &identitypb.AdminTransferNonHumanIdentityRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminAddNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffAddKey(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminAddNonHumanIdentityKey, &identitypb.AdminAddNonHumanIdentityKeyRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetKey(), err
	})
}

func TestAdminListNonHumanIdentityKeysCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffListKeys(t, nonHumanCallsOperator(), func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminListNonHumanIdentityKeys, &identitypb.AdminListNonHumanIdentityKeysRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id},
		})
		return a.GetKeys(), err
	})
}

func TestAdminRevokeNonHumanIdentityKeyCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffRevokeKey(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentityKeyRequest) (*identitypb.NonHumanIdentityKey, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminRevokeNonHumanIdentityKey, &identitypb.AdminRevokeNonHumanIdentityKeyRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetKey(), err
	})
}

func TestAdminListNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffListSessions(t, nonHumanCallsOperator(), func(ctx context.Context, id string) ([]*identitypb.NonHumanIdentitySession, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminListNonHumanIdentitySessions, &identitypb.AdminListNonHumanIdentitySessionsRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
		})
		return a.GetSessions(), err
	})
}

func TestAdminRevokeNonHumanIdentitySessionsCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffRevokeSessions(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.RevokeNonHumanIdentitySessionsRequest) (int32, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminRevokeNonHumanIdentitySessions, &identitypb.AdminRevokeNonHumanIdentitySessionsRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetRevoked(), err
	})
}

func TestAdminSetNonHumanIdentityRoleCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSetRole(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.SetNonHumanIdentityRoleRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminSetNonHumanIdentityRole, &identitypb.AdminSetNonHumanIdentityRoleRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminSetNonHumanIdentityAllowedNetworksCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSetNetworks(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.SetNonHumanIdentityAllowedNetworksRequest) (*identitypb.User, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminSetNonHumanIdentityAllowedNetworks, &identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentity(), err
	})
}

func TestAdminSuspendNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	b.staffSuspend(t, nonHumanCallsOperator(), func(ctx context.Context, asked *identitypb.SuspendNonHumanIdentitiesRequest) ([]string, error) {
		a, err := nonHumanCallsAsk(ctx, b.AdminSuspendNonHumanIdentities, &identitypb.AdminSuspendNonHumanIdentitiesRequest{ProjectId: identity.ProjectOf(ctx).ID, Request: asked})
		return a.GetNonHumanIdentityIds(), err
	})
	t.Run("a company's", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		acme, payroll := b.aCompanys(ctx, t)
		b.place(ctx, t, acme, reports, identity.RoleMember)
		a, err := nonHumanCallsAsk(nonHumanCallsOperator().as(ctx), b.AdminSuspendNonHumanIdentities, &identitypb.AdminSuspendNonHumanIdentitiesRequest{
			ProjectId: identity.ProjectOf(ctx).ID,
			Request:   &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme}},
		})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{reports, payroll}, a.GetNonHumanIdentityIds())
		b.stoppedIn(ctx, t, acme, reports, payroll)
	})
}

func TestReactivateProjectNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	opens := func(ctx context.Context, id string) error {
		_, err := nonHumanCallsAsk(nonHumanCallsConsole().as(ctx), b.ReactivateProjectNonHumanIdentity, &identitypb.ReactivateProjectNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: id},
		})
		return err
	}
	t.Run("suspended by its owner", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		b.suspended(ctx, t, reports, identity.NonHumanIdentityAuthorityOwner)
		require.NoError(t, opens(ctx, reports))
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, reports))
		assert.Equal(t, "olivia", b.line(ctx, t, audit.EventNonHumanIdentityReactivated).Actor)
	})
	t.Run("suspended by an operator is refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		b.suspended(ctx, t, reports, identity.NonHumanIdentityAuthorityOperator)
		tenantCallsRefused(t, opens(ctx, reports), connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
		assert.Equal(t, identity.NonHumanIdentityAuthorityOperator, b.held(ctx, t, reports))
	})
}

func TestAdminReactivateNonHumanIdentityCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	_, reports := b.aHumans(ctx, t)
	for by := identity.NonHumanIdentityAuthoritySweep; by.Valid(); by++ {
		b.suspended(ctx, t, reports, by)
		require.Equal(t, by, b.held(ctx, t, reports))
		_, err := nonHumanCallsAsk(nonHumanCallsOperator().as(ctx), b.AdminReactivateNonHumanIdentity, &identitypb.AdminReactivateNonHumanIdentityRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: reports},
		})
		require.NoError(t, err, "suspended by %s", by)
		assert.Equal(t, identity.NonHumanIdentityAuthorityNone, b.held(ctx, t, reports))
	}
}

func TestListProjectNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	lists := func(ctx context.Context, search, cursor string, limit int32) (*identitypb.ListProjectNonHumanIdentitiesResponse, error) {
		return nonHumanCallsAsk(nonHumanCallsConsole().as(ctx), b.ListProjectNonHumanIdentities, &identitypb.ListProjectNonHumanIdentitiesRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Search: search, Cursor: cursor, Limit: limit,
		})
	}
	t.Run("a page with a cursor, and the last one without", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		_, payroll := b.aCompanys(ctx, t)
		all := []string{reports, payroll, b.existing(ctx, t, alice, "Invoices")}

		first, err := lists(ctx, "", "", 2)
		require.NoError(t, err)
		require.Len(t, first.GetNonHumanIdentities(), 2)
		assert.NotEmpty(t, first.GetNextCursor())
		assert.EqualValues(t, 3, first.GetTotalCount())

		last, err := lists(ctx, "", first.GetNextCursor(), 2)
		require.NoError(t, err)
		require.Len(t, last.GetNonHumanIdentities(), 1)
		assert.Empty(t, last.GetNextCursor())
		assert.EqualValues(t, 3, last.GetTotalCount())

		var found []string
		for _, one := range append(first.GetNonHumanIdentities(), last.GetNonHumanIdentities()...) {
			found = append(found, one.GetId())
		}
		assert.ElementsMatch(t, all, found, "each once")
	})
	t.Run("a search", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, reports := b.aHumans(ctx, t)
		b.existing(ctx, t, alice, "Invoices")
		page, err := lists(ctx, "REPO", "", 0)
		require.NoError(t, err)
		require.Len(t, page.GetNonHumanIdentities(), 1)
		assert.Equal(t, reports, page.GetNonHumanIdentities()[0].GetId())
		assert.EqualValues(t, 1, page.GetTotalCount())
	})
	t.Run("a cursor nobody gave is INVALID_ARGUMENT", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, err := lists(ctx, "", "the next page", 0)
		tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	})
	t.Run("the actions the console may take", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		page, err := lists(ctx, "", "", 0)
		require.NoError(t, err)
		assert.Equal(t, nonHumanCallsActions(), page.GetAllowedActions())

		b.policies.change(ctx, nonHumanCallsNoAction)
		page, err = lists(ctx, "", "", 0)
		require.NoError(t, err, "reading needs no right")
		assert.Empty(t, page.GetAllowedActions())
	})
}

func TestAdminListNonHumanIdentitiesCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	ctx := b.fresh(t)
	alice, reports := b.aHumans(ctx, t)
	acme, payroll := b.aCompanys(ctx, t)
	for _, c := range []struct {
		asked *identitypb.ListNonHumanIdentitiesRequest
		found string
	}{
		{asked: &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: alice}, found: reports},
		{asked: &identitypb.ListNonHumanIdentitiesRequest{TenantId: acme}, found: payroll},
	} {
		a, err := nonHumanCallsAsk(nonHumanCallsOperator().as(ctx), b.AdminListNonHumanIdentities, &identitypb.AdminListNonHumanIdentitiesRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Request: c.asked,
		})
		require.NoError(t, err)
		require.Len(t, a.GetNonHumanIdentities(), 1)
		assert.Equal(t, c.found, a.GetNonHumanIdentities()[0].GetId())
		assert.Equal(t, c.asked.GetTenantId(), a.GetNonHumanIdentities()[0].GetOwnerTenantId())
	}
}

func TestAdminAddNonHumanIdentityTenantMemberCall(t *testing.T) {
	t.Parallel()
	b := newNonHumanCallsBench(t)
	brings := func(ctx context.Context, tenantID, id string) (*identitypb.TenantMembership, error) {
		a, err := nonHumanCallsAsk(nonHumanCallsOperator().as(ctx), b.AdminAddNonHumanIdentityTenantMember, &identitypb.AdminAddNonHumanIdentityTenantMemberRequest{
			ProjectId: identity.ProjectOf(ctx).ID,
			Request:   &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: tenantID, NonHumanIdentityId: id},
		})
		return a.GetMembership(), err
	}
	t.Run("the place", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, nonHumanCallsAnyMember)
		place, err := brings(ctx, acme, reports)
		require.NoError(t, err)
		assert.Equal(t, acme, place.GetTenantId())
		assert.Equal(t, reports, place.GetUserId())
		assert.Equal(t, identity.RoleMember, place.GetRole())
	})
	t.Run("one the company removed is let in again", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, nonHumanCallsAnyMember)
		b.companies.removes(acme, reports)
		_, err := brings(ctx, acme, reports)
		require.NoError(t, err)
		assert.NotNil(t, b.placeOf(ctx, t, acme, reports))
	})
	t.Run("one the rule does not take is refused for an operator too", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, reports := b.aHumans(ctx, t)
		acme := b.company(ctx, t, "acme")
		b.companies.says(acme, `{"may_add": "nobody"}`)
		_, err := brings(ctx, acme, reports)
		tenantCallsRefused(t, err, connect.CodePermissionDenied, refusal.TenantTakesNoNonHuman)
		assert.Nil(t, b.placeOf(ctx, t, acme, reports))
	})
	t.Run("a company's own in another company", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		_, payroll := b.aCompanys(ctx, t)
		beta := b.company(ctx, t, "beta")
		b.companies.says(beta, nonHumanCallsAnyMember)
		_, err := brings(ctx, beta, payroll)
		nonHumanCallsCompanysOwn(t, err)
		assert.Nil(t, b.placeOf(ctx, t, beta, payroll))
	})
}
