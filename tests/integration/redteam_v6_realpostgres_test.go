//go:build integration && realpostgres

package integration

import (
	"context"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Red-team reproductions against the v6.0.0 non-human identity surfaces,
// over the wire on real Postgres. Each test asserts the secure behaviour, so
// a failing test is a confirmed defect.

// An assertion that has expired, or was already used, is refused, but only
// after it has been charged against its identity's per-identity limit: the
// limit is taken once the signature verifies, before the store judges the
// assertion's window or its jti. Anyone who ever saw one assertion of an
// identity (a proxy log, a crash report) can replay it for ever, from one
// address, and lock the identity out of every sign-in, renewal and rotation.
func TestRedTeam_ExpiredAssertionReplayLocksTheIdentityOut(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))

	// An assertion the identity's runtime made two minutes ago, long expired.
	old := jwttest.NewAssertion(key, jwttest.NonHumanIdentityAssertionType, identity, s.audience(), time.Now().Add(-2*time.Minute))
	captured := key.Sign(t, old)
	_, err := s.signIn(captured)
	requireRefusedAs(t, "the expired assertion", err, connect.CodeUnauthenticated)

	// The attacker replays it, from one address, as often as the
	// per-identity limit allows in a window.
	for range 40 {
		_, _ = s.signIn(captured)
	}

	// The identity itself, with a fresh assertion of its own key, must still
	// sign in.
	_, err = s.signIn(key.Sign(t, s.assertion(identity, key)))
	require.NoError(t, err, "replays of an expired assertion locked the identity out of signing in")
}

// A tenant's owner or admin cannot take an identity out of its owner's reach
// by putting it in a tenant and making it the tenant's admin. Adding an
// identity to a tenant takes authority over the identity as well as over the
// tenant, so an unrelated member who owns a tenant of its own is refused,
// with the same answer whether the id names another's identity, a human or
// nothing, and the owner can still manage the identity.
func TestRedTeam_TenantAdminTakesAnIdentityOutOfItsOwnersReach(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	identity := s.identity(t, owner)
	// The owner can add a key before.
	require.NoError(t, addKey(owner, addKeyRequest(identity, newKey(t))))

	// An unrelated member of the project owns a tenant of its own.
	stranger := s.human(t, "stranger", "member", true)
	tenant := tenantOf(t, stranger, "acme-elsewhere")
	add := func(id string) error {
		_, err := stranger.client.AddNonHumanIdentityTenantMember(ctx, connect.NewRequest(&identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: tenant, NonHumanIdentityId: id}))
		return err
	}
	var refusals []string
	for _, id := range []string{identity, owner.id, "no-such-account"} {
		err := add(id)
		requireRefusedAs(t, "adding "+id+" to a tenant of one's own", err, connect.CodePermissionDenied)
		refusals = append(refusals, err.Error())
	}
	require.Equal(t, []string{refusals[0], refusals[0], refusals[0]}, refusals, "the refusal tells an identity from a human from nothing no more than any other")

	// Nothing of the identity is in the tenant, so its role there is not the
	// stranger's to set either.
	_, err := stranger.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: identity, Role: "admin"}))
	requireRefusedAs(t, "raising an identity that is no member", err, connect.CodeNotFound, connect.CodePermissionDenied)

	// The owner is still the one who manages the identity it owns.
	require.NoError(t, addKey(owner, addKeyRequest(identity, newKey(t))), "a stranger's tenant took the identity out of its owner's reach")
}

// Revoking a key ends the sessions it opened, in the revocation's
// transaction. A sign-in checks the key works when it records the
// assertion's use, then opens the session in a second transaction that only
// checks the key is the identity's: a revocation that commits between the two
// leaves a live session (and its access token) under a revoked key.
func TestRedTeam_SignInRacingAKeyRevocationLeavesASessionUnderTheRevokedKey(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) {
		c.RateLimitNonHumanIdentityPerIP = 1_000_000
		c.RateLimitNonHumanIdentityPerIdentity = 1_000_000
	})
	ctx := context.Background()
	s.settings(t, map[string]any{"max_per_owner": 500})
	owner := s.human(t, "owner", "member", false)
	for attempt := range 200 {
		identity := s.identity(t, owner)
		key := s.enroll(t, identity, newKey(t))
		tokens := make([]string, 24)
		for i := range tokens {
			tokens[i] = key.Sign(t, s.assertion(identity, key))
		}
		sessions := make([]*identitypb.NonHumanIdentitySessionToken, len(tokens))
		var wg sync.WaitGroup
		for i := range tokens {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sessions[i], _ = s.signIn(tokens[i])
			}()
		}
		time.Sleep(time.Duration(attempt%12) * time.Millisecond)
		_, err := owner.client.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: identity, KeyId: key.ID,
			Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
		}))
		require.NoError(t, err)
		wg.Wait()
		for _, session := range sessions {
			if session == nil {
				continue
			}
			// Every session the key opened must be over once its revocation
			// has returned: its access token must no longer authenticate.
			_, err := s.AuthedClient(session.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			require.Error(t, err, "attempt %d: session %s, opened by key %s, still authenticates after the key was revoked as compromised", attempt, session.GetSessionId(), key.ID)
		}
	}
}

// Accepting a transfer ends the identity's sessions "so the identity starts
// anew under the owner who now answers for it", but leaves every key the
// previous owner enrolled working: the previous owner, who holds those
// private keys, signs straight back in as an identity it no longer answers
// for.
func TestRedTeam_TransferLeavesThePreviousOwnersKeysWorking(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	alice := s.human(t, "alice", "member", true)
	bob := s.human(t, "bob", "member", true)
	identity := s.identity(t, alice)
	key := newKey(t)
	added, err := alice.client.AddNonHumanIdentityKey(ctx, connect.NewRequest(addKeyRequest(identity, key)))
	require.NoError(t, err)
	key.ID = added.Msg.GetKey().GetKeyId()
	before := s.mustSignIn(t, identity, key)

	_, err = alice.client.TransferNonHumanIdentity(ctx, connect.NewRequest(&identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identity, NewOwnerUserId: bob.id}))
	require.NoError(t, err)
	_, err = bob.client.AcceptNonHumanIdentityTransfer(ctx, connect.NewRequest(&identitypb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
	_, err = s.AuthedClient(before.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "the session from before the transfer", err, connect.CodeUnauthenticated)

	_, err = s.signIn(key.Sign(t, s.assertion(identity, key)))
	requireRefusedAs(t, "the previous owner's key after the transfer", err, connect.CodeUnauthenticated)
}
