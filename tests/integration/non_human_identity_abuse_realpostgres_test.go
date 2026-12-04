//go:build integration && realpostgres

package integration

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Abuse of the unauthenticated calls (G3, G13), networks (G12), what is
// recorded (G11), what v6.0.0 removed, and races.

// ── Rate limits ───────────────────────────────────────────────────────

func TestNonHumanIdentitySignIn_RateLimitedPerIdentity(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.RateLimitNonHumanIdentityPerIdentity = 2 })
	owner := s.human(t, "owner", "member", false)
	identity, other := s.identity(t, owner), s.identity(t, owner)
	key, otherKey := s.enroll(t, identity, newKey(t)), s.enroll(t, other, newKey(t))

	// A forged assertion spends nothing of the identity's budget.
	for range 5 {
		_, err := s.signIn(newKey(t).Sign(t, s.assertion(identity, &jwttest.AssertionKey{ID: key.ID, Algorithm: key.Algorithm})))
		requireRefusedAs(t, "a forgery", err, connect.CodeUnauthenticated)
	}
	s.mustSignIn(t, identity, key)
	s.mustSignIn(t, identity, key)
	_, err := s.signIn(key.Sign(t, s.assertion(identity, key)))
	requireRefusedAs(t, "a third sign-in in the window", err, connect.CodeResourceExhausted)
	s.mustSignIn(t, other, otherKey)
}

func TestNonHumanIdentitySignIn_RateLimitedPerAddress(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.RateLimitNonHumanIdentityPerIP = 3 })
	for range 3 {
		_, err := s.signIn("not.an.assertion")
		requireRefusedAs(t, "garbage", err, connect.CodeUnauthenticated)
	}
	// The per-address budget is the HTTP rate limiter's: HTTP 429 with
	// Retry-After, as for every per-address limit, which a Connect client
	// reads as UNAVAILABLE. The per-identity budget is RESOURCE_EXHAUSTED.
	_, err := s.signIn("not.an.assertion")
	requireRefusedAs(t, "a fourth attempt from the address", err, connect.CodeUnavailable)
	_, err = s.Client.RenewNonHumanIdentitySession(context.Background(), connect.NewRequest(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: "x.y.z"}))
	requireRefusedAs(t, "renewal shares the assertion budget", err, connect.CodeUnavailable)
}

// ── allowed_networks and the client address ───────────────────────────

func setNetworks(t *testing.T, h *stackHuman, identity string, cidrs ...string) {
	t.Helper()
	_, err := h.client.SetNonHumanIdentityAllowedNetworks(context.Background(), connect.NewRequest(&identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: identity, AllowedNetworks: cidrs}))
	require.NoError(t, err)
}

func (s *nonHumanIdentityStack) signInFrom(t *testing.T, identity string, key *jwttest.AssertionKey, forwardedFor string) error {
	t.Helper()
	headers := map[string]string{}
	if forwardedFor != "" {
		headers["X-Forwarded-For"] = forwardedFor
	}
	_, err := s.ClientWithHost("", headers).SignInNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: key.Sign(t, s.assertion(identity, key))}))
	return err
}

func TestNonHumanIdentitySignIn_AllowedNetworksAndAnUntrustedProxy(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.TrustedProxies = "203.0.113.0/24" })
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))

	setNetworks(t, owner, identity, "192.0.2.0/24")
	requireRefusedAs(t, "a sign-in from outside the networks", s.signInFrom(t, identity, key, ""), connect.CodeUnauthenticated)
	requireRefusedAs(t, "X-Forwarded-For from a proxy nobody trusts", s.signInFrom(t, identity, key, "192.0.2.7"), connect.CodeUnauthenticated)
	s.requireRefusedFromOutside(t, identity, key)

	setNetworks(t, owner, identity, "127.0.0.0/8", "::1/128")
	require.NoError(t, s.signInFrom(t, identity, key, "192.0.2.7"))
}

// requireRefusedFromOutside opens a session with no networks set, then
// confines the identity elsewhere and requires its renewal and rotation to
// be refused.
func (s *nonHumanIdentityStack) requireRefusedFromOutside(t *testing.T, identity string, key *jwttest.AssertionKey) {
	t.Helper()
	owner := s.human(t, "networks-admin", "admin", false)
	setNetworks(t, owner, identity)
	session := s.mustSignIn(t, identity, key)
	setNetworks(t, owner, identity, "192.0.2.0/24")
	_, err := s.renew(t, identity, key, session.GetSessionId())
	requireRefusedAs(t, "a renewal from outside the networks", err, connect.CodeUnauthenticated)
	requireRefusedAs(t, "a rotation from outside the networks", s.rotate(s.rotationTo(t, identity, key, newKey(t))), connect.CodeUnauthenticated)
}

// Through a proxy the server trusts, the forwarded address is the one the
// networks are matched against.
func TestNonHumanIdentitySignIn_AllowedNetworksThroughATrustedProxy(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.TrustedProxies = "127.0.0.1/32,::1/128" })
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	setNetworks(t, owner, identity, "192.0.2.0/24")
	require.NoError(t, s.signInFrom(t, identity, key, "192.0.2.7"))
	requireRefusedAs(t, "a forwarded address outside the networks", s.signInFrom(t, identity, key, "198.51.100.7"), connect.CodeUnauthenticated)
}

// ── What is recorded ──────────────────────────────────────────────────

// Bounds for waiting on the audit log: it writes through an async queue, so
// a refusal the caller has already been told about may not be listed yet.
const (
	auditFlushDeadline = 10 * time.Second
	auditFlushPoll     = 50 * time.Millisecond
)

// awaitRefusalEvents lists identity's audit events until at least n of them
// are sign-in refusals, and returns the last listing. A deadline that passes
// returns the listing as it stands, so the caller's assertions fail on what
// is really missing.
func awaitRefusalEvents(t *testing.T, admin *stackHuman, identity string, n int) []*identitypb.AuditEvent {
	t.Helper()
	deadline := time.Now().Add(auditFlushDeadline)
	for {
		resp, err := admin.client.ListAuditEvents(context.Background(), connect.NewRequest(&identitypb.ListAuditEventsRequest{TargetUserId: identity, Limit: 200}))
		require.NoError(t, err)
		events := resp.Msg.GetEvents()
		refused := 0
		for _, e := range events {
			if e.GetEventType() == string(audit.EventNonHumanIdentitySignInRefused) {
				refused++
			}
		}
		if refused >= n || time.Now().After(deadline) {
			return events
		}
		time.Sleep(auditFlushPoll)
	}
}

func TestNonHumanIdentityAudit_RefusalsHaveReasonsAndNoSecrets(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	admin := s.human(t, "admin", "admin", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))

	forged := newKey(t).Sign(t, s.assertion(identity, &jwttest.AssertionKey{ID: key.ID, Algorithm: key.Algorithm}))
	_, err := s.signIn(forged)
	requireRefusedAs(t, "forged", err, connect.CodeUnauthenticated)
	good := key.Sign(t, s.assertion(identity, key))
	session, err := s.signIn(good)
	require.NoError(t, err)
	_, err = s.signIn(good)
	requireRefusedAs(t, "replayed", err, connect.CodeUnauthenticated)

	events := awaitRefusalEvents(t, admin, identity, 2)
	secrets := []string{good, forged, session.GetAccessToken(), base64.RawURLEncoding.EncodeToString(key.PublicKeyDER)}
	for _, token := range []string{good, forged} {
		parts := strings.Split(token, ".")
		secrets = append(secrets, parts[1], parts[2])
	}
	refusals := map[string]bool{}
	for _, e := range events {
		for _, secret := range secrets {
			require.NotContains(t, e.GetDetails(), secret, "an audit record of %s holds assertion or key material", e.GetEventType())
			require.NotContains(t, e.GetUserAgent(), secret)
		}
		if e.GetEventType() == string(audit.EventNonHumanIdentitySignInRefused) {
			assert.Contains(t, e.GetDetails(), "reason", "a refusal is recorded without its reason")
			refusals[e.GetDetails()] = true
		}
	}
	assert.GreaterOrEqual(t, len(refusals), 2, "the forgery and the replay are each recorded, with distinct reasons")
}

// ── What v6.0.0 removed ───────────────────────────────────────────────

func TestRemovedSurfaces_AreGone(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "admin", false)
	for _, procedure := range []string{
		"/identity.v1.IdentityService/CreateAgentMachineChallenge",
		"/identity.v1.IdentityService/ExchangeAgentMachineCredential",
		"/identity.v1.IdentityService/IntrospectAgentMachine",
		"/identity.v1.IdentityService/ListAgentMachineAgents",
		"/identity.v1.IdentityService/ListAgentMachines",
		"/identity.v1.IdentityService/RegisterAgentMachine",
		"/identity.v1.IdentityService/RegisterAgentMachineAgentKey",
		"/identity.v1.IdentityService/RevokeAgentMachine",
		"/identity.v1.IdentityService/SelectAgentMachineAgents",
		"/identity.v1.NonHumanIdentityKeyService/CreateNonHumanIdentityKeyApproval",
		"/identity.v1.NonHumanIdentityKeyService/RegisterNonHumanIdentityKey",
		"/identity.v1.NonHumanIdentityKeyService/RevokeNonHumanIdentityKey",
		"/identity.v1.NonHumanIdentityKeyService/ListNonHumanIdentityKeys",
		"/identity.v1.NonHumanIdentityKeyService/StopNonHumanIdentityKey",
	} {
		for who, headers := range map[string]map[string]string{"anonymous": nil, "an admin": bearer(owner.token), "the operator": adminSecret(harnessAdminSecret)} {
			got := s.rawCall(t, procedure, map[string]any{}, headers)
			assert.Contains(t, []int{404, 401}, got.status, "%s reached %s: %d %s", who, procedure, got.status, got.body)
			assert.NotEqual(t, 200, got.status)
		}
	}
}

// ── Races ─────────────────────────────────────────────────────────────

// race runs n calls of fn released together and returns their errors.
func race(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn(i)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func succeeded(errs []error) int {
	n := 0
	for _, err := range errs {
		if err == nil {
			n++
		}
	}
	return n
}

func TestNonHumanIdentitySignIn_OneAssertionHasOneWinner(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	token := key.Sign(t, s.assertion(identity, key))
	errs := race(16, func(int) error {
		_, err := s.signIn(token)
		return err
	})
	assert.Equal(t, 1, succeeded(errs), "%v", errs)
}

func TestNonHumanIdentityEnrollment_ConcurrentAddsStayWithinTwoKeys(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", true)
	identity := s.identity(t, owner)
	keys := make([]*jwttest.AssertionKey, 8)
	for i := range keys {
		keys[i] = newKey(t)
	}
	errs := race(len(keys), func(i int) error { return addKey(owner, addKeyRequest(identity, keys[i])) })
	assert.Equal(t, 2, succeeded(errs), "%v", errs)
	stored, err := s.store.ListNonHumanIdentityKeys(context.Background(), identity)
	require.NoError(t, err)
	assert.Len(t, stored, 2)
}

func TestNonHumanIdentityRotation_ConcurrentRotationsHaveOneWinner(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	tokens := make([]string, 6)
	for i := range tokens {
		tokens[i] = s.rotationTo(t, identity, key, newKey(t))
	}
	errs := race(len(tokens), func(i int) error { return s.rotate(tokens[i]) })
	assert.Equal(t, 1, succeeded(errs), "%v", errs)
}

// ── Rotation and renewal limits (D5, D6, D7) ──────────────────────────

func TestNonHumanIdentityRotation_LimitsAndReplay(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))

	first := s.rotationTo(t, identity, key, newKey(t))
	require.NoError(t, s.rotate(first))
	requireRefusedAs(t, "the same rotation again", s.rotate(first), connect.CodeUnauthenticated)
	requireRefusedAs(t, "a second rotation within a day", s.rotate(s.rotationTo(t, identity, key, newKey(t))), connect.CodeFailedPrecondition)

	other := s.identity(t, owner)
	otherKey := s.enroll(t, other, newKey(t))
	s.settings(t, map[string]any{"self_rotation": false})
	requireRefusedAs(t, "a rotation while self_rotation is off", s.rotate(s.rotationTo(t, other, otherKey, newKey(t))), connect.CodeFailedPrecondition)
	s.settings(t, map[string]any{"self_rotation": true})

	requireRefusedAs(t, "a rotation carrying a small-order key", s.rotate(s.rotationTo(t, other, otherKey, &jwttest.AssertionKey{
		Algorithm:    jwttest.AssertionAlgEdDSA,
		PublicKeyDER: append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x01}, make([]byte, 31)...),
	})), connect.CodeInvalidArgument, connect.CodeUnauthenticated)
}

func TestNonHumanIdentitySessions_RenewalEndsWithItsAuthority(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", false)
	s.settings(t, map[string]any{"access_token_seconds": 120})

	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	session := s.mustSignIn(t, identity, key)
	assert.Equal(t, int32(120), session.GetExpiresIn())
	claims := tokenClaims(t, session.GetAccessToken())
	assert.InDelta(t, 120, claims["exp"].(float64)-claims["iat"].(float64), 1)

	other := s.identity(t, owner)
	otherKey := s.enroll(t, other, newKey(t))
	_, err := s.renew(t, other, otherKey, session.GetSessionId())
	requireRefusedAs(t, "renewing another identity's session", err, connect.CodeUnauthenticated)

	_, err = owner.client.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: identity, KeyId: key.ID, Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED}))
	require.NoError(t, err)
	_, err = s.AuthedClient(session.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "a token of a session its revoked key opened", err, connect.CodeUnauthenticated)

	second := s.enroll(t, identity, newKey(t))
	live := s.mustSignIn(t, identity, second)
	_, err = owner.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: owner.id}}))
	require.NoError(t, err)
	_, err = s.renew(t, identity, second, live.GetSessionId())
	requireRefusedAs(t, "renewing after the kill switch", err, connect.CodeUnauthenticated)
	_, err = s.AuthedClient(live.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "a token after the kill switch", err, connect.CodeUnauthenticated)
}

// A session the session cache holds as live is refused the moment it is
// revoked: the revocation invalidates the cache, rather than leaving the
// entry to expire.
func TestNonHumanIdentitySessions_RevocationReachesACachingReplica(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.SessionCacheTTLSeconds = 300 })
	ctx := context.Background()
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	session := s.mustSignIn(t, identity, key)
	client := s.AuthedClient(session.GetAccessToken())
	_, err := client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err, "the session is cached as live")

	for name, revoke := range map[string]func() error{
		"key_revoked": func() error {
			_, err := owner.client.RevokeNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: identity, KeyId: key.ID}))
			return err
		},
	} {
		require.NoError(t, revoke(), name)
		_, err = client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
		requireRefusedAs(t, name+": the cached session still served", err, connect.CodeUnauthenticated)
	}

	for name, revoke := range map[string]func(string) error{
		"sessions_revoked": func(id string) error {
			_, err := owner.client.RevokeNonHumanIdentitySessions(ctx, connect.NewRequest(&identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id}))
			return err
		},
		"owner_kill_switch": func(string) error {
			_, err := owner.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: owner.id}}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			id := s.identity(t, owner)
			k := s.enroll(t, id, newKey(t))
			c := s.AuthedClient(s.mustSignIn(t, id, k).GetAccessToken())
			_, err := c.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			require.NoError(t, err)
			require.NoError(t, revoke(id))
			_, err = c.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			requireRefusedAs(t, "the cached session still served", err, connect.CodeUnauthenticated)
		})
	}
}
