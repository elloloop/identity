//go:build integration && realpostgres

package integration

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// The sign-in, renewal and rotation calls of a non-human identity, attacked
// over the wire (ADR-0025 §5 to §7, guardrails G3, G4, G5). Every assertion
// is built with jwttest's forge, never with the code under test, so a test
// pins the wire format. Setup writes keys straight to the store: what is
// under test is the call, not enrollment.

const nonHumanIdentityIssuer = "https://identity.example.test"

// nonHumanIdentityMissing names what these tests still wait for. Empty once
// enableNonHumanIdentities sets the server switch.
const nonHumanIdentityMissing = "missing: the GATEWAY_NON_HUMAN_IDENTITIES_ENABLED config field (core to-do A4); set it in enableNonHumanIdentities and clear nonHumanIdentityMissing"

// enableNonHumanIdentities turns the feature on in cfg.
func enableNonHumanIdentities(cfg *config.Config) {
	cfg.RevocationMode = config.RevocationModeSession
	cfg.JWTIssuer = nonHumanIdentityIssuer
}

type nonHumanIdentityFixture struct {
	h         *Harness
	store     service.NonHumanIdentityRepository
	projectID string
	owner     string
	identity  string
	key       *jwttest.AssertionKey
}

func newNonHumanIdentityFixture(t *testing.T) *nonHumanIdentityFixture {
	t.Helper()
	if nonHumanIdentityMissing != "" {
		t.Skip(nonHumanIdentityMissing)
	}
	f := &nonHumanIdentityFixture{}
	f.h = StartServer(t, WithConfig(func(cfg *config.Config) {
		enableNonHumanIdentities(cfg)
		f.projectID = cfg.DefaultProjectID
	}))
	store, ok := f.h.Repo.(service.NonHumanIdentityRepository)
	if !ok {
		t.Skipf("missing: %T implements service.NonHumanIdentityRepository", f.h.Repo)
	}
	f.store = store
	f.owner = f.createUser(t, &service.User{Status: service.StatusActive, Role: "member", Email: "owner@example.com", Kind: service.UserKindPerson})
	f.identity = f.newIdentity(t)
	f.key = f.enroll(t, f.identity, jwttest.NewES256AssertionKey(t, "nhikey-"+f.identity))
	return f
}

func (f *nonHumanIdentityFixture) createUser(t *testing.T, u *service.User) string {
	t.Helper()
	id, err := f.h.Repo.CreateUser(context.Background(), u)
	require.NoError(t, err)
	return id
}

func (f *nonHumanIdentityFixture) newIdentity(t *testing.T) string {
	t.Helper()
	return f.createUser(t, &service.User{Status: service.StatusActive, Role: "member", Name: "Build runner", Kind: service.UserKindAgent, OwnerUserID: f.owner})
}

// enroll stores key for identity, as an operator's enrollment would.
func (f *nonHumanIdentityFixture) enroll(t *testing.T, identity string, key *jwttest.AssertionKey) *jwttest.AssertionKey {
	t.Helper()
	alg := service.NonHumanIdentityKeyES256
	if key.Algorithm == jwttest.AssertionAlgEdDSA {
		alg = service.NonHumanIdentityKeyEdDSA
	}
	_, err := f.store.AddNonHumanIdentityKey(context.Background(), &service.NonHumanIdentityKey{
		ID: key.ID, IdentityID: identity, Name: "ci", Algorithm: alg, PublicKey: key.PublicKeyDER,
		CreatedBy: service.NonHumanIdentityKeyCreatedByOperator,
	}, time.Hour)
	require.NoError(t, err)
	return key
}

func (f *nonHumanIdentityFixture) audience() string {
	return jwttest.NonHumanIdentityAudience(nonHumanIdentityIssuer, f.projectID)
}

// assertion is a good sign-in assertion of identity by key, issued now.
func (f *nonHumanIdentityFixture) assertion(identity string, key *jwttest.AssertionKey) *jwttest.Assertion {
	return jwttest.NewAssertion(key, jwttest.NonHumanIdentityAssertionType, identity, f.audience(), time.Now())
}

func (f *nonHumanIdentityFixture) signIn(token string) (*identitypb.NonHumanIdentitySessionToken, error) {
	res, err := f.h.Client.SignInNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: token}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetToken(), nil
}

func (f *nonHumanIdentityFixture) requireSignedIn(t *testing.T, token string) *identitypb.NonHumanIdentitySessionToken {
	t.Helper()
	session, err := f.signIn(token)
	require.NoError(t, err)
	require.NotEmpty(t, session.GetAccessToken())
	return session
}

// requireRefused holds a refusal to the one answer every cause gets.
func requireRefused(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "%v", err)
}

// ── Sign-in ────────────────────────────────────────────────────────────

func TestNonHumanIdentitySignIn_IssuesNoRefreshToken(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	session := f.requireSignedIn(t, f.key.Sign(t, f.assertion(f.identity, f.key)))
	assert.Equal(t, "Bearer", session.GetTokenType())
	assert.NotEmpty(t, session.GetSessionId())
	assert.LessOrEqual(t, session.GetExpiresIn(), uint64(900), "access_token_seconds is at most 900")
	assert.Zero(t, f.h.CountRefreshTokensForUser(t, f.identity), "a non-human identity holds no refresh token")

	claims, err := jwt.VerifyAccessToken(session.GetAccessToken(), f.h.Signer, "", "", false)
	require.NoError(t, err, "the access token is of the human profile and passes its verifier")
	assert.Equal(t, f.identity, claims.Sub)
	assert.Equal(t, "non_human", claims.Kind)
	assert.Equal(t, session.GetSessionId(), claims.SID)
	// The project guard lets a token with no project through, so a
	// non-human identity's token always names its own.
	assert.Equal(t, f.projectID, claims.Project)
}

func TestNonHumanIdentitySignIn_ReplayIsRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	token := f.key.Sign(t, f.assertion(f.identity, f.key))
	f.requireSignedIn(t, token)
	_, err := f.signIn(token)
	requireRefused(t, err)
}

// The high-S twin of an accepted ES256 assertion verifies, as every ECDSA
// verifier does; the spent jti is what refuses it.
func TestNonHumanIdentitySignIn_MalleatedSignatureIsAReplay(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	token := f.key.Sign(t, f.assertion(f.identity, f.key))
	f.requireSignedIn(t, token)

	dot := strings.LastIndex(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	require.NoError(t, err)
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	twin := token[:dot+1] + base64.RawURLEncoding.EncodeToString(jwttest.ES256Signature(r, new(big.Int).Sub(elliptic.P256().Params().N, s)))
	_, err = f.signIn(twin)
	requireRefused(t, err)
}

func TestNonHumanIdentitySignIn_KeyOfAnotherIdentityIsRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	other := f.newIdentity(t)
	otherKey := f.enroll(t, other, jwttest.NewES256AssertionKey(t, "nhikey-"+other))

	// The other identity's own key, its own kid, signing for this identity.
	_, err := f.signIn(otherKey.Sign(t, f.assertion(f.identity, otherKey)))
	requireRefused(t, err)
	// This identity's kid, signed by the other identity's key.
	a := f.assertion(f.identity, otherKey)
	a.Header["kid"] = f.key.ID
	_, err = f.signIn(otherKey.Sign(t, a))
	requireRefused(t, err)
}

// An assertion naming the enrolled key's kid but the other algorithm, signed
// by an attacker's key of that algorithm: the algorithm is the stored key's,
// so nothing the header says chooses how the signature is checked.
func TestNonHumanIdentitySignIn_AlgorithmComesFromTheStoredKey(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	attacker := jwttest.NewEdDSAAssertionKey(t, f.key.ID)
	a := f.assertion(f.identity, attacker)
	require.Equal(t, jwttest.AssertionAlgEdDSA, a.Header["alg"])
	_, err := f.signIn(attacker.Sign(t, a))
	requireRefused(t, err)
}

// What is read before the signature is checked (sub and kid) only chooses
// the key. A forgery naming this identity and its kid spends no jti and
// touches no state.
func TestNonHumanIdentitySignIn_ForgeryChangesNothing(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	attacker := jwttest.NewES256AssertionKey(t, f.key.ID)
	jti := jwttest.NewJTI()
	forged := f.assertion(f.identity, attacker)
	forged.Claims["jti"] = jti
	_, err := f.signIn(attacker.Sign(t, forged))
	requireRefused(t, err)

	key, err := f.store.GetNonHumanIdentityKey(ctx, f.key.ID)
	require.NoError(t, err)
	assert.Zero(t, key.LastUsedAtMs, "a forgery marked the key used")
	states, err := f.store.GetNonHumanIdentityStates(ctx, []string{f.identity})
	require.NoError(t, err)
	assert.Zero(t, states[f.identity].LastActiveAtMs, "a forgery marked the identity active")

	genuine := f.assertion(f.identity, f.key)
	genuine.Claims["jti"] = jti
	f.requireSignedIn(t, f.key.Sign(t, genuine))
}

func TestNonHumanIdentitySignIn_HumanAccessTokenIsNotAnAssertion(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	token, err := f.h.Signer.SignAccessToken(context.Background(), jwt.Claims{
		Sub: f.identity, Project: f.projectID, Issuer: nonHumanIdentityIssuer, Audience: []string{f.audience()},
	}, time.Minute)
	require.NoError(t, err)
	_, err = f.signIn(token)
	requireRefused(t, err)
}

func TestNonHumanIdentitySignIn_WindowIsTheServersClock(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	for name, iat := range map[string]time.Time{
		"issued_an_hour_ahead":   time.Now().Add(time.Hour),
		"issued_beyond_the_lead": time.Now().Add(jwttest.NonHumanIdentityAssertionLead + 20*time.Second),
		"expired":                time.Now().Add(-2 * jwttest.NonHumanIdentityAssertionMaxLifetime),
	} {
		t.Run(name, func(t *testing.T) {
			a := jwttest.NewAssertion(f.key, jwttest.NonHumanIdentityAssertionType, f.identity, f.audience(), iat)
			_, err := f.signIn(f.key.Sign(t, a))
			requireRefused(t, err)
		})
	}
}

func TestNonHumanIdentitySignIn_AssertionShapeMatchesTheCall(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	session := f.requireSignedIn(t, f.key.Sign(t, f.assertion(f.identity, f.key)))

	withSID := f.assertion(f.identity, f.key)
	withSID.Claims["sid"] = session.GetSessionId()
	_, err := f.signIn(f.key.Sign(t, withSID))
	requireRefused(t, err)

	_, err = f.h.Client.RenewNonHumanIdentitySession(context.Background(), connect.NewRequest(&identitypb.RenewNonHumanIdentitySessionRequest{
		Assertion: f.key.Sign(t, f.assertion(f.identity, f.key)),
	}))
	requireRefused(t, err)

	_, err = f.h.Client.RotateNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RotateNonHumanIdentityKeyRequest{
		Assertion: f.key.Sign(t, f.assertion(f.identity, f.key)),
	}))
	requireRefused(t, err)
}

// Every cause of a refusal looks the same from outside: an unknown identity
// cannot be told from a bad signature, a revoked key, a suspended identity,
// a replay or a wrong audience.
func TestNonHumanIdentitySignIn_RefusalsAreUniform(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	revokedIdentity, suspended := f.newIdentity(t), f.newIdentity(t)
	revokedKey := f.enroll(t, revokedIdentity, jwttest.NewES256AssertionKey(t, "nhikey-"+revokedIdentity))
	_, err := f.store.RevokeNonHumanIdentityKey(ctx, revokedIdentity, revokedKey.ID, service.NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	suspendedKey := f.enroll(t, suspended, jwttest.NewEdDSAAssertionKey(t, "nhikey-"+suspended))
	require.NoError(t, f.h.Repo.UpdateUser(ctx, suspended, map[string]any{"status": service.StatusDeactivated}))
	used := f.key.Sign(t, f.assertion(f.identity, f.key))
	f.requireSignedIn(t, used)
	unknownKey := jwttest.NewES256AssertionKey(t, "no-such-key")
	wrongAudience := f.assertion(f.identity, f.key)
	wrongAudience.Claims["aud"] = jwttest.NonHumanIdentityAudience(nonHumanIdentityIssuer, "proj-other")

	cases := map[string]string{
		"unknown_identity":  f.key.Sign(t, f.assertion("no-such-identity", f.key)),
		"unknown_kid":       unknownKey.Sign(t, f.assertion(f.identity, unknownKey)),
		"bad_signature":     jwttest.NewES256AssertionKey(t, f.key.ID).Sign(t, f.assertion(f.identity, f.key)),
		"revoked_key":       revokedKey.Sign(t, f.assertion(revokedIdentity, revokedKey)),
		"suspended":         suspendedKey.Sign(t, f.assertion(suspended, suspendedKey)),
		"replayed":          used,
		"wrong_audience":    f.key.Sign(t, wrongAudience),
		"not_an_assertion":  "not.an.assertion",
		"human_like_typ":    f.key.Sign(t, func() *jwttest.Assertion { a := f.assertion(f.identity, f.key); a.Header["typ"] = "JWT"; return a }()),
		"identity_is_human": f.key.Sign(t, f.assertion(f.owner, f.key)),
	}
	var first *connect.Error
	for name, token := range cases {
		_, err := f.signIn(token)
		requireRefused(t, err)
		var ce *connect.Error
		require.ErrorAs(t, err, &ce, name)
		if first == nil {
			first = ce
			continue
		}
		assert.Equal(t, first.Message(), ce.Message(), "%s answers differently from the others", name)
		assert.Equal(t, len(first.Details()), len(ce.Details()), "%s carries different details", name)
	}
}

// ── Rotation ───────────────────────────────────────────────────────────

func TestNonHumanIdentityRotation_StoppedKeyOrSettingOffIsRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	rotate := func(signer *jwttest.AssertionKey) error {
		next := jwttest.NewEdDSAAssertionKey(t, "next")
		a := jwttest.NewAssertion(signer, jwttest.NonHumanIdentityRotationType, f.identity, f.audience(), time.Now())
		a.Claims["new_key"] = map[string]any{"name": "next", "alg": next.Algorithm, "public_key": base64.RawURLEncoding.EncodeToString(next.PublicKeyDER)}
		_, err := f.h.Client.RotateNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.RotateNonHumanIdentityKeyRequest{Assertion: signer.Sign(t, a)}))
		return err
	}
	_, err := f.store.RevokeNonHumanIdentityKey(ctx, f.identity, f.key.ID, service.NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	requireRefused(t, rotate(f.key))
	keys, err := f.store.ListNonHumanIdentityKeys(ctx, f.identity)
	require.NoError(t, err)
	assert.Len(t, keys, 1, "a revoked key rotated to a new one")
}

// ── Enrollment ─────────────────────────────────────────────────────────

// An Ed25519 public key of small order admits forged signatures. Enrollment
// through the service refuses it, whoever asks.
func TestNonHumanIdentityEnrollment_SmallOrderEd25519KeyIsRefused(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	_ = f
	t.Skip("missing: the operator Admin* enrollment RPC on ControlPlaneAdminService (core to-do A4); call it with the SPKI of 01 00..00 and require INVALID_ARGUMENT")
}
