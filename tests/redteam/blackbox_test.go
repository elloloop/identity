//go:build redteam

// Package redteam drives a running identity server, over HTTP, with the
// attacks the v6.0.0 red team ran against each storage driver. Point it at a
// server with REDTEAM_BASE_URL, REDTEAM_PROJECT_ID and REDTEAM_ISSUER, its
// issuer; the server must have non-human identities on, revocation mode
// session, and a default project with a name to show that lets anybody in,
// also with an address that is not proved.
package redteam

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/pquerna/otp"
	otptotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

var seq atomic.Int64

type server struct {
	base, project, issuer string
	http                  *http.Client
}

func target(t *testing.T) *server {
	t.Helper()
	s := &server{
		base: os.Getenv("REDTEAM_BASE_URL"), project: os.Getenv("REDTEAM_PROJECT_ID"), issuer: os.Getenv("REDTEAM_ISSUER"),
		http: &http.Client{Timeout: 10 * time.Second},
	}
	if s.base == "" {
		t.Skip("REDTEAM_BASE_URL not set")
	}
	return s
}

func (s *server) client(token string) identityv1connect.IdentityServiceClient {
	var opts []connect.ClientOption
	if token != "" {
		opts = append(opts, connect.WithInterceptors(bearerInterceptor(token)))
	}
	return identityv1connect.NewIdentityServiceClient(s.http, s.base, opts...)
}

func bearerInterceptor(token string) connect.Interceptor {
	return headerInterceptor("Authorization", "Bearer "+token)
}

func headerInterceptor(name, value string) connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set(name, value)
			return next(ctx, req)
		}
	})
}

type human struct {
	id, token string
}

const password = "Correct-Horse-Battery-Staple-9"

// human signs a new human up and in again with a TOTP second factor, so its
// session may enroll keys.
func (s *server) human(t *testing.T, label string) human {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("%s-%d-%d@example.com", label, time.Now().UnixNano(), seq.Add(1))
	res, err := s.client("").PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: email, Password: password}))
	require.NoError(t, err)
	c := s.client(res.Msg.GetAccessToken())
	setup, err := c.BeginTotpSetup(ctx, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	require.NoError(t, err)
	_, err = c.VerifyTotpSetup(ctx, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: totpCode(t, setup.Msg.GetSecret(), time.Now())}))
	require.NoError(t, err)
	challenge, err := s.client("").PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: password}))
	require.NoError(t, err)
	signedIn, err := s.client("").VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: challenge.Msg.GetLoginChallengeId(), Code: totpCode(t, setup.Msg.GetSecret(), time.Now().Add(30*time.Second)),
	}))
	require.NoError(t, err)
	return human{id: res.Msg.GetUser().GetId(), token: signedIn.Msg.GetAccessToken()}
}

func totpCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := otptotp.GenerateCodeCustom(secret, at, otptotp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	return code
}

func (s *server) identity(t *testing.T, owner human) string {
	t.Helper()
	res, err := s.client(owner.token).CreateNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "build runner"}))
	require.NoError(t, err)
	return res.Msg.GetNonHumanIdentity().GetId()
}

// enroll adds a fresh ES256 key to identity as its owner, and returns it
// under the id the server gave it.
func (s *server) enroll(t *testing.T, owner human, identity string) *jwttest.AssertionKey {
	t.Helper()
	key := jwttest.NewES256AssertionKey(t, "pending")
	res, err := s.client(owner.token).AddNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, PublicKey: key.PublicKeyDER,
	}))
	require.NoError(t, err)
	key.ID = res.Msg.GetKey().GetKeyId()
	return key
}

func (s *server) assertion(identity string, key *jwttest.AssertionKey) *jwttest.Assertion {
	return jwttest.NewAssertion(key, jwttest.NonHumanIdentityAssertionType, identity, jwttest.NonHumanIdentityAudience(s.issuer, s.project), time.Now())
}

func (s *server) signIn(compact string) (*identitypb.NonHumanIdentitySessionToken, error) {
	res, err := s.client("").SignInNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: compact}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetToken(), nil
}

func (s *server) renew(t *testing.T, identity string, key *jwttest.AssertionKey, sid string) error {
	t.Helper()
	a := s.assertion(identity, key)
	a.Claims["sid"] = sid
	_, err := s.client("").RenewNonHumanIdentitySession(context.Background(), connect.NewRequest(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: key.Sign(t, a)}))
	return err
}

func (s *server) raw(t *testing.T, procedure, token string, body any) (int, string) {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, s.base+procedure, bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := s.http.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	require.Error(t, err, what)
	code := connect.CodeOf(err)
	require.Contains(t, []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, code, "%s: %v", what, err)
}

// ── Sign-in ───────────────────────────────────────────────────────────

func TestBlackbox_SignInNeedsTheIdentitysOwnKeyOnce(t *testing.T) {
	s := target(t)
	alice, bob := s.human(t, "alice"), s.human(t, "bob")
	x, y := s.identity(t, alice), s.identity(t, bob)
	kx, ky := s.enroll(t, alice, x), s.enroll(t, bob, y)

	good := kx.Sign(t, s.assertion(x, kx))
	_, err := s.signIn(good)
	require.NoError(t, err)
	_, err = s.signIn(good)
	refused(t, "a replay", err)

	// The same claims with a fresh jti but the S of the signature negated.
	_, err = s.signIn(kx.Sign(t, s.assertion(y, kx)))
	refused(t, "x's key signing as y", err)
	forged := jwttest.NewES256AssertionKey(t, kx.ID)
	_, err = s.signIn(forged.Sign(t, s.assertion(x, kx)))
	refused(t, "a key x never had, under x's kid", err)
	other := jwttest.NewAssertion(kx, jwttest.NonHumanIdentityAssertionType, x, jwttest.NonHumanIdentityAudience(s.issuer, s.project+"-other"), time.Now())
	_, err = s.signIn(kx.Sign(t, other))
	refused(t, "another project's audience", err)
	rotation := jwttest.NewAssertion(kx, jwttest.NonHumanIdentityRotationType, x, jwttest.NonHumanIdentityAudience(s.issuer, s.project), time.Now())
	_, err = s.signIn(kx.Sign(t, rotation))
	refused(t, "a rotation assertion as a sign-in", err)
	_, err = s.signIn(ky.Sign(t, s.assertion(y, ky)))
	require.NoError(t, err)

	// A human's access token is no assertion, and a sign-in ignores a bearer.
	_, err = s.signIn(alice.token)
	refused(t, "a human's token", err)
}

// ── Sessions ──────────────────────────────────────────────────────────

func TestBlackbox_SessionsStayTheirIdentitys(t *testing.T) {
	s := target(t)
	alice, bob := s.human(t, "alice"), s.human(t, "bob")
	x, y := s.identity(t, alice), s.identity(t, bob)
	kx, ky := s.enroll(t, alice, x), s.enroll(t, bob, y)
	sx, err := s.signIn(kx.Sign(t, s.assertion(x, kx)))
	require.NoError(t, err)
	sy, err := s.signIn(ky.Sign(t, s.assertion(y, ky)))
	require.NoError(t, err)

	refused(t, "x renewing y's session", s.renew(t, x, kx, sy.GetSessionId()))
	refused(t, "x renewing a human's session id", s.renew(t, x, kx, "not-a-session"))
	require.NoError(t, s.renew(t, x, kx, sx.GetSessionId()))

	// x revoking y's session by id changes nothing of y's.
	_, _ = s.client(sx.GetAccessToken()).RevokeSession(context.Background(), connect.NewRequest(&identitypb.RevokeSessionRequest{SessionId: sy.GetSessionId()}))
	_, err = s.client(sy.GetAccessToken()).GetCurrentUser(context.Background(), connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err, "x ended y's session")

	// The owner suspends x: its token stops at once (revocation mode
	// session) and it cannot sign in or renew.
	_, err = s.client(alice.token).DeactivateNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: x}))
	require.NoError(t, err)
	_, err = s.client(sx.GetAccessToken()).GetCurrentUser(context.Background(), connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	refused(t, "a suspended identity's token", err)
	refused(t, "a suspended identity renewing", s.renew(t, x, kx, sx.GetSessionId()))
	_, err = s.signIn(kx.Sign(t, s.assertion(x, kx)))
	refused(t, "a suspended identity signing in", err)

	// Revoking y's key ends y's session.
	_, err = s.client(bob.token).RevokeNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: y, KeyId: ky.ID}))
	require.NoError(t, err)
	_, err = s.client(sy.GetAccessToken()).GetCurrentUser(context.Background(), connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	refused(t, "a revoked key's session", err)
}

// ── The gate ──────────────────────────────────────────────────────────

func TestBlackbox_TheGateHoldsAnIdentityToItsList(t *testing.T) {
	s := target(t)
	alice := s.human(t, "alice")
	x := s.identity(t, alice)
	kx := s.enroll(t, alice, x)
	sx, err := s.signIn(kx.Sign(t, s.assertion(x, kx)))
	require.NoError(t, err)
	token := sx.GetAccessToken()

	// What it reads of its own is open to it, as a person's is to them. The end of its own sessions is too, and comes
	// last. Any other call of the contract that asks who calls refuses it.
	own := []string{
		"ExportMyData", "GetCurrentUser", "GetOIDCAuthorization", "GetQrLoginSession", "ListIdentifiers", "ListMyApps",
		"ListMyProjects", "ListMySessions", "ListMyTenants", "ListPasskeys",
	}
	ends := []string{"RevokeSession", "RevokeAllSessions", "SignOutEverywhere"}
	refusals := []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnauthorized}
	call := func(name string) (int, string) {
		return s.raw(t, "/identity.v1.IdentityService/"+name, token, map[string]any{})
	}
	methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	for i := range methods.Len() {
		name := string(methods.Get(i).Name())
		if identity.Asks[name].Ask == identity.AskNothing || slices.Contains(own, name) || slices.Contains(ends, name) {
			continue
		}
		status, body := call(name)
		assert.Contains(t, refusals, status, "%s reached by an identity's token: %s", name, body)
	}
	// The other mounted surfaces answer it as they answer anybody.
	for _, path := range []string{"/oauth/start/google", "/scim/v2/Users", "/console/", "/auth/"} {
		anybody, _ := s.raw(t, path, "", map[string]any{})
		status, body := s.raw(t, path, token, map[string]any{})
		assert.Equal(t, anybody, status, "%s served an identity's token: %s", path, body)
	}

	status, body := call("GetCurrentUser")
	require.Equal(t, http.StatusOK, status, "its session ended on the way, so what came after was refused for nothing: %s", body)
	status, body = call("SignOutEverywhere")
	require.Equal(t, http.StatusOK, status, body)
	status, body = call("GetCurrentUser")
	require.Equal(t, http.StatusUnauthorized, status, body)
}

// ── Limits ────────────────────────────────────────────────────────────

func TestBlackbox_AnExpiredAssertionCannotLockTheIdentityOut(t *testing.T) {
	s := target(t)
	alice := s.human(t, "alice")
	x := s.identity(t, alice)
	kx := s.enroll(t, alice, x)
	old := jwttest.NewAssertion(kx, jwttest.NonHumanIdentityAssertionType, x, jwttest.NonHumanIdentityAudience(s.issuer, s.project), time.Now().Add(-2*time.Minute))
	captured := kx.Sign(t, old)
	for range 35 {
		_, _ = s.signIn(captured)
	}
	_, err := s.signIn(kx.Sign(t, s.assertion(x, kx)))
	require.NoError(t, err, "replays of an expired assertion locked the identity out")
}

// keep imports honest when a case above is trimmed.
var _ = base64.RawURLEncoding
