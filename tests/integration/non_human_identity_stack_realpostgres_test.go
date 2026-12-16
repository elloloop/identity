//go:build integration && realpostgres

package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passwords"
)

// nonHumanIdentityStack is the whole server (identityserver.New, as a
// deployment boots it) with non-human identities on, session revocation, a
// fixed issuer and the admin secret, plus a handle on its store. The
// phase-2 security suites drive it over the wire.
type nonHumanIdentityStack struct {
	*RedesignHarness
	// Client calls on the project's branded host, as AuthedClient does: the
	// default host is pinned to the env-configured default project, which
	// reads none of the project settings the suites write.
	Client identityconnectgen.IdentityServiceClient
	store  service.NonHumanIdentityRepository
	users  service.Repository
}

// AuthedClient is a client on the branded host carrying accessToken.
func (s *nonHumanIdentityStack) AuthedClient(accessToken string) identityconnectgen.IdentityServiceClient {
	return brandedClient(s.RedesignHarness, accessToken)
}

const nonHumanIdentityStackPassword = "Correct-Horse-Battery-Staple-9"

var nonHumanIdentityStackSeq atomic.Int64

func startNonHumanIdentityStack(t *testing.T, mutate ...func(*config.Config)) *nonHumanIdentityStack {
	t.Helper()
	return startNonHumanIdentityStackClocked(t, nil, mutate...)
}

func startNonHumanIdentityStackClocked(t *testing.T, now func() time.Time, mutate ...func(*config.Config)) *nonHumanIdentityStack {
	t.Helper()
	h := startRedesignHarnessClocked(t, now, func(c *config.Config) {
		enableNonHumanIdentities(c)
		// A session in a tenant, a human's or an identity's, needs tenant
		// selection: without it no token may name a tenant.
		c.TenantSelectionEnabled = true
		c.SessionCacheTTLSeconds = 0
		for _, m := range mutate {
			m(c)
		}
	})
	store, ok := h.Stores.users.(service.NonHumanIdentityRepository)
	if !ok {
		t.Fatalf("%T does not implement service.NonHumanIdentityRepository", h.Stores.users)
	}
	s := &nonHumanIdentityStack{RedesignHarness: h, Client: brandedClient(h, ""), store: store, users: h.Stores.users}
	s.projectConfig(t, nil)
	return s
}

// settings replaces the project's non_human_identities section, keeping the
// stack's baseline (projectConfig).
func (s *nonHumanIdentityStack) settings(t *testing.T, section map[string]any) {
	t.Helper()
	s.projectConfig(t, map[string]any{"non_human_identities": section})
}

// projectConfig replaces the project's config with sections over the
// stack's baseline: access open, and humans may create tenants, as the
// tenant cases do.
func (s *nonHumanIdentityStack) projectConfig(t *testing.T, sections map[string]any) {
	t.Helper()
	ctx := context.Background()
	_, version, err := s.Stores.controlPlane.GetProjectConfig(ctx, s.ProjectID)
	require.NoError(t, err)
	config := map[string]any{"access": map[string]any{"mode": "open"}, "tenants": map[string]any{"self_service": true}}
	for k, v := range sections {
		config[k] = v
	}
	raw, err := json.Marshal(config)
	require.NoError(t, err)
	_, _, err = s.Stores.controlPlane.UpdateProjectConfig(ctx, s.ProjectID, version, string(raw))
	require.NoError(t, err)
}

func (s *nonHumanIdentityStack) audience() string {
	return jwttest.NonHumanIdentityAudience(nonHumanIdentityIssuer, s.ProjectID)
}

// stackHuman is a human of the stack's project signed in over the wire.
type stackHuman struct {
	id, email, token string
	// refresh is the refresh token of the human's session: Logout ends the
	// session it names.
	refresh string
	// recoveryCodes are the one-time codes of the human's second factor,
	// when it has one: each completes one TOTP challenge.
	recoveryCodes []string
	client        identityconnectgen.IdentityServiceClient
}

// human makes a verified human of role in the project and signs it in, with
// a TOTP second factor proved on the session when secondFactor is set.
func (s *nonHumanIdentityStack) human(t *testing.T, label, role string, secondFactor bool) *stackHuman {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("%s-%d-%d@example.com", label, time.Now().UnixNano(), nonHumanIdentityStackSeq.Add(1))
	hash, err := passwords.Hash(nonHumanIdentityStackPassword)
	require.NoError(t, err)
	now := time.Now()
	id, err := s.users.CreateUser(ctx, &service.User{
		Email: email, EmailVerified: true, PasswordHash: hash, Status: service.StatusActive,
		Role: role, Kind: service.UserKindHuman, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	login, err := s.Client.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: nonHumanIdentityStackPassword}))
	require.NoError(t, err)
	token, refresh := login.Msg.GetAccessToken(), login.Msg.GetRefreshToken()
	var recoveryCodes []string
	if secondFactor {
		token, refresh, recoveryCodes = s.withSecondFactor(t, email, token)
	}
	return &stackHuman{id: id, email: email, token: token, refresh: refresh, recoveryCodes: recoveryCodes, client: s.AuthedClient(token)}
}

// withSecondFactor sets a TOTP second factor up for the human and signs in
// again proving it, returning the new session's access and refresh tokens and
// the factor's recovery codes.
func (s *nonHumanIdentityStack) withSecondFactor(t *testing.T, email, token string) (string, string, []string) {
	t.Helper()
	ctx := context.Background()
	client := s.AuthedClient(token)
	setup, err := client.BeginTotpSetup(ctx, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	require.NoError(t, err)
	_, err = client.VerifyTotpSetup(ctx, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now())}))
	require.NoError(t, err)
	challenge, err := s.Client.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: nonHumanIdentityStackPassword}))
	require.NoError(t, err)
	require.True(t, challenge.Msg.GetTotpRequired())
	signedIn, err := s.Client.VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: challenge.Msg.GetLoginChallengeId(),
		Code:             generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now().Add(30*time.Second)),
	}))
	require.NoError(t, err)
	return signedIn.Msg.GetAccessToken(), signedIn.Msg.GetRefreshToken(), setup.Msg.GetRecoveryCodes()
}

// identity creates a non-human identity owner owns, over the wire.
func (s *nonHumanIdentityStack) identity(t *testing.T, owner *stackHuman) string {
	t.Helper()
	res, err := owner.client.CreateNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "Build runner"}))
	require.NoError(t, err)
	return res.Msg.GetNonHumanIdentity().GetId()
}

// enroll stores key for identity straight in the store: setup, when the
// enrollment is not what a test is about.
func (s *nonHumanIdentityStack) enroll(t *testing.T, identity string, key *jwttest.AssertionKey) *jwttest.AssertionKey {
	t.Helper()
	alg := service.NonHumanIdentityKeyES256
	if key.Algorithm == jwttest.AssertionAlgEdDSA {
		alg = service.NonHumanIdentityKeyEdDSA
	}
	account, err := s.users.GetUser(context.Background(), identity)
	require.NoError(t, err)
	_, err = s.store.AddNonHumanIdentityKey(context.Background(), &service.NonHumanIdentityKey{
		ID: key.ID, IdentityID: identity, Name: "ci", Algorithm: alg, PublicKey: key.PublicKeyDER,
		CreatedBy: service.NonHumanIdentityKeyCreatedByOperator,
	}, account.OwnerUserID, time.Hour)
	require.NoError(t, err)
	return key
}

// newKey is a fresh ES256 key with an id no other test shares.
func newKey(t *testing.T) *jwttest.AssertionKey {
	t.Helper()
	return jwttest.NewES256AssertionKey(t, fmt.Sprintf("key-%d-%d", time.Now().UnixNano(), nonHumanIdentityStackSeq.Add(1)))
}

func (s *nonHumanIdentityStack) assertion(identity string, key *jwttest.AssertionKey) *jwttest.Assertion {
	return jwttest.NewAssertion(key, jwttest.NonHumanIdentityAssertionType, identity, s.audience(), time.Now())
}

func (s *nonHumanIdentityStack) signIn(token string) (*identitypb.NonHumanIdentitySessionToken, error) {
	res, err := s.Client.SignInNonHumanIdentity(context.Background(), connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: token}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetToken(), nil
}

func (s *nonHumanIdentityStack) mustSignIn(t *testing.T, identity string, key *jwttest.AssertionKey) *identitypb.NonHumanIdentitySessionToken {
	t.Helper()
	session, err := s.signIn(key.Sign(t, s.assertion(identity, key)))
	require.NoError(t, err)
	return session
}

func (s *nonHumanIdentityStack) renew(t *testing.T, identity string, key *jwttest.AssertionKey, sid string) (*identitypb.NonHumanIdentitySessionToken, error) {
	t.Helper()
	a := s.assertion(identity, key)
	a.Claims["sid"] = sid
	res, err := s.Client.RenewNonHumanIdentitySession(context.Background(), connect.NewRequest(&identitypb.RenewNonHumanIdentitySessionRequest{Assertion: key.Sign(t, a)}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetToken(), nil
}

// rotationTo is a rotation assertion of identity, signed by key, adding next.
func (s *nonHumanIdentityStack) rotationTo(t *testing.T, identity string, key, next *jwttest.AssertionKey) string {
	t.Helper()
	a := jwttest.NewAssertion(key, jwttest.NonHumanIdentityRotationType, identity, s.audience(), time.Now())
	a.Claims["new_key"] = map[string]any{"name": "next", "alg": next.Algorithm, "public_key": base64.RawURLEncoding.EncodeToString(next.PublicKeyDER)}
	return key.Sign(t, a)
}

func (s *nonHumanIdentityStack) rotate(token string) error {
	_, err := s.Client.RotateNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RotateNonHumanIdentityKeyRequest{Assertion: token}))
	return err
}

// rawCall is one Connect unary call by name with a JSON body and the given
// headers: what a test that walks the descriptor sends to each procedure.
type rawResult struct {
	status int
	code   string
	body   string
}

func (s *nonHumanIdentityStack) rawCall(t *testing.T, procedure string, body any, headers map[string]string) rawResult {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, s.BaseURL+procedure, bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := s.HTTP.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	out := rawResult{status: res.StatusCode, body: string(raw)}
	var envelope struct {
		Code string `json:"code"`
	}
	if res.StatusCode != http.StatusOK && json.Unmarshal(raw, &envelope) == nil {
		out.code = envelope.Code
	}
	return out
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func adminSecret(secret string) map[string]string {
	return map[string]string{middleware.AdminAPISecretHeader: secret}
}

// tokenClaims reads a token's claims without verifying it: the stack's
// signer is the server's own.
func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

// requireRefusedAs holds err to one of the codes.
func requireRefusedAs(t *testing.T, what string, err error, codes ...connect.Code) {
	t.Helper()
	require.Error(t, err, what)
	got := connect.CodeOf(err)
	for _, c := range codes {
		if got == c {
			return
		}
	}
	t.Fatalf("%s: code %v, want one of %v (%v)", what, got, codes, err)
}
