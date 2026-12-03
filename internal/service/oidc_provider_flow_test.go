package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	oidcProject   = "acme"
	oidcIssuer    = "https://id.example.test"
	oidcRedirect  = "https://dashboards.example.test/login/generic_oauth"
	oidcRequester = "192.0.2.10"
)

// oidcProjects is the control plane's record of each project's stored
// settings, as ResolveByID reads it.
type oidcProjects struct {
	mu   sync.Mutex
	byID map[string]service.ProjectOIDCProviderConfig
}

func (p *oidcProjects) ResolveByID(_ context.Context, id string) (*service.ResolvedProject, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	stored, ok := p.byID[id]
	if !ok {
		return nil, nil
	}
	return &service.ResolvedProject{ID: id, StorageScopeID: id, OIDCProvider: stored}, nil
}

func (p *oidcProjects) store(id string, section service.ProjectOIDCProviderConfig) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byID[id] = section
}

// oidcFlow is a project's OpenID Connect provider over the in-memory store,
// with one human and one confidential client.
type oidcFlow struct {
	projects *oidcProjects
	provider *service.OIDCProviderService
	auth     *service.AuthService
	store    service.Repository
	events   *delegationEvents
	ctx      context.Context
	human    *service.User
	client   *service.OIDCClient
	secret   string
	opened   int
}

func oidcFlowConfig() *config.Config {
	// #nosec G101 -- test configuration field names contain password/passkey labels.
	return &config.Config{
		DefaultTenantID: "test-tenant", DefaultProjectID: oidcProject, AuthAllowLocal: true,
		JWTExpirySeconds: 900, RefreshExpirySeconds: 604800,
		LoginMaxFailedAttempts: 5, LoginLockoutSeconds: 900, LoginChallengeExpirySeconds: 300,
		PasskeyRPID: "localhost", PasskeyRPName: "Test", PasskeyOrigin: "http://localhost:9002", PasskeyChallengeExpirySeconds: 300,
		QRLoginBaseURL: "http://localhost:9002", QRLoginExpirySeconds: 300, TOTPIssuer: "Test", PasswordResetExpirySeconds: 3600,
		JWTIssuer: oidcIssuer, RevocationMode: config.RevocationModeSession, OIDCProviderEnabled: true,
		JWTAudience: "https://api.example.test", JWTRequireAudience: true,
	}
}

func oidcScope(projectID string) *service.ProjectScope {
	return &service.ProjectScope{
		ProjectID: projectID, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen},
		OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true},
	}
}

func newOIDCFlow(t *testing.T, tune ...func(*config.Config)) *oidcFlow {
	t.Helper()
	cfg := oidcFlowConfig()
	for _, f := range tune {
		f(cfg)
	}
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	root := memory.New()
	events := &delegationEvents{}
	auth := service.NewAuthServiceWithOAuth(root, cfg, jwttest.NewSigner(t, "test-kid"), passkeysSvc,
		audit.NewLogger(events, oidcProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil)
	groups := service.NewGroupService(root, oidcProject, audit.NewLogger(events, oidcProject, zap.NewNop()), zap.NewNop())
	projects := &oidcProjects{byID: map[string]service.ProjectOIDCProviderConfig{oidcProject: {Enabled: true}}}
	provider, err := service.NewOIDCProviderService(auth, root, projects, groups, nil)
	require.NoError(t, err)
	f := &oidcFlow{projects: projects, provider: provider, auth: auth, store: root.WithProject(oidcProject), events: events, ctx: service.WithProjectScope(context.Background(), oidcScope(oidcProject))}
	f.human = f.seedUser(t, &service.User{Email: "alice@example.test", Name: "Alice", Username: "alice", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman, EmailVerified: true})
	f.client, f.secret, err = provider.CreateClient(f.ctx, "operator", service.OIDCClientConfidential, service.OIDCClientSettings{
		Name: "Acme dashboards", RedirectURIs: []string{oidcRedirect}, Scopes: []string{"openid", "profile", "email", "groups", "roles"},
		RequirePKCE: false, RequireConsent: true,
	})
	require.NoError(t, err)
	return f
}

func (f *oidcFlow) seedUser(t *testing.T, u *service.User) *service.User {
	t.Helper()
	id, err := f.store.CreateUser(f.ctx, u)
	require.NoError(t, err)
	got, err := f.store.GetUser(f.ctx, id)
	require.NoError(t, err)
	return got
}

// signedIn is userID signed in agoSec seconds ago in a session of its own.
// A request takes only a sign-in made at or after it, so a test signs in
// after it starts the request it answers.
func (f *oidcFlow) signedIn(t *testing.T, userID string, agoSec int64) service.OIDCHuman {
	t.Helper()
	return f.signedInAt(t, userID, time.Now().Add(-time.Duration(agoSec)*time.Second))
}

// signedInAt is userID signed in at at, in a session of its own.
func (f *oidcFlow) signedInAt(t *testing.T, userID string, at time.Time) service.OIDCHuman {
	t.Helper()
	f.opened++
	sid := "session-" + strconv.Itoa(f.opened)
	_, err := f.store.CreateSession(f.ctx, &service.SessionRecord{SID: sid, UserID: userID, CreatedAtMs: at.UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	return service.OIDCHuman{UserID: userID, SignIn: service.SessionSignIn{SessionID: sid, AuthTimeSec: at.Unix()}}
}

func (f *oidcFlow) start(t *testing.T, mutate func(*service.OIDCAuthorizationRequest)) string {
	t.Helper()
	req := service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid profile email groups roles", State: "s", Nonce: "n", ClientIP: oidcRequester}
	if mutate != nil {
		mutate(&req)
	}
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	page, err := f.provider.StartAuthorization(f.ctx, client, req, oidcRedirect)
	require.NoError(t, err)
	target, err := url.Parse(page)
	require.NoError(t, err)
	require.Equal(t, oidcIssuer+service.OIDCSignInPagePath, target.Scheme+"://"+target.Host+target.Path, "the request was refused: %s", page)
	return target.Query().Get("request_id")
}

func (f *oidcFlow) approve(t *testing.T, human service.OIDCHuman, id string) string {
	t.Helper()
	view, err := f.provider.GetAuthorization(f.ctx, human, id)
	require.NoError(t, err)
	redirect, err := f.provider.DecideAuthorization(f.ctx, human, id, view.Authorization.Revision, true)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	return target.Query().Get("code")
}

func (f *oidcFlow) redeem(t *testing.T, code string) *service.OIDCTokens {
	t.Helper()
	tokens, err := f.provider.RedeemCode(f.ctx, f.client, code, oidcRedirect, "")
	require.NoError(t, err)
	return tokens
}

func TestOIDCProvider_NonHumanIdentityGetsNoInteractiveLogin(t *testing.T) {
	f := newOIDCFlow(t)
	identity := f.seedUser(t, &service.User{Name: "Builder", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: f.human.ID})
	id := f.start(t, nil)
	caller := f.signedIn(t, identity.ID, 0)
	_, err := f.provider.GetAuthorization(f.ctx, caller, id)
	require.ErrorIs(t, err, service.ErrNonHumanIdentitySignIn)
	_, err = f.provider.DecideAuthorization(f.ctx, caller, id, 1, true)
	require.ErrorIs(t, err, service.ErrNonHumanIdentitySignIn)
	require.NotEmpty(t, f.events.actorsOf(audit.EventNonHumanIdentityInteractiveSignInRefused))
}

func TestOIDCProvider_AnonymousAccountIsRefused(t *testing.T) {
	f := newOIDCFlow(t)
	anonymous := f.seedUser(t, &service.User{Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman, IsAnonymous: true})
	id := f.start(t, nil)
	_, err := f.provider.GetAuthorization(f.ctx, f.signedIn(t, anonymous.ID, 0), id)
	require.ErrorIs(t, err, service.ErrPermissionDenied)
}

func TestOIDCProvider_SessionMustBeTheHumansLiveRecentOne(t *testing.T) {
	f := newOIDCFlow(t)
	other := f.seedUser(t, &service.User{Email: "bob@example.test", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman, EmailVerified: true})
	id := f.start(t, nil)

	live := f.signedIn(t, f.human.ID, 0)
	_, err := f.provider.GetAuthorization(f.ctx, live, id)
	require.NoError(t, err, "the control: a live session signed in now")

	revoked := f.signedIn(t, f.human.ID, 0)
	require.NoError(t, f.store.RevokeSession(f.ctx, revoked.SignIn.SessionID, time.Now().UnixMilli()))
	borrowed := f.signedIn(t, other.ID, 0)
	borrowed.UserID = f.human.ID
	for name, caller := range map[string]service.OIDCHuman{
		"revoked session":          revoked,
		"another account's":        borrowed,
		"no session":               {UserID: f.human.ID, SignIn: service.SessionSignIn{AuthTimeSec: time.Now().Unix()}},
		"older than the project's": f.signedIn(t, f.human.ID, 301),
		"no sign-in time":          {UserID: f.human.ID, SignIn: service.SessionSignIn{SessionID: live.SignIn.SessionID}},
		"from the future":          {UserID: f.human.ID, SignIn: service.SessionSignIn{SessionID: live.SignIn.SessionID, AuthTimeSec: time.Now().Unix() + 3600}},
	} {
		_, err := f.provider.GetAuthorization(f.ctx, caller, id)
		require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, name)
	}
}

// A sign-in made at or after a request must still be recent when the human
// decides: within the project's window, shortened by max_age. The test moves
// the service's clock instead of waiting.
func TestOIDCProvider_MaxAgeAndPromptLoginShortenTheWindow(t *testing.T) {
	f := newOIDCFlow(t)
	now := time.Now()
	f.auth.WithClock(func() time.Time { return now })

	short := f.start(t, func(r *service.OIDCAuthorizationRequest) { r.MaxAge = "60" })
	early := f.signedInAt(t, f.human.ID, now)
	now = now.Add(90 * time.Second)
	_, err := f.provider.GetAuthorization(f.ctx, early, short)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "max_age shortens the project's window")
	_, err = f.provider.GetAuthorization(f.ctx, f.signedInAt(t, f.human.ID, now.Add(-30*time.Second)), short)
	require.NoError(t, err)

	login := f.start(t, func(r *service.OIDCAuthorizationRequest) { r.Prompt = "login" })
	_, err = f.provider.GetAuthorization(f.ctx, f.signedInAt(t, f.human.ID, now.Add(-time.Second)), login)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "prompt=login takes only a sign-in made after the request")
	_, err = f.provider.GetAuthorization(f.ctx, f.signedInAt(t, f.human.ID, now), login)
	require.NoError(t, err)

	f.projects.store(oidcProject, service.ProjectOIDCProviderConfig{Enabled: true, SignInMaxAgeSeconds: 900})
	wide := f.start(t, nil)
	signedIn := f.signedInAt(t, f.human.ID, now)
	now = now.Add(500 * time.Second)
	_, err = f.provider.GetAuthorization(f.ctx, signedIn, wide)
	require.NoError(t, err, "the project's oidc_provider.sign_in_max_age_seconds sets the window")
}

func TestOIDCProvider_RecoverySessionUnderTheHoldRuleIsRefused(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	human := f.signedIn(t, f.human.ID, 0)
	human.SignIn.AMR = []string{service.AMRRecoveryEmail}
	_, err := f.provider.GetAuthorization(f.ctx, human, id)
	require.ErrorIs(t, err, service.ErrRecoverySession, "a recovery session that cannot name its address decides nothing")
}

func TestOIDCProvider_ProjectSignInRulesApply(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	closed := service.WithProjectScope(context.Background(), &service.ProjectScope{
		ProjectID: oidcProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeClosed},
		OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true},
	})
	_, err := f.provider.GetAuthorization(closed, f.signedIn(t, f.human.ID, 0), id)
	require.ErrorIs(t, err, service.ErrAccessNotAllowed, "the access mode admits the human now, not at sign-in")

	suspended := f.seedUser(t, &service.User{Email: "carol@example.test", Role: service.RoleMember, Status: "suspended", Kind: service.UserKindHuman, EmailVerified: true})
	_, err = f.provider.GetAuthorization(f.ctx, f.signedIn(t, suspended.ID, 0), id)
	require.Error(t, err)
}

func TestOIDCProvider_UnverifiedEmailIsRefusedWhereRequired(t *testing.T) {
	f := newOIDCFlow(t, func(c *config.Config) { c.AuthRequireVerifiedEmail = true })
	unverified := f.seedUser(t, &service.User{Email: "dave@example.test", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman})
	id := f.start(t, nil)
	_, err := f.provider.GetAuthorization(f.ctx, f.signedIn(t, unverified.ID, 0), id)
	require.ErrorIs(t, err, service.ErrEmailVerificationRequired)
}

func TestOIDCProvider_TokensAndClaims(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	tokens := f.redeem(t, f.approve(t, f.signedIn(t, f.human.ID, 0), id))
	claims, err := f.provider.UserInfo(f.ctx, tokens.AccessToken)
	require.NoError(t, err)
	require.Equal(t, f.human.ID, claims.Subject)
	require.Equal(t, "alice", claims.PreferredUsername)
	require.Equal(t, "alice@example.test", claims.Email)
	require.True(t, claims.EmailVerified)
	require.Equal(t, []string{}, claims.Groups, "a granted list claim is a list, empty when there are none")
	require.Equal(t, service.RoleMember, claims.Role)
	require.Empty(t, claims.Tenants)
	require.NotNil(t, claims.Tenants, "a granted list claim is a list")
	require.NotEmpty(t, f.events.actorsOf(audit.EventOIDCTokenIssued))
	require.NotEmpty(t, f.events.actorsOf(audit.EventOIDCAuthorizationDecided))
}

func TestOIDCProvider_TokenAndCodeStayInTheirProject(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	code := f.approve(t, f.signedIn(t, f.human.ID, 0), id)
	otherScope := oidcScope("other")
	otherScope.PrimaryAuthDomain = "login.other.example.test"
	other := service.WithProjectScope(context.Background(), otherScope)
	_, err := f.provider.RedeemCode(other, f.client, code, oidcRedirect, "")
	require.ErrorIs(t, err, service.ErrOIDCGrant, "a code is unknown in another project")
	tokens := f.redeem(t, code)
	_, err = f.provider.UserInfo(other, tokens.AccessToken)
	require.ErrorIs(t, err, service.ErrOIDCGrant, "an access token is unknown in another project")
	_, err = f.provider.AuthorizationClient(other, f.client.ID, oidcRedirect)
	require.ErrorIs(t, err, service.ErrInvalidArgument, "a client is unknown in another project")
}

func TestOIDCProvider_IssuerIsTheProjectsAuthDomainNeverTheRequest(t *testing.T) {
	f := newOIDCFlow(t)
	origin, err := f.provider.Origin(f.ctx)
	require.NoError(t, err)
	require.Equal(t, oidcIssuer, origin, "the default project with no auth domain serves on GATEWAY_JWT_ISSUER")
	issuer, err := f.provider.Issuer(f.ctx)
	require.NoError(t, err)
	require.Equal(t, oidcIssuer+"/oidc", issuer, "under /oidc")
	require.NotEqual(t, oidcIssuer, issuer, "never the access tokens' issuer, so a verifier pinning it refuses every ID token")

	branded := oidcScope("branded")
	branded.PrimaryAuthDomain = "login.acme.example.test"
	brandedCtx := service.WithProjectScope(context.Background(), branded)
	origin, err = f.provider.Origin(brandedCtx)
	require.NoError(t, err)
	require.Equal(t, "https://login.acme.example.test", origin)
	issuer, err = f.provider.Issuer(brandedCtx)
	require.NoError(t, err)
	require.Equal(t, "https://login.acme.example.test/oidc", issuer)
	require.NotEqual(t, oidcIssuer, issuer)
	doc, err := f.provider.Discovery(brandedCtx)
	require.NoError(t, err)
	require.Equal(t, issuer, doc.Issuer)
	require.Equal(t, "https://login.acme.example.test/oidc/authorize", doc.AuthorizationEndpoint)
	require.Equal(t, "https://login.acme.example.test/.well-known/jwks.json", doc.JWKSURI, "the service's own key set")

	for name, scope := range map[string]*service.ProjectScope{
		"another project with no auth domain": oidcScope("plain"),
		"a project that has not opted in":     {ProjectID: "x", PrimaryAuthDomain: "login.acme.example.test"},
		"an auth domain with a path":          {ProjectID: "x", PrimaryAuthDomain: "evil.example.test/a", OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true}},
		"an auth domain with user info":       {ProjectID: "x", PrimaryAuthDomain: "a@evil.example.test", OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true}},
	} {
		_, err := f.provider.Issuer(service.WithProjectScope(context.Background(), scope))
		require.ErrorIs(t, err, service.ErrOIDCProviderDisabled, name)
	}
}

func TestOIDCProvider_SecretsAreWriteOnlyAndRotate(t *testing.T) {
	f := newOIDCFlow(t)
	require.True(t, strings.HasPrefix(f.secret, "oidcs_"))
	require.GreaterOrEqual(t, len(f.secret), 50, "at least 256 bits of base32")
	stored, err := f.store.(service.OIDCProviderRepository).GetOIDCClient(f.ctx, f.client.ID)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(f.secret))
	require.Equal(t, hex.EncodeToString(digest[:]), stored.SecretHash, "only the digest is kept")
	got, err := f.provider.GetClient(f.ctx, f.client.ID)
	require.NoError(t, err)
	require.NotContains(t, got.SecretHash, f.secret)

	_, err = f.provider.AuthenticateClient(f.ctx, f.client.ID, f.secret)
	require.NoError(t, err)
	rotated, fresh, err := f.provider.RotateClientSecret(f.ctx, "operator", f.client.ID, f.client.Revision)
	require.NoError(t, err)
	require.NotEqual(t, f.secret, fresh)
	_, err = f.provider.AuthenticateClient(f.ctx, f.client.ID, f.secret)
	require.ErrorIs(t, err, service.ErrUnauthenticated, "the old secret stops at once")
	_, err = f.provider.AuthenticateClient(f.ctx, f.client.ID, fresh)
	require.NoError(t, err)
	_, _, err = f.provider.RotateClientSecret(f.ctx, "operator", f.client.ID, f.client.Revision)
	require.ErrorIs(t, err, service.ErrOIDCClientRevision, "a rotation names the revision it read")
	require.Equal(t, f.client.Revision+1, rotated.Revision)

	public, secret, err := f.provider.CreateClient(f.ctx, "operator", service.OIDCClientPublic, service.OIDCClientSettings{
		Name: "Acme app", RedirectURIs: []string{"http://127.0.0.1/cb"}, Scopes: []string{"openid"}, RequirePKCE: true,
	})
	require.NoError(t, err)
	require.Empty(t, secret)
	_, _, err = f.provider.RotateClientSecret(f.ctx, "operator", public.ID, public.Revision)
	require.ErrorIs(t, err, service.ErrOIDCPublicClientHasNoSecret)
	require.Len(t, f.events.actorsOf(audit.EventOIDCClientCreated), 2)
	require.Equal(t, []string{"operator"}, f.events.actorsOf(audit.EventOIDCClientSecretRotated))
}

func TestOIDCProvider_ClientSettingsAreValidated(t *testing.T) {
	f := newOIDCFlow(t)
	base := service.OIDCClientSettings{Name: "Acme", RedirectURIs: []string{oidcRedirect}, Scopes: []string{"openid"}, RequirePKCE: true}
	for name, mutate := range map[string]func(*service.OIDCClientSettings){
		"wildcard redirect":       func(s *service.OIDCClientSettings) { s.RedirectURIs = []string{"https://*.example.test/cb"} },
		"http redirect":           func(s *service.OIDCClientSettings) { s.RedirectURIs = []string{"http://app.example.test/cb"} },
		"fragment redirect":       func(s *service.OIDCClientSettings) { s.RedirectURIs = []string{oidcRedirect + "#x"} },
		"no redirect":             func(s *service.OIDCClientSettings) { s.RedirectURIs = nil },
		"no openid":               func(s *service.OIDCClientSettings) { s.Scopes = []string{"email"} },
		"offline_access":          func(s *service.OIDCClientSettings) { s.Scopes = []string{"openid", "offline_access"} },
		"blank name":              func(s *service.OIDCClientSettings) { s.Name = " " },
		"long access token":       func(s *service.OIDCClientSettings) { s.AccessTokenSeconds = 3601 },
		"short id token":          func(s *service.OIDCClientSettings) { s.IDTokenSeconds = 30 },
		"bad post-logout":         func(s *service.OIDCClientSettings) { s.PostLogoutRedirectURIs = []string{"javascript:alert(1)"} },
		"public without PKCE":     func(s *service.OIDCClientSettings) { s.RequirePKCE = false },
		"control characters name": func(s *service.OIDCClientSettings) { s.Name = "a\x00b" },
	} {
		settings := base
		settings.RedirectURIs = append([]string(nil), base.RedirectURIs...)
		mutate(&settings)
		_, _, err := f.provider.CreateClient(f.ctx, "operator", service.OIDCClientPublic, settings)
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	_, _, err := f.provider.CreateClient(f.ctx, "operator", "", base)
	require.ErrorIs(t, err, service.ErrInvalidArgument, "a client has a type")
}

func TestOIDCProvider_OffRefusesEverything(t *testing.T) {
	f := newOIDCFlow(t)
	off := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: "plain"})
	_, err := f.provider.Discovery(off)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)
	_, err = f.provider.AuthorizationClient(off, f.client.ID, oidcRedirect)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)
	_, err = f.provider.AuthenticateClient(off, f.client.ID, f.secret)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)
	_, err = f.provider.UserInfo(off, "oidca_x")
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)

	_, err = service.NewOIDCProviderService(f.auth, memory.New(), f.projects, nil, nil)
	require.NoError(t, err)
	_, err = service.NewOIDCProviderService(f.auth, memory.New(), nil, nil, nil)
	require.Error(t, err, "the provider needs the control plane's settings")
	cfg := oidcFlowConfig()
	cfg.RevocationMode = config.RevocationModeTTL
	require.Error(t, cfg.ValidateOIDCProvider(), "the provider needs session revocation")
}

func TestOIDCProvider_ReusedCodeIsAuditedAndRevokes(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	code := f.approve(t, f.signedIn(t, f.human.ID, 0), id)
	tokens := f.redeem(t, code)
	_, err := f.provider.RedeemCode(f.ctx, f.client, code, oidcRedirect, "")
	require.ErrorIs(t, err, service.ErrOIDCGrant)
	_, err = f.provider.UserInfo(f.ctx, tokens.AccessToken)
	require.True(t, errors.Is(err, service.ErrOIDCGrant))
	require.Equal(t, []string{f.human.ID}, f.events.actorsOf(audit.EventOIDCCodeReused))
}

// A denial is a decision about the request as much as an approval is, so it
// is the admitted human's alone (ADR-0026 §5): holding the request id and a
// project token is not enough to refuse it. Nobody else ends the request:
// not a human the project refuses, not one whose session is gone, not a
// caller with no session at all. The admitted human denies it, with no
// revision needed.
func TestOIDCProvider_OnlyTheAdmittedHumanDenies(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	refused := f.seedUser(t, &service.User{Email: "erin@example.test", Role: service.RoleMember, Status: "suspended", Kind: service.UserKindHuman, EmailVerified: true})
	_, err := f.provider.DecideAuthorization(f.ctx, f.signedIn(t, refused.ID, 0), id, 0, false)
	require.Error(t, err, "a human the project refuses")

	ended := f.signedIn(t, f.human.ID, 0)
	require.NoError(t, f.store.RevokeSession(f.ctx, ended.SignIn.SessionID, time.Now().UnixMilli()))
	_, err = f.provider.DecideAuthorization(f.ctx, ended, id, 0, false)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "a signed-out session")

	_, err = f.provider.DecideAuthorization(f.ctx, service.OIDCHuman{UserID: f.human.ID}, id, 0, false)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "no session at all")

	stale := f.signedIn(t, f.human.ID, 3600)
	_, err = f.provider.DecideAuthorization(f.ctx, stale, id, 0, false)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "a sign-in too old to decide")

	view, err := f.provider.GetAuthorization(f.ctx, f.signedIn(t, f.human.ID, 0), id)
	require.NoError(t, err)
	require.Equal(t, service.OIDCAuthorizationPending, view.Authorization.Status, "none of them ended the request")

	human := f.signedIn(t, f.human.ID, 0)
	redirect, err := f.provider.DecideAuthorization(f.ctx, human, id, 0, false)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	require.Equal(t, "access_denied", target.Query().Get("error"))
	require.Empty(t, target.Query().Get("code"))
	_, err = f.provider.DecideAuthorization(f.ctx, human, id, 1, true)
	require.ErrorIs(t, err, service.ErrNotFound, "the refusal is final")
}

// The default project is governed by its stored oidc_provider section, as
// every project is. The scope the default pin builds from the environment
// (here, one that says the provider is on with every default) decides
// nothing: the stored caps hold, and the stored switch turns it off.
func TestOIDCProvider_TheDefaultProjectsStoredSettingsGovern(t *testing.T) {
	f := newOIDCFlow(t)
	require.True(t, f.provider.Enabled(f.ctx))

	f.projects.store(oidcProject, service.ProjectOIDCProviderConfig{Enabled: true, MaxAccessTokenSeconds: 120})
	first := f.start(t, nil)
	tokens := f.redeem(t, f.approve(t, f.signedIn(t, f.human.ID, 0), first))
	require.LessOrEqual(t, tokens.ExpiresIn, uint64(120), "the stored token cap")

	now := time.Now()
	f.auth.WithClock(func() time.Time { return now })
	f.projects.store(oidcProject, service.ProjectOIDCProviderConfig{Enabled: true, SignInMaxAgeSeconds: 60})
	windowed := f.start(t, nil)
	signedIn := f.signedInAt(t, f.human.ID, now)
	now = now.Add(90 * time.Second)
	_, err := f.provider.GetAuthorization(f.ctx, signedIn, windowed)
	require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "the stored sign-in window")

	id := f.start(t, nil)
	f.projects.store(oidcProject, service.ProjectOIDCProviderConfig{})
	require.False(t, f.provider.Enabled(f.ctx), "the stored switch turns it off")
	_, err = f.provider.Discovery(f.ctx)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)
	_, err = f.provider.AuthenticateClient(f.ctx, f.client.ID, f.secret)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled)
	_, err = f.provider.GetAuthorization(f.ctx, f.signedIn(t, f.human.ID, 0), id)
	require.ErrorIs(t, err, service.ErrOIDCProviderDisabled, "a request made before it was turned off")
}

// The hosted page belongs to the project of the host it is served on. A
// project a presented key chose is refused, so a page on one project's host
// cannot be made to show and decide another project's request, and another
// project's request id is not found under this one.
func TestOIDCProvider_TheHostedPageTakesNoProjectKey(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.start(t, nil)
	human := f.signedIn(t, f.human.ID, 0)

	byKey := oidcScope(oidcProject)
	byKey.ResolvedByCredential = true
	keyed := service.WithProjectScope(context.Background(), byKey)
	_, err := f.provider.GetAuthorization(keyed, human, id)
	require.ErrorIs(t, err, service.ErrNotFound)
	for _, approve := range []bool{true, false} {
		_, err = f.provider.DecideAuthorization(keyed, human, id, 1, approve)
		require.ErrorIs(t, err, service.ErrNotFound)
	}

	other := oidcScope("beta")
	other.PrimaryAuthDomain = "login.beta.example.test"
	_, err = f.provider.GetAuthorization(service.WithProjectScope(context.Background(), other), human, id)
	require.ErrorIs(t, err, service.ErrNotFound, "another project's request")

	_, err = f.provider.GetAuthorization(f.ctx, human, id)
	require.NoError(t, err, "the request on its own project's host")
}

// max_age is bounded at a year: a larger one, which would overflow the
// sign-in window and fail every sign-in, is refused to the relying party.
func TestOIDCProvider_MaxAgeIsBounded(t *testing.T) {
	f := newOIDCFlow(t)
	const year = 365 * 24 * 60 * 60
	id := f.start(t, func(r *service.OIDCAuthorizationRequest) { r.MaxAge = strconv.Itoa(year) })
	_, err := f.provider.GetAuthorization(f.ctx, f.signedIn(t, f.human.ID, 0), id)
	require.NoError(t, err, "a year is allowed, and the project's window still applies")

	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	for _, maxAge := range []string{strconv.Itoa(year + 1), "9223372036854775807", "-1", "1e3"} {
		page, err := f.provider.StartAuthorization(f.ctx, client, service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid", State: "s", MaxAge: maxAge, ClientIP: oidcRequester}, oidcRedirect)
		require.NoError(t, err)
		target, err := url.Parse(page)
		require.NoError(t, err)
		require.Equal(t, "invalid_request", target.Query().Get("error"), maxAge)
	}
}

// A state longer than the provider bounds is refused where it arrived: the
// refusal is not redirected, since it would have to carry the state back.
func TestOIDCProvider_AnOversizedStateIsNotSentBack(t *testing.T) {
	f := newOIDCFlow(t)
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	page, err := f.provider.StartAuthorization(f.ctx, client, service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid", State: strings.Repeat("s", 1025), ClientIP: oidcRequester}, oidcRedirect)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	require.Empty(t, page)
}

// A client's requests awaiting a decision are bounded, so requests anyone
// can make cannot grow the store without end. Past the bound the relying
// party is told to try later, whoever asks.
func TestOIDCProvider_PendingRequestsPerClientAreBounded(t *testing.T) {
	f := newOIDCFlow(t)
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	request := service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid", State: "s"}
	for i := range service.MaxOIDCPendingAuthorizationsPerClient {
		// Each address keeps within its own share, so only the client's
		// bound can refuse.
		request.ClientIP = "10.0." + strconv.Itoa(i/service.MaxOIDCPendingAuthorizationsPerRequester) + ".1"
		_, err := f.provider.StartAuthorization(f.ctx, client, request, oidcRedirect)
		require.NoError(t, err)
	}
	request.ClientIP = "198.51.100.1"
	requireTemporarilyUnavailable(t, f, client, request)
}

// One address's share of a client's pending requests is bounded well below
// the client's own bound, so a few addresses cannot fill it and turn away
// every other human's sign-in. An IPv6 caller is one requester for its
// whole /64.
func TestOIDCProvider_PendingRequestsPerRequesterAreBounded(t *testing.T) {
	f := newOIDCFlow(t)
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	request := service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid", State: "s"}
	for i := range service.MaxOIDCPendingAuthorizationsPerRequester {
		request.ClientIP = "2001:db8:1:2::" + strconv.FormatInt(int64(i+1), 16)
		_, err := f.provider.StartAuthorization(f.ctx, client, request, oidcRedirect)
		require.NoError(t, err)
	}
	request.ClientIP = "2001:db8:1:2:ffff::1"
	requireTemporarilyUnavailable(t, f, client, request)

	request.ClientIP = "2001:db8:1:3::1"
	page, err := f.provider.StartAuthorization(f.ctx, client, request, oidcRedirect)
	require.NoError(t, err)
	target, err := url.Parse(page)
	require.NoError(t, err)
	require.Equal(t, oidcIssuer+service.OIDCSignInPagePath, target.Scheme+"://"+target.Host+target.Path, "another requester still signs in")
}

// A request whose address the server did not resolve is refused, never
// charged to a requester budget that every such request would share.
func TestOIDCProvider_ARequestWithNoAddressIsRefused(t *testing.T) {
	f := newOIDCFlow(t)
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	page, err := f.provider.StartAuthorization(f.ctx, client, service.OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid", State: "s"}, oidcRedirect)
	require.ErrorIs(t, err, service.ErrServiceUnavailable)
	require.Empty(t, page)
}

func requireTemporarilyUnavailable(t *testing.T, f *oidcFlow, client *service.OIDCClient, request service.OIDCAuthorizationRequest) {
	t.Helper()
	page, err := f.provider.StartAuthorization(f.ctx, client, request, oidcRedirect)
	require.NoError(t, err)
	target, err := url.Parse(page)
	require.NoError(t, err)
	require.Equal(t, oidcRedirect, target.Scheme+"://"+target.Host+target.Path)
	require.Equal(t, "temporarily_unavailable", target.Query().Get("error"))
	require.Equal(t, "s", target.Query().Get("state"))
	require.Empty(t, target.Query().Get("code"))
}

// oldHintSession is a live session of the flow's human whose ID token was
// issued outside the immediate logout window, so a sign-out by it needs
// the human's confirmation. It returns the hint and the access token issued
// with it; the service's clock is left at now.
func (f *oidcFlow) oldHintSession(t *testing.T) (hint, accessToken string) {
	t.Helper()
	now := time.Now()
	issued := now.Add(-6 * time.Minute)
	clock := issued
	f.auth.WithClock(func() time.Time { return clock })
	id := f.start(t, nil)
	tokens := f.redeem(t, f.approve(t, f.signedInAt(t, f.human.ID, issued), id))
	clock = now
	return tokens.IDToken, tokens.AccessToken
}

// An old hint on its own ends nothing: the confirmation it is answered with
// ends the session only for the ticket and the browser secret together,
// the one the page's browser was given. Neither alone, nor the ticket with
// another browser's secret, ends anything.
func TestOIDCProvider_ASignOutConfirmationIsBoundToItsBrowser(t *testing.T) {
	f := newOIDCFlow(t)
	hint, access := f.oldHintSession(t)
	result, err := f.provider.EndSession(f.ctx, service.OIDCEndSession{IDTokenHint: hint, State: "bye"})
	require.NoError(t, err)
	require.NotNil(t, result.Confirm, "an old hint asks the human")
	confirm := *result.Confirm
	require.NotEmpty(t, confirm.Browser)
	require.NotContains(t, confirm.Ticket, confirm.Browser, "the ticket carries only the secret's digest")
	_, err = f.provider.UserInfo(f.ctx, access)
	require.NoError(t, err, "asking ends nothing")

	other, err := f.provider.EndSession(f.ctx, service.OIDCEndSession{IDTokenHint: hint})
	require.NoError(t, err)
	require.NotEqual(t, confirm.Browser, other.Confirm.Browser, "each page's browser gets its own secret")
	for name, browser := range map[string]string{
		"no browser secret":         "",
		"another page's secret":     other.Confirm.Browser,
		"a secret that was guessed": confirm.Browser + "x",
	} {
		_, err := f.provider.ConfirmEndSession(f.ctx, service.OIDCEndSessionConfirm{Ticket: confirm.Ticket, Browser: browser, ClientID: confirm.ClientID})
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	_, err = f.provider.UserInfo(f.ctx, access)
	require.NoError(t, err, "no refused confirmation ended the session")

	target, err := f.provider.ConfirmEndSession(f.ctx, service.OIDCEndSessionConfirm{Ticket: confirm.Ticket, Browser: confirm.Browser, ClientID: confirm.ClientID, State: "bye"})
	require.NoError(t, err)
	require.Equal(t, oidcIssuer+service.OIDCSignedOutPagePath, target)
	_, err = f.provider.UserInfo(f.ctx, access)
	require.ErrorIs(t, err, service.ErrOIDCGrant, "the confirmation ended the session")
}

// End-session puts state and post_logout_redirect_uri in a page or a
// redirect, so each is held to the bound the authorization request holds it
// to, and an oversized one is refused without being repeated.
func TestOIDCProvider_EndSessionBoundsWhatItEchoes(t *testing.T) {
	f := newOIDCFlow(t)
	hint, _ := f.oldHintSession(t)
	longState := strings.Repeat("s", 1025)
	longRedirect := "https://dashboards.example.test/" + strings.Repeat("r", 2048)
	for name, req := range map[string]service.OIDCEndSession{
		"a long state with no hint":    {State: longState},
		"a long redirect with no hint": {PostLogoutRedirectURI: longRedirect},
		"a long state with a hint":     {IDTokenHint: hint, State: longState},
		"a long redirect with a hint":  {IDTokenHint: hint, PostLogoutRedirectURI: longRedirect},
	} {
		result, err := f.provider.EndSession(f.ctx, req)
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
		require.Nil(t, result, name)
		require.NotContains(t, err.Error(), strings.Repeat("s", 64), name)
		require.NotContains(t, err.Error(), strings.Repeat("r", 64), name)
	}
	result, err := f.provider.EndSession(f.ctx, service.OIDCEndSession{IDTokenHint: hint, State: strings.Repeat("s", 1024)})
	require.NoError(t, err, "a state at the bound is taken")
	confirm := *result.Confirm
	for name, req := range map[string]service.OIDCEndSessionConfirm{
		"a long state":    {State: longState},
		"a long redirect": {PostLogoutRedirectURI: longRedirect},
	} {
		req.Ticket, req.Browser, req.ClientID = confirm.Ticket, confirm.Browser, confirm.ClientID
		target, err := f.provider.ConfirmEndSession(f.ctx, req)
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
		require.Empty(t, target, name)
	}
}
