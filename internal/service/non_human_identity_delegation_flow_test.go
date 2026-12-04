package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	delegationProject  = "acme"
	delegationIssuer   = "https://id.example.test"
	delegationResource = "https://api.example.test/v1"
	delegationRedirect = "http://127.0.0.1/callback"
	delegationScope    = "files.read"
	delegationProduct  = "acme-files"
	delegationSecret   = "resource-secret"
	delegationState    = "state-1"
)

// delegationEvents keeps the audit events written to it, by event type.
type delegationEvents struct {
	mu     sync.Mutex
	events []string
	actors map[string][]string
}

func (w *delegationEvents) ExecuteAtomic(_ context.Context, _, _ string, ops []graph.Operation) (*graph.CommitResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.actors == nil {
		w.actors = map[string][]string{}
	}
	for _, op := range ops {
		event, ok := op.Data["1"].(string)
		if !ok {
			continue
		}
		actor, _ := op.Data["2"].(string)
		w.events = append(w.events, event)
		w.actors[event] = append(w.actors[event], actor)
	}
	return &graph.CommitResult{}, nil
}

// actorsOf is who each event of the type was recorded for, in order.
func (w *delegationEvents) actorsOf(event audit.EventType) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.actors[string(event)]...)
}

// delegation is a project's delegated-access service over the in-memory store,
// with a human who owns a non-human identity and a client registered to ask
// for access to the project's one resource.
type delegation struct {
	svc    *service.NonHumanIdentityDelegationService
	auth   *service.AuthService
	store  service.Repository
	events *delegationEvents
	ctx    context.Context
	owner  *service.User
	admin  *service.User
	// identity is the non-human identity the owner lends authority to.
	identity *service.User
	client   *service.OAuthClient
	opened   int
}

func delegationConfig(t *testing.T) *config.Config {
	t.Helper()
	// #nosec G101 -- test configuration field names contain password/passkey labels.
	cfg := &config.Config{
		DefaultTenantID: "test-tenant", AuthAllowLocal: true,
		JWTExpirySeconds: 900, RefreshExpirySeconds: 604800,
		LoginMaxFailedAttempts: 5, LoginLockoutSeconds: 900, LoginChallengeExpirySeconds: 300,
		PasskeyRPID: "localhost", PasskeyRPName: "Test", PasskeyOrigin: "http://localhost:9002", PasskeyChallengeExpirySeconds: 300,
		AppBaseURL: "http://localhost:9002", QRLoginExpirySeconds: 300, TOTPIssuer: "Test", PasswordResetExpirySeconds: 3600,
		NonHumanIdentitiesEnabled: true, JWTIssuer: delegationIssuer, RevocationMode: config.RevocationModeSession,
		AgeGateEnabled: true, AgeGateChildMaxAge: 12, AgeGateAdultAge: 18,
		NonHumanIdentityDelegationEnabled:                 true,
		NonHumanIdentityDelegationAccessSeconds:           config.DefaultNonHumanIdentityDelegationAccessSeconds,
		NonHumanIdentityDelegationConsentSeconds:          config.DefaultNonHumanIdentityDelegationConsentSeconds,
		NonHumanIdentityDelegationRefreshIdleSeconds:      config.DefaultNonHumanIdentityDelegationRefreshIdleSeconds,
		NonHumanIdentityDelegationResourceCredentialsJSON: resourceCredentials(delegationSecret),
	}
	require.NoError(t, cfg.ValidateNonHumanIdentityDelegation())
	return cfg
}

func resourceCredentials(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return `[{"id":"api","project_id":"` + delegationProject + `","resource":"` + delegationResource + `","secret_sha256":"` + hex.EncodeToString(digest[:]) + `"}]`
}

// delegationResources is the resource servers cfg declares, as a server
// without a control plane serves them to its default project.
func delegationResources(t *testing.T, cfg *config.Config) service.ResourceServers {
	t.Helper()
	credentials, err := cfg.NonHumanIdentityDelegationCredentials()
	require.NoError(t, err)
	resources, err := service.NewSingleProjectResourceServers(delegationProject, credentials)
	require.NoError(t, err)
	return resources
}

func newDelegation(t *testing.T) *delegation {
	t.Helper()
	cfg := delegationConfig(t)
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	root := memory.New()
	events := &delegationEvents{}
	auth := service.NewAuthServiceWithOAuth(root, cfg, jwttest.NewSigner(t, "test-kid"), passkeysSvc,
		audit.NewLogger(events, delegationProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil)
	svc, err := service.NewNonHumanIdentityDelegationService(auth, root, delegationResources(t, cfg))
	require.NoError(t, err)
	d := &delegation{
		svc: svc, auth: auth, store: root.WithProject(delegationProject), events: events,
		ctx: service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: delegationProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}}),
	}
	d.owner = d.seedHuman(t, "owner@example.test", service.RoleMember)
	d.admin = d.seedHuman(t, "admin@example.test", service.RoleAdmin)
	d.identity = d.seedIdentity(t, d.owner.ID)
	d.client, err = auth.CreateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, &service.OAuthClientRegistration{
		Name: "Acme CLI", RedirectURIs: []string{delegationRedirect},
		GrantTypes: []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken},
		Resources:  []service.OAuthResourceBounds{{Resource: delegationResource, Product: delegationProduct, Scopes: []string{delegationScope}}},
	})
	require.NoError(t, err)
	return d
}

func (d *delegation) seedHuman(t *testing.T, address, role string) *service.User {
	t.Helper()
	id, err := d.store.CreateUser(d.ctx, &service.User{Email: address, Name: address, Role: role, Status: service.StatusActive, Kind: service.UserKindHuman, EmailVerified: true})
	require.NoError(t, err)
	u, err := d.store.GetUser(d.ctx, id)
	require.NoError(t, err)
	return u
}

func (d *delegation) seedIdentity(t *testing.T, ownerID string) *service.User {
	t.Helper()
	id, err := d.store.CreateUser(d.ctx, &service.User{Name: "Builder", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: ownerID})
	require.NoError(t, err)
	u, err := d.store.GetUser(d.ctx, id)
	require.NoError(t, err)
	return u
}

// human is userID signed in a moment ago, with a second factor, in a session
// of its own.
func (d *delegation) human(t *testing.T, userID string) service.NonHumanIdentityDelegationHuman {
	t.Helper()
	d.opened++
	sid := "session-" + strconv.Itoa(d.opened) + "-" + userID
	_, err := d.store.CreateSession(d.ctx, &service.SessionRecord{SID: sid, UserID: userID, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	return service.NonHumanIdentityDelegationHuman{UserID: userID, SignIn: service.SessionSignIn{SessionID: sid, AuthTimeSec: time.Now().Unix()}}
}

// challenge is the S256 challenge of verifier.
func challenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

var pkceVerifier = strings.Repeat("v", 43)

func (d *delegation) start(t *testing.T) *service.NonHumanIdentityAuthorization {
	t.Helper()
	request, err := d.svc.Start(d.ctx, service.NonHumanIdentityDelegationStart{
		ClientID: d.client.ID, RedirectURI: delegationRedirect, Resource: delegationResource,
		Scopes: []string{delegationScope}, Challenge: challenge(pkceVerifier), State: delegationState,
	})
	require.NoError(t, err)
	return request
}

// approved is a request the owner approved for the identity, and the code the
// client was sent.
func (d *delegation) approved(t *testing.T, human service.NonHumanIdentityDelegationHuman) (request *service.NonHumanIdentityAuthorization, code string) {
	t.Helper()
	request = d.start(t)
	redirect, err := d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	code = target.Query().Get("code")
	require.NotEmpty(t, code)
	return request, code
}

// redeemed is the tokens of a grant the owner approved and the client redeemed.
func (d *delegation) redeemed(t *testing.T) (request *service.NonHumanIdentityAuthorization, tokens *service.NonHumanIdentityDelegationTokens, human service.NonHumanIdentityDelegationHuman) {
	t.Helper()
	human = d.human(t, d.owner.ID)
	request, code := d.approved(t, human)
	tokens, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
	require.NoError(t, err)
	return request, tokens, human
}

// A service is built only where delegated access is on, configured, and has a
// durable store and a signer that can issue its tokens.
func TestNewNonHumanIdentityDelegationService_RefusesWhatItCannotServe(t *testing.T) {
	d := newDelegation(t)
	root := memory.New()

	resources := delegationResources(t, delegationConfig(t))
	_, err := service.NewNonHumanIdentityDelegationService(nil, root, resources)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationDisabled)

	off := delegationConfig(t)
	off.NonHumanIdentityDelegationEnabled = false
	offAuth := service.NewAuthService(root, off, nil, nil, audit.NewLogger(nil, "", zap.NewNop()), nil, []byte(strings.Repeat("p", 32)), nil, nil, zap.NewNop())
	_, err = service.NewNonHumanIdentityDelegationService(offAuth, root, resources)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationDisabled)

	_, err = service.NewNonHumanIdentityDelegationService(d.auth, service.StubRepository{}, resources)
	assert.ErrorContains(t, err, "durable repository")

	unsigned := service.NewAuthService(root, delegationConfig(t), nil, nil, audit.NewLogger(nil, "", zap.NewNop()), nil, []byte(strings.Repeat("p", 32)), nil, nil, zap.NewNop())
	_, err = service.NewNonHumanIdentityDelegationService(unsigned, root, resources)
	assert.ErrorContains(t, err, "signer")

	_, err = service.NewNonHumanIdentityDelegationService(d.auth, root, nil)
	assert.ErrorContains(t, err, "resource servers")
}

// A resource server proves itself with the secret the project configured for
// it, and learns which resource it is.
func TestDelegationAuthenticateResource(t *testing.T) {
	d := newDelegation(t)

	resource, err := d.svc.AuthenticateResource(d.ctx, "api", delegationSecret)
	require.NoError(t, err)
	assert.Equal(t, delegationResource, resource)

	for name, call := range map[string][2]string{
		"wrong secret":  {"api", "other-secret"},
		"empty secret":  {"api", ""},
		"unknown id":    {"other", delegationSecret},
		"empty id":      {"", delegationSecret},
		"id and secret": {"", ""},
	} {
		_, err := d.svc.AuthenticateResource(d.ctx, call[0], call[1])
		assert.ErrorIs(t, err, service.ErrUnauthenticated, name)
	}
}

// Another project's credential does not authenticate in this one.
func TestDelegationAuthenticateResource_IsPerProject(t *testing.T) {
	d := newDelegation(t)
	other := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: "other", Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}})
	_, err := d.svc.AuthenticateResource(other, "api", delegationSecret)
	assert.ErrorIs(t, err, service.ErrUnauthenticated)
}

// A client may start a request only for what the project configured and the
// client registered.
func TestDelegationStart_RefusesWhatTheProjectOrClientDoesNotAllow(t *testing.T) {
	d := newDelegation(t)
	valid := service.NonHumanIdentityDelegationStart{
		ClientID: d.client.ID, RedirectURI: delegationRedirect, Resource: delegationResource,
		Scopes: []string{delegationScope}, Challenge: challenge(pkceVerifier), State: delegationState,
	}
	request, err := d.svc.Start(d.ctx, valid)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityAuthorizationPending, request.Decision)
	assert.Equal(t, delegationProduct, request.Product, "the product the client's resource is bound to")
	assert.EqualValues(t, 1, request.Revision)

	for name, mutate := range map[string]func(*service.NonHumanIdentityDelegationStart){
		"openid scope":          func(s *service.NonHumanIdentityDelegationStart) { s.Scopes = []string{"openid", delegationScope} },
		"no state":              func(s *service.NonHumanIdentityDelegationStart) { s.State = "" },
		"oversized state":       func(s *service.NonHumanIdentityDelegationStart) { s.State = strings.Repeat("s", 1025) },
		"no challenge":          func(s *service.NonHumanIdentityDelegationStart) { s.Challenge = "" },
		"unconfigured resource": func(s *service.NonHumanIdentityDelegationStart) { s.Resource = "https://other.example.test/" },
	} {
		bad := valid
		mutate(&bad)
		_, err := d.svc.Start(d.ctx, bad)
		assert.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}

	for name, mutate := range map[string]func(*service.NonHumanIdentityDelegationStart){
		"unregistered redirect": func(s *service.NonHumanIdentityDelegationStart) { s.RedirectURI = "http://127.0.0.1/elsewhere" },
		"unregistered scope":    func(s *service.NonHumanIdentityDelegationStart) { s.Scopes = []string{"files.write"} },
		"unknown client":        func(s *service.NonHumanIdentityDelegationStart) { s.ClientID = "unknown-client" },
	} {
		bad := valid
		mutate(&bad)
		_, err := d.svc.Start(d.ctx, bad)
		assert.Error(t, err, name)
	}
}

// The consent a human is shown is the pending request, the client's name and
// the identities they own that can take the grant; once decided it is gone.
func TestDelegationGetConsent(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)
	request := d.start(t)
	inactive := d.seedIdentity(t, d.owner.ID)
	require.NoError(t, d.store.UpdateUser(d.ctx, inactive.ID, map[string]any{"status": service.StatusDeactivated}))
	d.seedIdentity(t, d.admin.ID)

	consent, err := d.svc.GetConsent(d.ctx, human, request.ID, 0)
	require.NoError(t, err)
	assert.Equal(t, request.ID, consent.Request.ID)
	assert.Equal(t, "Acme CLI", consent.ClientName)
	require.Len(t, consent.NonHumanIdentities, 1, "only the owner's active identities are offered")
	assert.Equal(t, d.identity.ID, consent.NonHumanIdentities[0].ID)
	assert.EqualValues(t, -1, consent.NextNonHumanIdentityOffset, "one page holds them all")
	assert.Greater(t, consent.GrantExpiresAtMs, time.Now().UnixMilli())

	for name, call := range map[string]struct {
		id     string
		offset int
	}{
		"malformed id":    {"bad id!", 0},
		"negative offset": {request.ID, -1},
		"huge offset":     {request.ID, 1 << 31},
	} {
		_, err := d.svc.GetConsent(d.ctx, human, call.id, call.offset)
		assert.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	_, err = d.svc.GetConsent(d.ctx, human, "0123456789abcdef", 0)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "no such request")

	_, err = d.svc.GetConsent(d.ctx, service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID}, request.ID, 0)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationReauthenticationRequired, "no session")

	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision, false, "")
	require.NoError(t, err)
	_, err = d.svc.GetConsent(d.ctx, human, request.ID, 0)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "a decided request is not shown again")
}

// A client unregistered after the request began, or re-registered since, can
// no longer be shown for consent.
func TestDelegationGetConsent_RefusesAChangedClient(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)
	request := d.start(t)

	changed := d.client.Registration
	changed.Disabled = true
	_, err := d.auth.UpdateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, d.client.ID, d.client.Revision, &changed)
	require.NoError(t, err)

	_, err = d.svc.GetConsent(d.ctx, human, request.ID, 0)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
}

// A scope added to the client's resource reaches an identity only through a
// new consent. The grants approved before it stay signed in and keep exactly
// their scopes: their tokens, refreshed or not, never carry the new one, and
// a refresh that asks for it is refused. A request still pending is shown
// for consent as it was asked. Removing the scope again revokes every grant.
func TestDelegation_AddedScopeReachesTheIdentityOnlyThroughConsent(t *testing.T) {
	const added = "files.write"
	d := newDelegation(t)
	_, tokens, human := d.redeemed(t)
	pending := d.start(t)

	wider := d.client.Clone().Registration
	wider.Resources[0].Scopes = []string{delegationScope, added}
	updated, err := d.auth.UpdateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, d.client.ID, d.client.Revision, &wider)
	require.NoError(t, err)
	require.Equal(t, d.client.ConsentRevision, updated.ConsentRevision)

	scopeOf := func(access string) string {
		t.Helper()
		active, err := d.svc.Introspect(d.ctx, delegationResource, access)
		require.NoError(t, err)
		require.True(t, active.Active)
		return active.Scope
	}
	assert.Equal(t, delegationScope, scopeOf(tokens.AccessToken), "the token issued before the update is still live")
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, delegationScope+" "+added)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "a refresh cannot widen the grant")
	rotated, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	require.NoError(t, err)
	assert.Equal(t, delegationScope, scopeOf(rotated.AccessToken), "a refreshed token carries only the approved scope")

	consent, err := d.svc.GetConsent(d.ctx, human, pending.ID, 0)
	require.NoError(t, err)
	assert.Equal(t, []string{delegationScope}, consent.Request.Scopes)

	request, err := d.svc.Start(d.ctx, service.NonHumanIdentityDelegationStart{
		ClientID: d.client.ID, RedirectURI: delegationRedirect, Resource: delegationResource,
		Scopes: []string{delegationScope, added}, Challenge: challenge(pkceVerifier), State: delegationState,
	})
	require.NoError(t, err)
	redirect, err := d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	wide, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, target.Query().Get("code"), pkceVerifier)
	require.NoError(t, err)
	assert.Equal(t, delegationScope+" "+added, scopeOf(wide.AccessToken), "the new scope comes with the consent that approved it")

	narrower := updated.Clone().Registration
	narrower.Resources[0].Scopes = []string{delegationScope}
	_, err = d.auth.UpdateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, d.client.ID, updated.Revision, &narrower)
	require.NoError(t, err)
	for _, access := range []string{rotated.AccessToken, wide.AccessToken} {
		active, err := d.svc.Introspect(d.ctx, delegationResource, access)
		require.NoError(t, err)
		assert.False(t, active.Active, "removing a scope revokes every grant of the client")
	}
}

// Approving sends the client back its code and state; denying sends it an
// access_denied error and no code.
func TestDelegationDecide_ApproveAndDeny(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)

	request := d.start(t)
	redirect, err := d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
	require.NoError(t, err)
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", target.Hostname())
	assert.Equal(t, delegationState, target.Query().Get("state"))
	assert.Equal(t, delegationIssuer, target.Query().Get("iss"))
	assert.NotEmpty(t, target.Query().Get("code"))
	assert.Empty(t, target.Query().Get("error"))

	denied := d.start(t)
	redirect, err = d.svc.Decide(d.ctx, human, denied.ID, denied.Revision, false, "")
	require.NoError(t, err)
	target, err = url.Parse(redirect)
	require.NoError(t, err)
	assert.Equal(t, "access_denied", target.Query().Get("error"))
	assert.Empty(t, target.Query().Get("code"))
	assert.Equal(t, []string{d.owner.ID, d.owner.ID}, d.events.actorsOf(audit.EventNonHumanIdentityDelegationConsent), "each decision is audited under the human")
}

// A decision names a request in the revision the human was shown, an identity
// the human owns and a human who is signed in.
func TestDelegationDecide_Refusals(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)
	request := d.start(t)

	_, err := d.svc.Decide(d.ctx, human, "bad id!", 1, false, "")
	assert.ErrorIs(t, err, service.ErrInvalidArgument)
	_, err = d.svc.Decide(d.ctx, human, request.ID, 0, false, "")
	assert.ErrorIs(t, err, service.ErrInvalidArgument, "no revision")
	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, "")
	assert.ErrorIs(t, err, service.ErrInvalidArgument, "approval without an identity")
	_, err = d.svc.Decide(d.ctx, service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID}, request.ID, request.Revision, false, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationReauthenticationRequired)
	_, err = d.svc.Decide(d.ctx, human, "0123456789abcdef", 1, false, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "no such request")

	foreign := d.seedIdentity(t, d.admin.ID)
	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, foreign.ID)
	assert.ErrorIs(t, err, service.ErrPermissionDenied, "an identity the human does not own")

	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision+1, false, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationRevision, "a revision the human was not shown")

	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
	require.NoError(t, err)
	_, err = d.svc.Decide(d.ctx, human, request.ID, request.Revision, true, d.identity.ID)
	assert.Error(t, err, "a request is decided once")
}

// The whole grant: the human approves, the client redeems the code once for an
// access token naming the identity and the human behind it, a resource server
// introspects it, and the client rotates its refresh token, which cannot be
// used twice.
func TestDelegationGrantLifecycle(t *testing.T) {
	d := newDelegation(t)
	request, tokens, human := d.redeemed(t)

	assert.NotEmpty(t, tokens.AccessToken)
	assert.NotEmpty(t, tokens.RefreshToken)
	assert.Equal(t, delegationScope, tokens.Scope)
	assert.EqualValues(t, config.DefaultNonHumanIdentityDelegationAccessSeconds, tokens.ExpiresIn)

	active, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	require.True(t, active.Active)
	assert.Equal(t, d.identity.ID, active.Subject)
	assert.Equal(t, service.UserKindNonHuman, active.Kind)
	require.NotNil(t, active.Actor)
	assert.Equal(t, d.owner.ID, active.Actor.Sub, "the human behind the identity")
	assert.Equal(t, delegationIssuer, active.Issuer)
	assert.Equal(t, delegationProject, active.Project)
	assert.Equal(t, []string{delegationResource}, active.Audience)
	assert.Equal(t, d.client.ID, active.ClientID)
	assert.Equal(t, delegationScope, active.Scope)
	assert.Equal(t, request.ID, active.GrantID)
	assert.False(t, active.IsMinor)

	_, err = d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, "replayed", pkceVerifier)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)

	rotated, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, delegationScope)
	require.NoError(t, err)
	assert.NotEqual(t, tokens.RefreshToken, rotated.RefreshToken)
	assert.NotEmpty(t, rotated.AccessToken)

	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "the rotated refresh token is spent")

	grants, err := d.svc.List(d.ctx, human, "", 0)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, request.ID, grants[0].ID)

	assert.Equal(t, []string{d.owner.ID, d.owner.ID}, d.events.actorsOf(audit.EventNonHumanIdentityDelegationIssued), "the redemption and the rotation")
}

// A code is redeemed only by the client, redirect and resource it was issued
// for, with the verifier its challenge came from.
func TestDelegationRedeem_Refusals(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)
	_, code := d.approved(t, human)

	for name, call := range map[string][5]string{
		"another client":   {"other-client", delegationRedirect, delegationResource, code, pkceVerifier},
		"another redirect": {d.client.ID, "http://127.0.0.1/elsewhere", delegationResource, code, pkceVerifier},
		"another resource": {d.client.ID, delegationRedirect, "https://other.example.test/", code, pkceVerifier},
		"another verifier": {d.client.ID, delegationRedirect, delegationResource, code, strings.Repeat("w", 43)},
		"short verifier":   {d.client.ID, delegationRedirect, delegationResource, code, "short"},
		"unknown code":     {d.client.ID, delegationRedirect, delegationResource, "unknown", pkceVerifier},
		"no code":          {d.client.ID, delegationRedirect, delegationResource, "", pkceVerifier},
	} {
		_, err := d.svc.Redeem(d.ctx, call[0], call[1], call[2], call[3], call[4])
		assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, name)
	}

	_, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
	require.NoError(t, err, "the refusals spent nothing: the right call still redeems")
	_, err = d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "a code redeems once")
}

// A refresh token is rotated only by its client for its resource and scope.
func TestDelegationRefresh_Refusals(t *testing.T) {
	d := newDelegation(t)
	_, tokens, _ := d.redeemed(t)

	for name, call := range map[string][4]string{
		"another client":   {"other-client", delegationResource, tokens.RefreshToken, ""},
		"another resource": {d.client.ID, "https://other.example.test/", tokens.RefreshToken, ""},
		"another scope":    {d.client.ID, delegationResource, tokens.RefreshToken, "files.write"},
		"unknown token":    {d.client.ID, delegationResource, "unknown", ""},
	} {
		_, err := d.svc.Refresh(d.ctx, call[0], call[1], call[2], call[3])
		assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, name)
	}
	_, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.NoError(t, err, "the refusals spent nothing")
}

// A resource server is told a token is inactive, and not why, unless it is a
// live token issued for that resource.
func TestDelegationIntrospect_InactiveTokens(t *testing.T) {
	d := newDelegation(t)
	_, tokens, _ := d.redeemed(t)

	for name, call := range map[string][2]string{
		"garbage":          {delegationResource, "not-a-token"},
		"empty":            {delegationResource, ""},
		"another resource": {"https://other.example.test/", tokens.AccessToken},
		"a refresh token":  {delegationResource, tokens.RefreshToken},
	} {
		out, err := d.svc.Introspect(d.ctx, call[0], call[1])
		require.NoError(t, err, name)
		assert.Equal(t, &service.NonHumanIdentityDelegationIntrospection{}, out, name)
	}
}

// Withdrawing a grant ends it everywhere at once: its access token reads as
// inactive and its refresh token no longer rotates.
func TestDelegationRevoke_EndsTheGrant(t *testing.T) {
	d := newDelegation(t)
	request, tokens, human := d.redeemed(t)

	require.NoError(t, d.svc.Revoke(d.ctx, human, request.ID))
	assert.Equal(t, []string{d.owner.ID}, d.events.actorsOf(audit.EventNonHumanIdentityDelegationRevoked))

	out, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.False(t, out.Active)
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)

	assert.ErrorIs(t, d.svc.Revoke(d.ctx, human, "bad id!"), service.ErrInvalidArgument)
	assert.ErrorIs(t, d.svc.Revoke(d.ctx, service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID}, request.ID), service.ErrNonHumanIdentityDelegationReauthenticationRequired)
}

// Only a grant's own human may withdraw it.
func TestDelegationRevoke_IsTheOwnersAlone(t *testing.T) {
	d := newDelegation(t)
	request, tokens, _ := d.redeemed(t)

	err := d.svc.Revoke(d.ctx, d.human(t, d.admin.ID), request.ID)
	assert.Error(t, err, "another human cannot withdraw it")
	out, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.True(t, out.Active)
}

// A client withdraws a grant by presenting its refresh token; another client's
// token, and an unknown one, change nothing and say nothing.
func TestDelegationRevokeToken(t *testing.T) {
	d := newDelegation(t)
	_, tokens, _ := d.redeemed(t)

	require.NoError(t, d.svc.RevokeToken(d.ctx, d.client.ID, "unknown"))
	require.NoError(t, d.svc.RevokeToken(d.ctx, "other-client", tokens.RefreshToken))
	out, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.True(t, out.Active, "neither call withdrew the grant")

	require.NoError(t, d.svc.RevokeToken(d.ctx, d.client.ID, tokens.RefreshToken))
	out, err = d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.False(t, out.Active)
	assert.Equal(t, []string{d.owner.ID}, d.events.actorsOf(audit.EventNonHumanIdentityDelegationRevoked))
}

// A grant lasts only while its human is fit to hold it: when the account is
// deactivated, the next use ends the grant for good.
func TestDelegationGrant_EndsWhenTheHumanIsNoLongerInStanding(t *testing.T) {
	d := newDelegation(t)
	_, tokens, _ := d.redeemed(t)

	require.NoError(t, d.store.UpdateUser(d.ctx, d.owner.ID, map[string]any{"status": service.StatusDeactivated}))

	out, err := d.svc.Introspect(d.ctx, delegationResource, tokens.AccessToken)
	require.NoError(t, err)
	assert.False(t, out.Active)
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)

	require.NoError(t, d.store.UpdateUser(d.ctx, d.owner.ID, map[string]any{"status": service.StatusActive}))
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "a reactivated account does not bring the grant back")
}

// A grant ends when it was issued to end. A project that raises its session
// lengths afterwards (a change that does not revoke delegated grants) cannot
// extend a grant already issued: its end is stored with it, and a live
// lifetime is only ever read against that end, so it can shorten the grant
// but never lengthen it.
func TestDelegationGrant_ARaisedSessionLifetimeDoesNotExtendAnIssuedGrant(t *testing.T) {
	d := newDelegation(t)
	projectWith := func(refreshSeconds int) context.Context {
		return service.WithProjectScope(context.Background(), &service.ProjectScope{
			ProjectID: delegationProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen},
			Sessions: service.ProjectSessionsConfig{RefreshTokenSeconds: refreshSeconds},
		})
	}
	const shortLifetime, longLifetime = time.Hour, 30 * 24 * time.Hour
	now := time.Now()
	d.auth.WithClock(func() time.Time { return now })

	d.ctx = projectWith(int(shortLifetime.Seconds()))
	request, tokens, _ := d.redeemed(t)
	issued, err := d.store.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(d.ctx, request.ID)
	require.NoError(t, err)
	require.NotNil(t, issued)
	assert.LessOrEqual(t, issued.GrantExpiresAtMs, now.Add(shortLifetime+time.Minute).UnixMilli(),
		"issued to end with the session's hour, not the day the consent could have lasted")

	d.ctx = projectWith(int(longLifetime.Seconds()))
	now = now.Add(30 * time.Minute)
	rotated, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	require.NoError(t, err, "the grant stands inside the hour it was issued for")
	stored, err := d.store.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(d.ctx, request.ID)
	require.NoError(t, err)
	assert.Equal(t, issued.GrantExpiresAtMs, stored.GrantExpiresAtMs, "a refresh under the raised lifetime does not move the end")

	now = now.Add(2 * time.Hour)
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, rotated.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant,
		"the project raised its refresh lifetime to thirty days, and the grant issued under one hour still ended at one hour")
}

// A human lists their grants a page at a time, newest cursor-first, within
// the limits the service sets.
func TestDelegationList(t *testing.T) {
	d := newDelegation(t)
	human := d.human(t, d.owner.ID)
	empty, err := d.svc.List(d.ctx, human, "", 0)
	require.NoError(t, err)
	assert.Empty(t, empty)

	var ids []string
	for range 3 {
		request, _ := d.approved(t, human)
		ids = append(ids, request.ID)
	}
	all, err := d.svc.List(d.ctx, human, "", 0)
	require.NoError(t, err)
	require.Len(t, all, 3)
	listed := []string{all[0].ID, all[1].ID, all[2].ID}
	assert.ElementsMatch(t, ids, listed)

	page, err := d.svc.List(d.ctx, human, listed[0], 1)
	require.NoError(t, err)
	require.Len(t, page, 1)
	assert.Equal(t, listed[1], page[0].ID, "the page after the cursor")

	for name, call := range map[string]struct {
		after string
		limit int
	}{
		"negative limit":  {"", -1},
		"limit too high":  {"", service.MaxNonHumanIdentityDelegationListLimit + 1},
		"malformed after": {"bad id!", 1},
	} {
		_, err := d.svc.List(d.ctx, human, call.after, call.limit)
		assert.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	_, err = d.svc.List(d.ctx, service.NonHumanIdentityDelegationHuman{UserID: d.owner.ID}, "", 0)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationReauthenticationRequired)
}

// The native-client protocol answers only for a registered public client.
func TestOAuthProtocolClient(t *testing.T) {
	d := newDelegation(t)

	client, err := d.auth.OAuthProtocolClient(d.ctx, d.client.ID)
	require.NoError(t, err)
	assert.Equal(t, d.client.ID, client.ID)

	_, err = d.auth.OAuthProtocolClient(d.ctx, "unknown-client")
	assert.ErrorIs(t, err, service.ErrPermissionDenied)

	disabled := d.client.Registration
	disabled.Disabled = true
	_, err = d.auth.UpdateOAuthClient(d.ctx, d.admin.ID, service.SessionSignIn{}, d.client.ID, d.client.Revision, &disabled)
	require.NoError(t, err)
	_, err = d.auth.OAuthProtocolClient(d.ctx, d.client.ID)
	assert.ErrorIs(t, err, service.ErrPermissionDenied, "a disabled client")

	off := delegationConfig(t)
	off.NonHumanIdentityDelegationEnabled = false
	offAuth := service.NewAuthService(memory.New(), off, nil, nil, audit.NewLogger(nil, "", zap.NewNop()), nil, []byte(strings.Repeat("p", 32)), nil, nil, zap.NewNop())
	_, err = offAuth.OAuthProtocolClient(d.ctx, d.client.ID)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationDisabled)
}

// A PKCE verifier is 43 to 128 characters of the unreserved set, and proves
// possession only of the challenge it hashes to.
func TestPKCE(t *testing.T) {
	for verifier, valid := range map[string]bool{
		strings.Repeat("a", 43):       true,
		strings.Repeat("A0-._~", 10):  true,
		strings.Repeat("a", 128):      true,
		strings.Repeat("a", 42):       false,
		strings.Repeat("a", 129):      false,
		strings.Repeat("a", 42) + "!": false,
		strings.Repeat("a", 42) + " ": false,
		strings.Repeat("a", 42) + "é": false,
		"":                            false,
	} {
		assert.Equal(t, valid, service.ValidPKCEVerifier(verifier), verifier)
	}

	verifier := strings.Repeat("v", 43)
	assert.True(t, service.VerifyPKCE(verifier, challenge(verifier)))
	assert.False(t, service.VerifyPKCE(verifier, challenge(strings.Repeat("w", 43))))
	assert.False(t, service.VerifyPKCE("short", challenge(verifier)))
	assert.False(t, service.VerifyPKCE(verifier, "not-a-challenge"))
}

// The issue of a delegated token and its refresh are the identity in use: they
// set its last activity, so the sweep does not suspend as dormant, and so
// revoke the grants of, an identity that works only through a grant its owner
// approved. A refresh within NonHumanIdentityDelegationActivityInterval of the
// last activity leaves it as it is, so a busy grant writes the identity's
// state once an hour; a refused redemption is not activity.
func TestDelegationIssueRecordsTheIdentitysActivity(t *testing.T) {
	d := newDelegation(t)
	lastActive := func() int64 {
		t.Helper()
		states, err := d.store.GetNonHumanIdentityStates(d.ctx, []string{d.identity.ID})
		require.NoError(t, err)
		return states[d.identity.ID].LastActiveAtMs
	}
	require.Zero(t, lastActive())

	human := d.human(t, d.owner.ID)
	_, code := d.approved(t, human)
	require.Zero(t, lastActive(), "the owner's consent is not the identity's activity")

	_, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, "wrong", pkceVerifier)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)
	require.Zero(t, lastActive(), "a refused redemption is not activity")

	before := time.Now().UnixMilli()
	tokens, err := d.svc.Redeem(d.ctx, d.client.ID, delegationRedirect, delegationResource, code, pkceVerifier)
	require.NoError(t, err)
	issued := lastActive()
	require.GreaterOrEqual(t, issued, before)
	require.LessOrEqual(t, issued, time.Now().UnixMilli())

	rotated, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, delegationScope)
	require.NoError(t, err)
	require.Equal(t, issued, lastActive(), "a refresh within the interval of the last activity does not write")

	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, rotated.RefreshToken, delegationScope)
	require.NoError(t, err)
	require.Equal(t, issued, lastActive(), "nor does the next")
}

// storedProjectPolicy serves one project's stored policy, which a test
// changes between calls.
type storedProjectPolicy struct{ project service.AdminProject }

func (p *storedProjectPolicy) ActiveProjectByID(_ context.Context, id string) (*service.AdminProject, error) {
	if id != p.project.ID {
		return nil, nil
	}
	project := p.project
	return &project, nil
}

// A change to a project's idv settings does not revoke its grants wholesale
// (the delegation trigger exempts idv), so the grant must end at its next use
// when its owner no longer passes the project's requirement, and stay ended.
func TestDelegationGrant_EndsWhenTheProjectStartsRequiringVerification(t *testing.T) {
	d := newDelegation(t)
	policy := &storedProjectPolicy{project: service.AdminProject{
		ID: delegationProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen},
	}}
	d.auth.WithActiveProjects(policy)
	_, tokens, _ := d.redeemed(t)
	tokens, err := d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	require.NoError(t, err, "a project that requires nothing admits the owner")

	policy.project.IDV = service.ProjectIDVConfig{Required: true}
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	require.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant)

	policy.project.IDV = service.ProjectIDVConfig{}
	_, err = d.svc.Refresh(d.ctx, d.client.ID, delegationResource, tokens.RefreshToken, "")
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityDelegationGrant, "lifting the requirement does not bring the grant back")
}
