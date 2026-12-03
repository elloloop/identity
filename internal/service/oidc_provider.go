package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// OIDCSignInPagePath is the hosted page a relying party's authorization
// request is sent to, where the human signs in and decides.
const OIDCSignInPagePath = "/auth/oidc"

// OIDCSignedOutPagePath is where an RP-initiated logout lands when it has no
// registered post-logout redirect to return to.
const OIDCSignedOutPagePath = "/auth/oidc/signed-out"

const (
	oidcClientSecretPrefix = "oidcs_"
	oidcAccessTokenPrefix  = "oidca_"
)

// OIDCProtocolError is a refusal the authorization endpoint hands back to
// the relying party on its registered redirect, as RFC 6749 §4.1.2.1 and
// OIDC Core §3.1.2.6 define it.
type OIDCProtocolError struct {
	Code        string
	Description string
}

func (e *OIDCProtocolError) Error() string { return e.Code + ": " + e.Description }

func oidcRefusal(code, description string) *OIDCProtocolError {
	return &OIDCProtocolError{Code: code, Description: description}
}

// OIDCHuman is the human behind a call from the hosted sign-in page: their
// account and what their verified access token says about the session.
type OIDCHuman struct {
	UserID string
	SignIn SessionSignIn
}

// OIDCAuthorizationRequest is an authorization request's parameters, as
// the protocol layer parsed them.
type OIDCAuthorizationRequest struct {
	ResponseType        string
	ResponseMode        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	MaxAge              string
	// RequestObject is a request or request_uri parameter, neither of which
	// is supported.
	RequestObject bool
	// ClientIP is the address the request came from, as the server resolved
	// it. Its RateLimitSubject is the requester the pending bound charges; a
	// request with none is refused, since it would charge a budget every such
	// request shares.
	ClientIP string
}

// OIDCAuthorizationView is what the hosted page shows a signed-in human.
type OIDCAuthorizationView struct {
	Authorization   *OIDCAuthorization
	ClientName      string
	ConsentRequired bool
}

// OIDCTokens is a token endpoint response.
type OIDCTokens struct {
	AccessToken string
	IDToken     string
	ExpiresIn   uint64
	Scope       string
}

// OIDCProviderService is the OpenID Connect provider (ADR-0026): its client
// registry, the authorization a human approves on the hosted page, and the
// tokens and claims a relying party gets for it.
type OIDCProviderService struct {
	logoutSigner jwtpkg.OIDCLogoutSigner
	auth         *AuthService
	base         Repository
	projects     ProjectScopeReader
	groups       *GroupService
	tenants      *MembershipService
}

// NewOIDCProviderService builds the provider. projects reads the default
// project's stored settings (see projectConfig). groups and tenants answer
// the groups and roles scopes; a nil one answers with an empty list.
func NewOIDCProviderService(auth *AuthService, repo Repository, projects ProjectScopeReader, groups *GroupService, tenants *MembershipService) (*OIDCProviderService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.OIDCProviderEnabled {
		return nil, ErrOIDCProviderDisabled
	}
	if err := auth.cfg.ValidateOIDCProvider(); err != nil {
		return nil, err
	}
	if _, ok := repo.(OIDCProviderRepository); !ok {
		return nil, errors.New("the OpenID Connect provider requires a repository that implements its store")
	}
	if projects == nil {
		return nil, errors.New("the OpenID Connect provider requires the control plane, which keeps every project's settings")
	}
	logoutSigner, ok := auth.signer.(jwtpkg.OIDCLogoutSigner)
	if !ok {
		return nil, errors.New("the OpenID Connect provider requires a logout confirmation signer")
	}
	return &OIDCProviderService{logoutSigner: logoutSigner, auth: auth, base: repo, projects: projects, groups: groups, tenants: tenants}, nil
}

func (s *OIDCProviderService) store(ctx context.Context) (OIDCProviderRepository, error) {
	store, ok := s.base.WithProject(s.auth.projectID(ctx)).(OIDCProviderRepository)
	if !ok {
		return nil, ErrServiceUnavailable
	}
	return store, nil
}

func oidcDigest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Enabled reports whether the request's project serves the protocol: the
// server switch and the project's oidc_provider.enabled are both on, and the
// project has an issuer.
func (s *OIDCProviderService) Enabled(ctx context.Context) bool {
	_, err := s.Issuer(ctx)
	return err == nil
}

// Origin is the origin the request's project serves the provider on:
// https:// and its primary auth domain, or, for the default project with
// none, GATEWAY_JWT_ISSUER. It is never derived from the request, so a
// forged Host header changes nothing. The hosted pages and the endpoints are
// on it.
func (s *OIDCProviderService) Origin(ctx context.Context) (string, error) {
	if !s.auth.cfg.OIDCProviderEnabled {
		return "", ErrOIDCProviderDisabled
	}
	policy, err := s.projectConfig(ctx)
	if err != nil {
		return "", err
	}
	if !policy.Enabled {
		return "", ErrOIDCProviderDisabled
	}
	scope := ProjectScopeFromContext(ctx)
	if scope != nil && scope.PrimaryAuthDomain != "" {
		origin := &url.URL{Scheme: "https", Host: scope.PrimaryAuthDomain}
		if strings.ContainsAny(scope.PrimaryAuthDomain, "/?#@\\ ") || origin.Hostname() == "" {
			return "", ErrOIDCProviderDisabled
		}
		return origin.String(), nil
	}
	if s.auth.projectID(ctx) == s.auth.cfg.DefaultProjectID {
		return s.auth.cfg.JWTIssuer, nil
	}
	return "", ErrOIDCProviderDisabled
}

// Issuer is the request's project's issuer: its Origin and the path /oidc.
// The service's own access tokens name GATEWAY_JWT_ISSUER, an origin with no
// path (config refuses any other), so the two never match: a verifier that
// pins the access tokens' issuer refuses every ID token, the default
// project's included.
func (s *OIDCProviderService) Issuer(ctx context.Context) (string, error) {
	origin, err := s.Origin(ctx)
	if err != nil {
		return "", err
	}
	issuer := origin + OIDCIssuerPath
	if issuer == s.auth.cfg.JWTIssuer {
		return "", fmt.Errorf("%w: the provider's issuer would be the access tokens' issuer", ErrOIDCProviderDisabled)
	}
	return issuer, nil
}

// --- Client registry -------------------------------------------------------

func (s *OIDCProviderService) requireServer() error {
	if !s.auth.cfg.OIDCProviderEnabled {
		return ErrOIDCProviderDisabled
	}
	return nil
}

// withClientDefaults fills the lifetimes a caller left at zero.
func withClientDefaults(settings OIDCClientSettings, maxAccess int64) OIDCClientSettings {
	settings = settings.clone()
	settings.Name = strings.TrimSpace(settings.Name)
	if settings.AccessTokenSeconds == 0 {
		settings.AccessTokenSeconds = min(DefaultOIDCAccessTokenSeconds, maxAccess)
	}
	if settings.IDTokenSeconds == 0 {
		settings.IDTokenSeconds = DefaultOIDCIDTokenSeconds
	}
	return settings
}

func newOIDCClientSecret() (string, string) {
	secret := oidcClientSecretPrefix + rand.Text() + rand.Text()
	return secret, oidcDigest(secret)
}

// CreateClient registers a relying party in the request's project and
// returns it with its secret, for a confidential client. The secret is
// shown this once: only its digest is kept. actor is who is recorded as
// creating it.
func (s *OIDCProviderService) CreateClient(ctx context.Context, actor, clientType string, settings OIDCClientSettings) (*OIDCClient, string, error) {
	if err := s.requireServer(); err != nil {
		return nil, "", err
	}
	policy, err := s.projectConfig(ctx)
	if err != nil {
		return nil, "", err
	}
	maxAccess := policy.maxAccessTokenSeconds()
	settings = withClientDefaults(settings, maxAccess)
	if err := settings.Validate(clientType, maxAccess); err != nil {
		return nil, "", err
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, "", err
	}
	now := s.auth.nowMs()
	client := &OIDCClient{ID: config.OIDCClientIDPrefix + strings.ToLower(rand.Text()), Type: clientType, Revision: 1, CreatedAtMs: now, UpdatedAtMs: now}
	client.applySettings(settings)
	secret := ""
	if client.Confidential() {
		secret, client.SecretHash = newOIDCClientSecret()
		client.SecretRotatedAtMs = now
	}
	if err := store.CreateOIDCClient(ctx, client); err != nil {
		return nil, "", err
	}
	s.auth.audit.Log(ctx, audit.EventOIDCClientCreated, audit.WithActor(actor), audit.WithTarget(client.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"type": client.Type, "name": client.Name}))
	return client, secret, nil
}

func (c *OIDCClient) applySettings(settings OIDCClientSettings) {
	c.Name = settings.Name
	c.RedirectURIs = cloneOIDCStrings(settings.RedirectURIs)
	c.PostLogoutRedirectURIs = cloneOIDCStrings(settings.PostLogoutRedirectURIs)
	c.Scopes = cloneOIDCStrings(settings.Scopes)
	c.RequirePKCE = settings.RequirePKCE
	c.RequireConsent = settings.RequireConsent
	c.AccessTokenSeconds = settings.AccessTokenSeconds
	c.IDTokenSeconds = settings.IDTokenSeconds
	c.Disabled = settings.Disabled
}

// GetClient returns a client of the request's project, or ErrNotFound.
func (s *OIDCProviderService) GetClient(ctx context.Context, id string) (*OIDCClient, error) {
	if err := s.requireServer(); err != nil {
		return nil, err
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	if !validOIDCClientID(id) {
		return nil, fmt.Errorf("%w: client", ErrNotFound)
	}
	client, err := store.GetOIDCClient(ctx, id)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, fmt.Errorf("%w: client", ErrNotFound)
	}
	return client, nil
}

// ListClients lists the request's project's clients in id order.
func (s *OIDCProviderService) ListClients(ctx context.Context, afterID string, limit int) ([]*OIDCClient, error) {
	if err := s.requireServer(); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = defaultOIDCClientPage
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	return store.ListOIDCClients(ctx, afterID, limit)
}

// UpdateClient replaces a client's settings if its revision is still
// expectedRevision. Its id, type and secret stay. The new revision asks
// every human for consent again and ends the access tokens issued before it.
func (s *OIDCProviderService) UpdateClient(ctx context.Context, actor, id string, expectedRevision int64, settings OIDCClientSettings) (*OIDCClient, error) {
	current, err := s.GetClient(ctx, id)
	if err != nil {
		return nil, err
	}
	policy, err := s.projectConfig(ctx)
	if err != nil {
		return nil, err
	}
	maxAccess := policy.maxAccessTokenSeconds()
	settings = withClientDefaults(settings, maxAccess)
	if err := settings.Validate(current.Type, maxAccess); err != nil {
		return nil, err
	}
	next := current.Clone()
	next.applySettings(settings)
	next.Revision, next.UpdatedAtMs = expectedRevision+1, s.auth.nowMs()
	if err := s.update(ctx, next, expectedRevision); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventOIDCClientUpdated, audit.WithActor(actor), audit.WithTarget(id), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"revision": next.Revision, "disabled": next.Disabled}))
	return next, nil
}

// RotateClientSecret gives a confidential client a new secret, returned
// this once, and makes the old one stop working at once.
func (s *OIDCProviderService) RotateClientSecret(ctx context.Context, actor, id string, expectedRevision int64) (*OIDCClient, string, error) {
	current, err := s.GetClient(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if !current.Confidential() {
		return nil, "", ErrOIDCPublicClientHasNoSecret
	}
	next := current.Clone()
	secret := ""
	secret, next.SecretHash = newOIDCClientSecret()
	next.Revision, next.UpdatedAtMs, next.SecretRotatedAtMs = expectedRevision+1, s.auth.nowMs(), s.auth.nowMs()
	if err := s.update(ctx, next, expectedRevision); err != nil {
		return nil, "", err
	}
	s.auth.audit.Log(ctx, audit.EventOIDCClientSecretRotated, audit.WithActor(actor), audit.WithTarget(id), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"revision": next.Revision}))
	return next, secret, nil
}

func (s *OIDCProviderService) update(ctx context.Context, next *OIDCClient, expectedRevision int64) error {
	if expectedRevision <= 0 {
		return fmt.Errorf("%w: expected_revision is required", ErrInvalidArgument)
	}
	store, err := s.store(ctx)
	if err != nil {
		return err
	}
	return store.UpdateOIDCClient(ctx, next, expectedRevision)
}

// --- Authorization endpoint ------------------------------------------------

// AuthorizationClient finds the client an authorization request names and
// checks its redirect_uri against the client's registered list, exactly.
// Until both hold, a refusal is shown to the browser and never redirected,
// so no request can make this server send a browser anywhere unregistered.
func (s *OIDCProviderService) AuthorizationClient(ctx context.Context, clientID, redirectURI string) (*OIDCClient, error) {
	if _, err := s.Issuer(ctx); err != nil {
		return nil, err
	}
	if !validOIDCClientID(clientID) {
		return nil, fmt.Errorf("%w: unknown client", ErrInvalidArgument)
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	client, err := store.GetOIDCClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Disabled {
		return nil, fmt.Errorf("%w: unknown client", ErrInvalidArgument)
	}
	if redirectURI == "" || !slices.Contains(client.RedirectURIs, redirectURI) {
		return nil, fmt.Errorf("%w: redirect_uri is not registered for the client", ErrInvalidArgument)
	}
	return client, nil
}

var oidcPrompts = []string{"none", "login", "consent", "select_account"}

// StartAuthorization judges a request whose client and redirect are
// AuthorizationClient's, and answers with where to send the browser: the
// hosted page for a request it accepts, or the redirect_uri with an error.
// offline_access is ignored, as OIDC Core §11 lets a provider that issues no
// refresh tokens do. prompt=none is always login_required: the provider
// keeps no browser session, so it can never sign anyone in silently.
func (s *OIDCProviderService) StartAuthorization(ctx context.Context, client *OIDCClient, req OIDCAuthorizationRequest, redirectURI string) (string, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	// An oversized state is refused where it arrived, not redirected: the
	// error response would have to carry it back (RFC 6749 §4.1.2.1), and
	// the provider never sends the relying party more than it bounds.
	if len(req.State) > maxOIDCStateBytes {
		return "", fmt.Errorf("%w: state is too long", ErrInvalidArgument)
	}
	if req.ClientIP == "" {
		return "", fmt.Errorf("%w: the request's address is unknown", ErrServiceUnavailable)
	}
	refuse := func(e *OIDCProtocolError) (string, error) {
		s.auth.audit.Log(ctx, audit.EventOIDCAuthorizationRefused, audit.WithTarget(client.ID), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": e.Code, "client_id": client.ID}))
		return OIDCAuthorizationResponse(redirectURI, issuer, req.State, "", e)
	}
	authorization, refusal := parseOIDCAuthorization(client, req)
	if refusal != nil {
		return refuse(refusal)
	}
	now := s.auth.nowMs()
	authorization.ID = rand.Text()
	authorization.RedirectURI = redirectURI
	authorization.RequesterDigest = oidcDigest(RateLimitSubject(req.ClientIP))
	authorization.CreatedAtMs, authorization.ExpiresAtMs = now, now+OIDCRequestLifetime.Milliseconds()
	authorization.RetainUntilMs = authorization.ExpiresAtMs
	store, err := s.store(ctx)
	if err != nil {
		return "", err
	}
	err = store.CreateOIDCAuthorization(ctx, authorization, DefaultOIDCPendingCaps())
	if errors.Is(err, ErrOIDCPendingLimit) {
		return refuse(oidcRefusal("temporarily_unavailable", "too many requests are awaiting a decision"))
	}
	if err != nil {
		return "", err
	}
	origin, err := s.Origin(ctx)
	if err != nil {
		return "", err
	}
	return origin + OIDCSignInPagePath + "?" + url.Values{"request_id": {authorization.ID}}.Encode(), nil
}

// parseOIDCAuthorization is the pure part of StartAuthorization: the
// pending authorization a request asks for, or why it is refused.
func parseOIDCAuthorization(client *OIDCClient, req OIDCAuthorizationRequest) (*OIDCAuthorization, *OIDCProtocolError) {
	switch {
	case req.RequestObject:
		return nil, oidcRefusal("request_not_supported", "request objects are not supported")
	case req.ResponseType != "code":
		return nil, oidcRefusal("unsupported_response_type", "only response_type=code is supported")
	case req.ResponseMode != "" && req.ResponseMode != "query":
		return nil, oidcRefusal("invalid_request", "only response_mode=query is supported")
	case len(req.Nonce) > maxOIDCNonceBytes:
		return nil, oidcRefusal("invalid_request", "nonce is too long")
	}
	scopes := []string{}
	for _, scope := range strings.Fields(req.Scope) {
		if scope == "offline_access" || slices.Contains(scopes, scope) {
			continue
		}
		if !slices.Contains(client.Scopes, scope) {
			return nil, oidcRefusal("invalid_scope", "a requested scope is not registered for the client")
		}
		scopes = append(scopes, scope)
	}
	if !slices.Contains(scopes, OIDCScopeOpenID) {
		return nil, oidcRefusal("invalid_scope", "scope must include openid")
	}
	if req.CodeChallenge == "" {
		if req.CodeChallengeMethod != "" {
			return nil, oidcRefusal("invalid_request", "code_challenge_method without code_challenge")
		}
		if client.RequirePKCE {
			return nil, oidcRefusal("invalid_request", "the client requires PKCE with S256")
		}
	} else if req.CodeChallengeMethod != "S256" || !ValidS256Challenge(req.CodeChallenge) {
		return nil, oidcRefusal("invalid_request", "code_challenge must be an S256 challenge")
	}
	prompts := strings.Fields(req.Prompt)
	for _, prompt := range prompts {
		if !slices.Contains(oidcPrompts, prompt) || prompt == "none" && len(prompts) > 1 {
			return nil, oidcRefusal("invalid_request", "invalid prompt")
		}
	}
	if slices.Contains(prompts, "none") {
		return nil, oidcRefusal("login_required", "the human must sign in")
	}
	maxAge := int64(-1)
	if req.MaxAge != "" {
		v, err := strconv.ParseInt(req.MaxAge, 10, 64)
		if err != nil || v < 0 || v > maxOIDCMaxAgeSeconds {
			return nil, oidcRefusal("invalid_request", "max_age must be a whole number of seconds, at most one year")
		}
		maxAge = v
	}
	if slices.Contains(prompts, "login") || slices.Contains(prompts, "select_account") {
		maxAge = 0
	}
	return &OIDCAuthorization{
		ClientID: client.ID, ClientRevision: client.Revision, State: req.State, Nonce: req.Nonce, Challenge: req.CodeChallenge,
		Scopes: scopes, MaxAgeSec: maxAge, ForceConsent: slices.Contains(prompts, "consent"),
		Status: OIDCAuthorizationPending, Revision: 1,
	}, nil
}

// OIDCAuthorizationResponse is redirectURI with an authorization response:
// a code, or refusal; state when the request had one; and iss, always (RFC
// 9207), so a relying party talking to several providers can tell which
// answered. redirectURI must be one AuthorizationClient accepted.
func OIDCAuthorizationResponse(redirectURI, issuer, state, code string, refusal *OIDCProtocolError) (string, error) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		return "", fmt.Errorf("%w: redirect_uri", ErrInvalidArgument)
	}
	params := target.Query()
	if refusal != nil {
		params.Set("error", refusal.Code)
		params.Set("error_description", refusal.Description)
	} else {
		params.Set("code", code)
	}
	if state != "" {
		params.Set("state", state)
	}
	params.Set("iss", issuer)
	target.RawQuery = params.Encode()
	return target.String(), nil
}

// --- Hosted page -----------------------------------------------------------

// admitHumanForOIDC holds the hosted page's caller to what an OpenID
// Connect sign-in for authorization needs: a human (never a non-human
// identity, never an anonymous account) whose session the store still
// holds, signed in at or after the request (notBefore) and recently enough
// (signInMaxAge), bound by no recovery hold, and admitted to the project as
// a sign-in would admit them now.
func (s *OIDCProviderService) admitHumanForOIDC(ctx context.Context, human OIDCHuman, authorization *OIDCAuthorization) (*User, error) {
	if human.UserID == "" || human.SignIn.SessionID == "" {
		return nil, ErrOIDCReauthenticationRequired
	}
	maxAge, err := s.signInMaxAge(ctx, authorization)
	if err != nil {
		return nil, err
	}
	if !signedInWithin(time.UnixMilli(s.auth.nowMs()), human.SignIn.AuthTimeSec, maxAge) || human.SignIn.AuthTimeSec < notBefore(authorization) {
		return nil, ErrOIDCReauthenticationRequired
	}
	accounts := s.base.WithProject(s.auth.projectID(ctx))
	user, err := accounts.GetUser(ctx, human.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrOIDCReauthenticationRequired
	}
	if user.IsNonHumanIdentity() {
		return nil, s.auth.refuseNonHumanIdentitySignIn(ctx, user, "", "")
	}
	if user.IsAnonymous {
		return nil, fmt.Errorf("%w: an anonymous account cannot sign in to an application", ErrPermissionDenied)
	}
	if err := s.auth.refuseHeldSession(ctx, human.UserID, human.SignIn); err != nil {
		return nil, err
	}
	if err := s.auth.admitHuman(ctx, user, ""); err != nil {
		return nil, err
	}
	session, err := accounts.GetSessionBySid(ctx, human.SignIn.SessionID)
	if err != nil {
		return nil, err
	}
	if session == nil || session.UserID != human.UserID || session.RevokedAtMs != 0 {
		return nil, ErrOIDCReauthenticationRequired
	}
	return user, nil
}

// pendingAuthorization reads a pending, unexpired authorization and its
// client at the revision the request was made against. The hosted page is
// on the project's own host, which alone chooses its project: one a
// presented credential key chose is refused, so no page shows another
// project's request under this one's name, and a request of another project
// is not found in this one.
func (s *OIDCProviderService) pendingAuthorization(ctx context.Context, id string) (*OIDCAuthorization, *OIDCClient, error) {
	if _, err := s.Issuer(ctx); err != nil {
		return nil, nil, err
	}
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.ResolvedByCredential {
		return nil, nil, fmt.Errorf("%w: request", ErrNotFound)
	}
	if !validOIDCAuthorizationID(id) {
		return nil, nil, fmt.Errorf("%w: request", ErrNotFound)
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, nil, err
	}
	authorization, err := store.GetOIDCAuthorization(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if authorization == nil || authorization.Status != OIDCAuthorizationPending || authorization.RevokedAtMs != 0 || authorization.ExpiresAtMs <= s.auth.nowMs() {
		return nil, nil, fmt.Errorf("%w: request", ErrNotFound)
	}
	client, err := store.GetOIDCClient(ctx, authorization.ClientID)
	if err != nil {
		return nil, nil, err
	}
	if client == nil || client.Disabled || client.Revision != authorization.ClientRevision {
		return nil, nil, ErrOIDCClientChanged
	}
	return authorization, client, nil
}

// signInMaxAge is how recent a human's sign-in must be for authorization:
// the project's ceiling, shortened by the request's max_age. A max_age of 0
// is notBefore's to enforce, as every request's is, since no sign-in is ever
// 0 seconds old by the time the human has read the page.
func (s *OIDCProviderService) signInMaxAge(ctx context.Context, authorization *OIDCAuthorization) (time.Duration, error) {
	policy, err := s.projectConfig(ctx)
	if err != nil {
		return 0, err
	}
	maxAge := policy.signInMaxAge()
	if authorization.MaxAgeSec > 0 {
		maxAge = min(maxAge, time.Duration(authorization.MaxAgeSec)*time.Second)
	}
	return maxAge, nil
}

// notBefore is the earliest sign-in a request accepts, in epoch seconds:
// one made at or after the request was. A sign-in from before the request,
// however recent, decides nothing, so a token the human already held from
// anywhere else in the project cannot answer it. auth_time is whole seconds, so the request's own second counts;
// no replica clock skew is allowed for.
func notBefore(authorization *OIDCAuthorization) int64 {
	return authorization.CreatedAtMs / time.Second.Milliseconds()
}

// GetAuthorization is what the hosted page shows the signed-in human: the
// application, the scopes it asks for, and whether the human must consent.
func (s *OIDCProviderService) GetAuthorization(ctx context.Context, human OIDCHuman, id string) (*OIDCAuthorizationView, error) {
	authorization, client, err := s.pendingAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.admitHumanForOIDC(ctx, human, authorization); err != nil {
		return nil, err
	}
	required, err := s.consentRequired(ctx, human.UserID, client, authorization)
	if err != nil {
		return nil, err
	}
	return &OIDCAuthorizationView{Authorization: authorization, ClientName: client.Name, ConsentRequired: required}, nil
}

func (s *OIDCProviderService) consentRequired(ctx context.Context, userID string, client *OIDCClient, authorization *OIDCAuthorization) (bool, error) {
	if authorization.ForceConsent {
		return true, nil
	}
	if !client.RequireConsent {
		return false, nil
	}
	store, err := s.store(ctx)
	if err != nil {
		return false, err
	}
	consent, err := store.GetOIDCConsent(ctx, userID, client.ID)
	if err != nil {
		return false, err
	}
	return !consent.Covers(client, authorization.Scopes), nil
}

// DecideAuthorization records the human's decision and returns the
// relying party's redirect: a single-use code on approval, access_denied on
// refusal, with state and iss either way. Either decision is the signed-in
// human's alone, so both admit the caller as an approval does (ADR-0026 §5):
// holding the request id is not enough to refuse it. An approval records
// consent to the client's current revision for the requested scopes.
func (s *OIDCProviderService) DecideAuthorization(ctx context.Context, human OIDCHuman, id string, expectedRevision int64, approve bool) (string, error) {
	authorization, client, err := s.pendingAuthorization(ctx, id)
	if err != nil {
		return "", err
	}
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", err
	}
	store, err := s.store(ctx)
	if err != nil {
		return "", err
	}
	if _, err := s.admitHumanForOIDC(ctx, human, authorization); err != nil {
		s.auditRefusedHuman(ctx, human.UserID, client.ID, err)
		return "", err
	}
	if !approve {
		if _, err := store.MutateOIDCAuthorization(ctx, id, OIDCAuthorizationMutation{Operation: OIDCMutationDeny, AtMs: s.auth.nowMs(), ExpectedRevision: expectedRevision}); err != nil {
			return "", err
		}
		s.auditDecision(ctx, human.UserID, client.ID, id, false)
		return OIDCAuthorizationResponse(authorization.RedirectURI, issuer, authorization.State, "", oidcRefusal("access_denied", "the human declined"))
	}
	now := s.auth.nowMs()
	code := rand.Text() + rand.Text()
	if _, err := store.MutateOIDCAuthorization(ctx, id, OIDCAuthorizationMutation{
		Operation: OIDCMutationApprove, AtMs: now, ExpectedRevision: expectedRevision,
		UserID: human.UserID, SessionID: human.SignIn.SessionID, AuthTimeSec: human.SignIn.AuthTimeSec, AMR: human.SignIn.AMR,
		CodeHash: oidcDigest(code), CodeExpiresAtMs: min(authorization.ExpiresAtMs, now+OIDCCodeLifetime.Milliseconds()),
	}); err != nil {
		return "", err
	}
	// Consent is written after the approval, not before: a request that is
	// no longer pending records none, and a consent that fails to write
	// leaves an approved code this call never hands to the application,
	// which expires unused, and the human is asked again next time.
	if err := store.PutOIDCConsent(ctx, &OIDCConsent{UserID: human.UserID, ClientID: client.ID, ClientRevision: client.Revision, Scopes: authorization.Scopes, GrantedAtMs: now}); err != nil {
		return "", err
	}
	s.auditDecision(ctx, human.UserID, client.ID, id, true)
	return OIDCAuthorizationResponse(authorization.RedirectURI, issuer, authorization.State, code, nil)
}

func (s *OIDCProviderService) auditDecision(ctx context.Context, userID, clientID, id string, approved bool) {
	s.auth.audit.Log(ctx, audit.EventOIDCAuthorizationDecided, audit.WithActor(userID), audit.WithTarget(id), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"approved": approved, "client_id": clientID}))
}

func (s *OIDCProviderService) auditRefusedHuman(ctx context.Context, userID, clientID string, err error) {
	reason := "admission"
	if errors.Is(err, ErrOIDCReauthenticationRequired) {
		reason = "reauthentication_required"
	}
	s.auth.audit.Log(ctx, audit.EventOIDCAuthorizationRefused, audit.WithActor(userID), audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"reason": reason, "client_id": clientID}))
}

// --- Token endpoint --------------------------------------------------------

// AuthenticateClient is the token endpoint's client authentication. A
// confidential client proves its secret (client_secret_basic or
// client_secret_post, compared as digests in constant time); a public client
// presents none. Every failure is the same ErrUnauthenticated, whether the
// client is unknown, disabled or its secret wrong, and is audited.
func (s *OIDCProviderService) AuthenticateClient(ctx context.Context, clientID, secret string) (*OIDCClient, error) {
	if _, err := s.Issuer(ctx); err != nil {
		return nil, err
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	var client *OIDCClient
	if validOIDCClientID(clientID) {
		if client, err = store.GetOIDCClient(ctx, clientID); err != nil {
			return nil, err
		}
	}
	presented := oidcDigest(secret)
	expected := oidcDigest("")
	if client != nil && client.Confidential() {
		expected = client.SecretHash
	}
	secretMatches := subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1
	if client == nil || client.Disabled || (client.Confidential() && (secret == "" || !secretMatches)) || (!client.Confidential() && secret != "") {
		s.auth.audit.Log(ctx, audit.EventOIDCClientAuthenticationFailed, audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"client_id": truncateForAudit(clientID)}))
		return nil, ErrUnauthenticated
	}
	return client, nil
}

func truncateForAudit(value string) string {
	const maxAuditValue = 128
	if len(value) > maxAuditValue {
		return value[:maxAuditValue]
	}
	return value
}

// RedeemCode exchanges a code for an access token and an ID token. The code
// must be the client's, for the same redirect_uri, with the verifier of its
// challenge, and no verifier when it had none (RFC 9700 §2.1.1). A refusal
// for any of these leaves the code unspent. A code presented after it was
// redeemed revokes the authorization, so the access token it issued stops
// working (RFC 6749 §4.1.2). The human is admitted again, and their session
// must still be held.
func (s *OIDCProviderService) RedeemCode(ctx context.Context, client *OIDCClient, code, redirectURI, verifier string) (*OIDCTokens, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return nil, err
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	codeHash := oidcDigest(code)
	authorization, err := store.FindOIDCAuthorizationByCode(ctx, codeHash)
	if err != nil {
		return nil, err
	}
	if authorization == nil {
		return nil, ErrOIDCGrant
	}
	// A spent code presented again has leaked, whoever presents it.
	if authorization.CodeUsedAtMs != 0 {
		return nil, s.codeReused(ctx, store, authorization, codeHash)
	}
	if authorization.ClientID != client.ID || authorization.RedirectURI != redirectURI {
		return nil, ErrOIDCGrant
	}
	if authorization.Challenge == "" && verifier != "" || authorization.Challenge != "" && !VerifyPKCE(verifier, authorization.Challenge) {
		return nil, ErrOIDCGrant
	}
	if client.Revision != authorization.ClientRevision || client.Disabled {
		return nil, ErrOIDCGrant
	}
	user, sessionEnd, err := s.grantHolder(ctx, authorization)
	if err != nil {
		return nil, err
	}
	policy, err := s.projectConfig(ctx)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	accessToken := oidcAccessTokenPrefix + rand.Text() + rand.Text()
	accessSeconds := min(client.AccessTokenSeconds, policy.maxAccessTokenSeconds())
	// The token ends with the session it came from, at the end its governing
	// policy sets, however long the client's tokens may otherwise last.
	accessExpiresAtMs := min(now+accessSeconds*time.Second.Milliseconds(), sessionEnd)
	expiresIn := (accessExpiresAtMs - now) / time.Second.Milliseconds()
	if expiresIn <= 0 {
		return nil, ErrOIDCGrant
	}
	userClaims, err := s.userClaims(ctx, user, authorization)
	if err != nil {
		return nil, err
	}
	idClaims := jwtpkg.IDTokenClaims{
		OIDCUserClaims: *userClaims,
		Issuer:         issuer, Audience: client.ID, AuthorizedParty: client.ID,
		IssuedAt: now / time.Second.Milliseconds(), ExpiresAt: now/time.Second.Milliseconds() + client.IDTokenSeconds,
		AuthTime: authorization.AuthTimeSec, Nonce: authorization.Nonce, AccessTokenHash: jwtpkg.AccessTokenHash(accessToken),
		SessionID: authorization.SessionID, Purpose: jwtpkg.IDTokenPurpose,
	}
	claimMap, err := idClaims.ClaimsMap()
	if err != nil {
		return nil, err
	}
	idToken, err := s.auth.signer.SignClaims(ctx, claimMap)
	if err != nil {
		return nil, err
	}
	_, err = store.MutateOIDCAuthorization(ctx, authorization.ID, OIDCAuthorizationMutation{
		Operation: OIDCMutationRedeem, AtMs: now, CodeHash: codeHash,
		AccessTokenHash: oidcDigest(accessToken), AccessExpiresAtMs: accessExpiresAtMs,
	})
	if errors.Is(err, ErrOIDCCodeReused) {
		s.auditCodeReused(ctx, authorization)
		return nil, ErrOIDCGrant
	}
	if err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventOIDCTokenIssued, audit.WithActor(authorization.UserID), audit.WithTarget(authorization.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"client_id": client.ID, "scope": strings.Join(authorization.Scopes, " ")}))
	return &OIDCTokens{
		AccessToken: accessToken, IDToken: idToken, Scope: strings.Join(authorization.Scopes, " "),
		ExpiresIn: uint64(expiresIn), //nolint:gosec // positive, by the check above.
	}, nil
}

func (s *OIDCProviderService) codeReused(ctx context.Context, store OIDCProviderRepository, authorization *OIDCAuthorization, codeHash string) error {
	_, err := store.MutateOIDCAuthorization(ctx, authorization.ID, OIDCAuthorizationMutation{Operation: OIDCMutationRedeem, AtMs: s.auth.nowMs(), CodeHash: codeHash})
	if err != nil && !errors.Is(err, ErrOIDCCodeReused) && !errors.Is(err, ErrOIDCGrant) {
		return err
	}
	s.auditCodeReused(ctx, authorization)
	return ErrOIDCGrant
}

func (s *OIDCProviderService) auditCodeReused(ctx context.Context, authorization *OIDCAuthorization) {
	s.auth.audit.Log(ctx, audit.EventOIDCCodeReused, audit.WithActor(authorization.UserID), audit.WithTarget(authorization.ID), audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"client_id": authorization.ClientID}))
}

// grantHolder is the human an approved authorization was given by, if they
// may still hold it: an active human admitted to the project, whose session
// the store still holds and has not outlived the end the governing login
// policy sets it (sessionGrantEnd). It returns that end too, read now, so a
// policy tightened after the token was issued ends the token.
func (s *OIDCProviderService) grantHolder(ctx context.Context, authorization *OIDCAuthorization) (*User, int64, error) {
	accounts := s.base.WithProject(s.auth.projectID(ctx))
	user, err := accounts.GetUser(ctx, authorization.UserID)
	if err != nil {
		return nil, 0, err
	}
	if user == nil || user.IsNonHumanIdentity() || user.IsAnonymous {
		return nil, 0, ErrOIDCGrant
	}
	if err := s.auth.admitHuman(ctx, user, ""); err != nil {
		if isNonHumanIdentityDelegationAdmissionRefusal(err) {
			return nil, 0, ErrOIDCGrant
		}
		return nil, 0, err
	}
	session, err := accounts.GetSessionBySid(ctx, authorization.SessionID)
	if err != nil {
		return nil, 0, err
	}
	if session == nil || session.UserID != user.ID || session.RevokedAtMs != 0 {
		return nil, 0, ErrOIDCGrant
	}
	end, err := s.auth.sessionGrantEnd(ctx, user, session)
	if err != nil {
		return nil, 0, err
	}
	if end <= s.auth.nowMs() {
		return nil, 0, ErrOIDCGrant
	}
	return user, end, nil
}

// --- Userinfo --------------------------------------------------------------

// UserInfo answers a relying party's access token with the claims its
// scopes grant, read now. The token must be one this project issued, unspent
// by a code reuse, unexpired, for a client still at the revision the human
// approved, and the human and their session must still stand.
func (s *OIDCProviderService) UserInfo(ctx context.Context, accessToken string) (*jwtpkg.OIDCUserClaims, error) {
	if _, err := s.Issuer(ctx); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(accessToken, oidcAccessTokenPrefix) {
		return nil, ErrOIDCGrant
	}
	store, err := s.store(ctx)
	if err != nil {
		return nil, err
	}
	authorization, err := store.FindOIDCAuthorizationByAccessToken(ctx, oidcDigest(accessToken))
	if err != nil {
		return nil, err
	}
	if authorization == nil || authorization.RevokedAtMs != 0 || authorization.CodeUsedAtMs == 0 || authorization.AccessExpiresAtMs <= s.auth.nowMs() {
		return nil, ErrOIDCGrant
	}
	client, err := store.GetOIDCClient(ctx, authorization.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Disabled || client.Revision != authorization.ClientRevision {
		return nil, ErrOIDCGrant
	}
	user, _, err := s.grantHolder(ctx, authorization)
	if err != nil {
		return nil, err
	}
	return s.userClaims(ctx, user, authorization)
}

// userClaims are the claims the authorization's scopes grant about user. A
// lookup that fails is an error, never a claim left out, since a relying
// party may grant a role on what is there.
func (s *OIDCProviderService) userClaims(ctx context.Context, user *User, authorization *OIDCAuthorization) (*jwtpkg.OIDCUserClaims, error) {
	claims := &jwtpkg.OIDCUserClaims{Subject: user.ID}
	if slices.Contains(authorization.Scopes, OIDCScopeProfile) {
		claims.OIDCProfileClaims = &jwtpkg.OIDCProfileClaims{Name: user.Name, PreferredUsername: user.Username, Picture: user.AvatarURL}
		if !user.UpdatedAt.IsZero() {
			claims.UpdatedAt = user.UpdatedAt.Unix()
		}
	}
	if slices.Contains(authorization.Scopes, OIDCScopeEmail) && user.Email != "" {
		claims.OIDCEmailClaims = &jwtpkg.OIDCEmailClaims{Email: user.Email, EmailVerified: user.EmailVerified}
	}
	if slices.Contains(authorization.Scopes, OIDCScopeGroups) {
		groups := []string{}
		if s.groups != nil {
			names, err := s.groups.ListUserGroupNames(ctx, user.ID)
			if err != nil {
				return nil, err
			}
			groups = append(groups, names...)
		}
		claims.OIDCGroupsClaims = &jwtpkg.OIDCGroupsClaims{Groups: groups}
	}
	if slices.Contains(authorization.Scopes, OIDCScopeRoles) {
		tenants := []jwtpkg.OIDCTenantClaim{}
		if s.tenants != nil {
			memberships, err := s.tenants.ListMyTenants(ctx, user.ID, SessionSignIn{SessionID: authorization.SessionID, AuthTimeSec: authorization.AuthTimeSec, AMR: authorization.AMR})
			if err != nil {
				return nil, err
			}
			for _, t := range memberships {
				tenants = append(tenants, jwtpkg.OIDCTenantClaim{ID: t.TenantID, Name: t.Name, Role: t.Role})
			}
		}
		claims.OIDCRolesClaims = &jwtpkg.OIDCRolesClaims{Role: effectiveRole(ctx, user), Tenants: tenants}
	}
	return claims, nil
}

// --- Discovery -------------------------------------------------------------

// OIDCDiscovery is the request's project's provider metadata (OIDC
// Discovery §3, RFC 8414), served at the issuer's own
// /.well-known/openid-configuration. Every endpoint is on the project's
// origin, and keys are the
// service's own JWKS, so key rotation reaches relying parties unchanged.
type OIDCDiscovery struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	UserinfoEndpoint                           string   `json:"userinfo_endpoint"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	SubjectTypesSupported                      []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                            []string `json:"claims_supported"`
	PromptValuesSupported                      []string `json:"prompt_values_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	ClaimsParameterSupported                   bool     `json:"claims_parameter_supported"`
	RequestParameterSupported                  bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported               bool     `json:"request_uri_parameter_supported"`
}

// Paths the provider serves, relative to the project's origin.
const (
	OIDCIssuerPath     = "/oidc"
	OIDCDiscoveryPath  = OIDCIssuerPath + "/.well-known/openid-configuration"
	OIDCAuthorizePath  = "/oidc/authorize"
	OIDCTokenPath      = "/oidc/token" //nolint:gosec // A protocol route, never a credential.
	OIDCUserInfoPath   = "/oidc/userinfo"
	OIDCEndSessionPath = "/oidc/end-session"
	OIDCJWKSPath       = "/.well-known/jwks.json"
)

// Discovery is the request's project's metadata.
func (s *OIDCProviderService) Discovery(ctx context.Context) (*OIDCDiscovery, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return nil, err
	}
	origin, err := s.Origin(ctx)
	if err != nil {
		return nil, err
	}
	return &OIDCDiscovery{
		Issuer:                            issuer,
		AuthorizationEndpoint:             origin + OIDCAuthorizePath,
		TokenEndpoint:                     origin + OIDCTokenPath,
		UserinfoEndpoint:                  origin + OIDCUserInfoPath,
		EndSessionEndpoint:                origin + OIDCEndSessionPath,
		JWKSURI:                           origin + OIDCJWKSPath,
		ScopesSupported:                   slices.Clone(OIDCSupportedScopes),
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query"},
		GrantTypesSupported:               []string{OAuthGrantAuthorizationCode},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ClaimsSupported: []string{
			"sub", "iss", "aud", "azp", "exp", "iat", "auth_time", "nonce", "at_hash", "sid",
			"name", "preferred_username", "picture", "updated_at", "email", "email_verified", "groups", "role", "tenants",
		},
		PromptValuesSupported:                      slices.Clone(oidcPrompts),
		AuthorizationResponseIssParameterSupported: true,
	}, nil
}
