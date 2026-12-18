package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/oauth"
)

// OAuthOneTimeCodeTTL bounds how long the hosted-callback one-time code
// is valid for. A web app redeems it on the very next page load after the
// 302 to return_to; an app using the code page waits for the human to
// copy the code from the page and paste it in, which a minute covers when,
// as intended, the browser and the app are on the same desk. A tight window
// limits the replay surface. Not config-knobbed: a deployer-tunable here
// would invite someone to widen it into a security hole.
const OAuthOneTimeCodeTTL = 60 * time.Second

// oauthOneTimeCodeBytes is the entropy of a one-time code; the code is
// its hex encoding.
const oauthOneTimeCodeBytes = 32

// pkceBoundOAuthCodePrefix starts every one-time code minted for a sign-in
// whose app sent a code_challenge to /oauth/start. It is not secret and
// grants nothing: it lets the code page show only codes that are useless
// without the app's code_verifier.
const pkceBoundOAuthCodePrefix = "pkce_"

// PKCEBoundOAuthCode reports whether code has the shape of a one-time code
// minted for a sign-in bound to a PKCE challenge. Whether the code exists,
// or is still unspent, only RedeemOAuthCode can tell.
func PKCEBoundOAuthCode(code string) bool {
	random, ok := strings.CutPrefix(code, pkceBoundOAuthCodePrefix)
	if !ok || len(random) != 2*oauthOneTimeCodeBytes {
		return false
	}
	for _, c := range []byte(random) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// HostedOAuthBeginResult is the output of BeginHostedOAuth: the provider
// authorization URL the browser should be 302-redirected to. The state
// + PKCE verifier + return_to are all sealed inside the signed hosted
// state token carried in the URL's `state` parameter, so the callback
// needs nothing else from the browser.
type HostedOAuthBeginResult struct {
	AuthorizationURL string
}

// BeginHostedOAuth mints state + PKCE for the hosted flow and returns
// the provider authorization URL. redirectURI is the identity-owned
// callback (e.g. https://identity.example.com/oauth/callback/google);
// returnTo is the already-allowlist-validated app URL the callback will
// redirect back to. appCodeChallenge is the app's own S256 PKCE
// challenge, or "" when it sent none: the one-time code this sign-in ends
// with is then redeemable only with the matching code_verifier. It reuses
// the same provider Authorizer the headless BeginOAuthLogin uses — there
// is no forked authorization path.
func (s *AuthService) BeginHostedOAuth(
	ctx context.Context,
	provider, redirectURI, returnTo, csrfToken, appCodeChallenge, projectKey string,
) (*HostedOAuthBeginResult, error) {
	if !s.oauthResolver.available(ctx) {
		return nil, ErrOAuthDisabled
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return nil, fmt.Errorf("%w: provider is required", ErrInvalidArgument)
	}
	if strings.TrimSpace(redirectURI) == "" {
		return nil, fmt.Errorf("%w: redirect uri is required", ErrInvalidArgument)
	}
	if strings.TrimSpace(returnTo) == "" {
		return nil, fmt.Errorf("%w: return_to is required", ErrInvalidArgument)
	}
	if strings.TrimSpace(csrfToken) == "" {
		return nil, fmt.Errorf("%w: csrf_token is required", ErrInvalidArgument)
	}
	if appCodeChallenge != "" && !ValidS256Challenge(appCodeChallenge) {
		return nil, fmt.Errorf("%w: code_challenge must be an S256 challenge", ErrInvalidArgument)
	}

	exchanger, ok := s.oauthResolver.exchangerFor(ctx, provider, redirectURI)
	if !ok {
		return nil, fmt.Errorf("%w: unknown oauth provider %q", ErrInvalidArgument, provider)
	}
	authorizer, ok := exchanger.(oauth.Authorizer)
	if !ok {
		return nil, fmt.Errorf("%w: oauth provider %q cannot start authorization", ErrInvalidArgument, provider)
	}

	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("generating oauth state: %w", err)
	}
	codeVerifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		return nil, fmt.Errorf("generating oauth code verifier: %w", err)
	}

	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil, fmt.Errorf("%w: missing project scope", ErrUnauthenticated)
	}

	stateToken, err := oauth.IssueHostedStateToken(
		ctx,
		s.signer,
		provider,
		redirectURI,
		returnTo,
		state,
		codeVerifier,
		csrfToken,
		appCodeChallenge,
		scope.ProjectID,
		oauthStateTokenExpiry,
		s.nowFunc().UTC(),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	// A hub-routed request additionally carries the plaintext project key
	// in front of the signed token, so the callback middleware can scope
	// the request before verification; the signed project_id claim is what
	// actually binds the flow to the project.
	stateToken = oauth.JoinProjectKeyState(projectKey, stateToken)

	// The signed hosted state token IS the OAuth `state` parameter, so
	// the single callback URL can recover provider + verifier + return_to
	// tamper-proof without any server-side per-request storage.
	authorizationURL, err := authorizer.AuthorizationURL(
		withPrompt(ctx, provider),
		redirectURI,
		stateToken,
		oauth.CodeChallengeS256(codeVerifier),
	)
	if err != nil {
		_, mappedErr := s.mapOAuthError(ctx, provider, err)
		return nil, mappedErr
	}

	return &HostedOAuthBeginResult{AuthorizationURL: authorizationURL}, nil
}

// HostedOAuthCallbackResult is the output of CompleteHostedOAuth: the
// validated return_to plus the freshly-minted one-time code the callback
// appends as ?code=<otc>.
type HostedOAuthCallbackResult struct {
	ReturnTo  string
	Code      string
	CSRFToken string
}

// CompleteHostedOAuth runs the hosted callback: it verifies the signed
// hosted state token (recovering provider + PKCE verifier + return_to),
// runs the same OAuthLogin exchange the headless flow uses, then mints a
// single-use one-time code bound to the authenticated user. The caller
// (the HTTP handler) 302-redirects to result.ReturnTo?code=result.Code.
// A failure after the state token verified is a *HostedOAuthRefusalError, which
// the caller redirects to ReturnTo?error=Code.
//
// stateToken is the OAuth `state` value the provider echoed back;
// providerFromPath is the provider segment from the callback path, used
// only to cross-check the token's provider claim.
func (s *AuthService) CompleteHostedOAuth(
	ctx context.Context,
	providerFromPath, code, stateToken, appleUserPayload, ipAddr, userAgent string,
	csrfTokens []string,
) (*HostedOAuthCallbackResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	claims, err := s.verifyHostedOAuthReturn(ctx, providerFromPath, stateToken, csrfTokens)
	if err != nil {
		return nil, err
	}

	// From here the state token has proven ReturnTo, so a refusal goes back to
	// the app as an error code instead of a dead end on this origin.
	//
	// Reuse the headless exchange end to end: same state-token-free path
	// (we already verified the hosted token), passing the recovered
	// verifier so PKCE completes. OAuthLogin upserts the user and mints
	// the identity token pair internally; we discard those tokens and
	// hand back a one-time code instead — the SPA re-mints via redeem.
	result, err := s.OAuthLogin(ctx, OAuthLoginParams{
		Code:             code,
		Provider:         claims.Provider,
		RedirectURI:      claims.RedirectURI,
		CodeVerifier:     claims.CodeVerifier,
		State:            "", // state already verified against the hosted token
		StateToken:       "", // no headless state token in the hosted flow
		AppleUserPayload: appleUserPayload,
		IPAddr:           ipAddr,
		UserAgent:        userAgent,
	})
	// The DOB ticket belongs in the authenticated redemption response, never
	// a redirect URL. Every other denial still refuses the callback.
	if err != nil && (!errors.Is(err, ErrDOBRequired) || result == nil || result.User == nil) {
		return nil, &HostedOAuthRefusalError{ReturnTo: claims.ReturnTo, CSRFToken: claims.CSRFToken, Code: hostedOAuthErrorCode(err), Err: err}
	}

	otc, err := s.mintOAuthOneTimeCode(ctx, result.User.ID, claims.AppCodeChallenge)
	if err != nil {
		return nil, &HostedOAuthRefusalError{ReturnTo: claims.ReturnTo, CSRFToken: claims.CSRFToken, Code: HostedOAuthErrorServer, Err: err}
	}

	return &HostedOAuthCallbackResult{ReturnTo: claims.ReturnTo, Code: otc, CSRFToken: claims.CSRFToken}, nil
}

// The error codes the hosted callback hands back to the app as
// return_to?error=<code>. The three account codes are given only for the
// account the provider proved, so they say nothing about any other account;
// access_denied, server_error and temporarily_unavailable are the RFC 6749
// codes. They are part of the wire contract.
const (
	HostedOAuthErrorEmailNotVerified = "email_not_verified"
	HostedOAuthErrorAccountDisabled  = "account_disabled"
	HostedOAuthErrorAccountLocked    = "account_locked"
	HostedOAuthErrorAccessDenied     = "access_denied"
	HostedOAuthErrorServer           = "server_error"
	HostedOAuthErrorUnavailable      = "temporarily_unavailable"
)

// HostedOAuthRefusalError is CompleteHostedOAuth's error once the state token has
// proven ReturnTo: the callback redirects there with Code as error=. Err is
// for the server's log only.
type HostedOAuthRefusalError struct {
	ReturnTo  string
	CSRFToken string
	Code      string
	Err       error
}

func (r *HostedOAuthRefusalError) Error() string {
	return "hosted oauth refused (" + r.Code + "): " + r.Err.Error()
}

func (r *HostedOAuthRefusalError) Unwrap() error { return r.Err }

// hostedOAuthErrorCode names a refused hosted sign-in for the app. Every
// refusal without a code of its own is access_denied, so a refusal over
// another account (a provider address that does not prove it) reads like a
// failed exchange; only an unexpected failure is server_error.
func hostedOAuthErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrEmailVerificationRequired):
		return HostedOAuthErrorEmailNotVerified
	case errors.Is(err, ErrAccountNotActive):
		return HostedOAuthErrorAccountDisabled
	case errors.Is(err, ErrAccountLocked):
		return HostedOAuthErrorAccountLocked
	case errors.Is(err, ErrOAuthDisabled),
		errors.Is(err, ErrUnavailable),
		errors.Is(err, ErrAssuranceUnavailable):
		return HostedOAuthErrorUnavailable
	case errors.Is(err, ErrUnauthenticated),
		errors.Is(err, ErrInvalidArgument),
		errors.Is(err, ErrPermissionDenied),
		errors.Is(err, ErrAccessNotAllowed),
		errors.Is(err, ErrSignupByInvitationOnly),
		errors.Is(err, ErrSignupDisabled),
		errors.Is(err, ErrAccountKindOff),
		errors.Is(err, ErrInvitationPending),
		errors.Is(err, ErrIDVRequired),
		errors.Is(err, ErrSSORequired),
		errors.Is(err, ErrProductAgeRestricted),
		errors.Is(err, ErrDOBRequired):
		return HostedOAuthErrorAccessDenied
	default:
		return HostedOAuthErrorServer
	}
}

// mintOAuthOneTimeCode generates an opaque code, stores its hash bound
// to userID and codeChallenge with a short TTL, and returns the
// plaintext. Only the hash is persisted; the plaintext lives solely in
// the callback redirect.
func (s *AuthService) mintOAuthOneTimeCode(ctx context.Context, userID, codeChallenge string) (string, error) {
	now := s.nowMs()
	raw := randomToken(oauthOneTimeCodeBytes)
	if codeChallenge != "" {
		raw = pkceBoundOAuthCodePrefix + raw
	}
	_, err := s.repo(ctx).CreateOAuthOneTimeCode(ctx, &OAuthOneTimeCodeRecord{
		CodeHash:      sha256Hex(raw),
		UserID:        userID,
		CodeChallenge: codeChallenge,
		ExpiresAt:     now + OAuthOneTimeCodeTTL.Milliseconds(),
		CreatedAt:     now,
	})
	if err != nil {
		return "", fmt.Errorf("creating oauth one-time code: %w", err)
	}
	return raw, nil
}

// RedeemOAuthCode exchanges the single-use hosted-flow code for a fresh
// token pair. The repository's ConsumeOAuthOneTimeCode is the
// serialization point: it atomically consumes the code (single winner
// across replicas) and returns the bound user, after which tokens are
// minted via the same issueTokens path every other login uses.
// codeVerifier is the app's RFC 7636 verifier when it sent a
// code_challenge to /oauth/start, else "". A replay, an expired code, an
// unknown code, and a verifier that does not match the code's challenge
// (a missing one, or one for a code bound to none, included) all return
// ErrOAuthCodeInvalid; only the last leaves the code redeemable.
func (s *AuthService) RedeemOAuthCode(ctx context.Context, code, codeVerifier, ipAddr, userAgent string) (*LoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if !s.oauthResolver.available(ctx) {
		return nil, ErrOAuthDisabled
	}
	if strings.TrimSpace(code) == "" {
		return nil, s.refuse(ctx, refusal.OAuthCodeInvalid, ErrOAuthCodeInvalid)
	}
	codeChallenge := ""
	if codeVerifier != "" {
		if !ValidPKCEVerifier(codeVerifier) {
			return nil, fmt.Errorf("%w: code_verifier must be 43-128 characters of A-Z, a-z, 0-9, -, ., _ and ~", ErrInvalidArgument)
		}
		codeChallenge = oauth.CodeChallengeS256(codeVerifier)
	}

	rec, err := s.repo(ctx).ConsumeOAuthOneTimeCode(ctx, sha256Hex(code), codeChallenge, s.nowMs())
	if err != nil {
		if errors.Is(err, ErrOAuthCodeInvalid) {
			return nil, s.refuse(ctx, refusal.OAuthCodeInvalid, ErrOAuthCodeInvalid)
		}
		return nil, fmt.Errorf("consuming oauth one-time code: %w", err)
	}

	user, err := s.repo(ctx).GetUser(ctx, rec.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, s.refuse(ctx, refusal.OAuthCodeInvalid, ErrOAuthCodeInvalid)
	}

	if ctx, err = s.activeProjectPolicyContext(ctx); err != nil {
		return nil, err
	}
	if err := s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, s.refuseOAuthGate(ctx, user, "", err)
	}

	// The hosted code was minted only after a verified provider login, so
	// this is an oauth authentication; consult the tenant's LoginPolicy
	// before issuing tokens, matching the headless OAuthLogin path.
	decision, err := s.enforceLoginPolicy(ctx, user.Email, LoginMethodOAuth)
	if err != nil {
		return nil, err
	}
	if user.TotpRequired || decision.RequireSecondFactor {
		return s.requireSecondFactor(ctx, user, decision.RequireSecondFactor, "", ipAddr, userAgent)
	}

	accessToken, refreshToken, err := s.issueTokens(ctx, user, ipAddr, userAgent, credentialEnrollment{Trusted: true})
	if err != nil {
		return nil, err
	}

	observability.LoggerFor(ctx, s.logger).Info("oauth_code_redeemed", zap.String("user_id", user.ID))
	s.audit.Log(
		ctx, audit.EventOAuthLogin,
		audit.WithActor(user.ID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": "hosted_redeem"}),
	)

	return &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}

// CancelHostedOAuth recovers only the signed, browser-bound return destination;
// a provider refusal never exchanges a code or authenticates the browser.
func (s *AuthService) CancelHostedOAuth(ctx context.Context, provider, state string, csrfTokens []string) (*HostedOAuthRefusalError, error) {
	claims, err := s.verifyHostedOAuthReturn(ctx, provider, state, csrfTokens)
	if err != nil {
		return nil, err
	}
	return &HostedOAuthRefusalError{ReturnTo: claims.ReturnTo, CSRFToken: claims.CSRFToken, Code: HostedOAuthErrorAccessDenied, Err: ErrUnauthenticated}, nil
}

func (s *AuthService) verifyHostedOAuthReturn(ctx context.Context, providerFromPath, stateToken string, csrfTokens []string) (*oauth.HostedStateClaims, error) {
	_, stateToken = oauth.SplitProjectKeyState(stateToken)

	claims, err := oauth.VerifyHostedStateToken(stateToken, s.signer, s.nowFunc().UTC())
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Info("hosted_oauth_state_validation_failed", zap.Error(err))
		return nil, s.refuse(ctx, refusal.OAuthStateInvalid, fmt.Errorf("%w: invalid oauth state", ErrUnauthenticated))
	}
	matchedCSRFToken := 0
	for _, token := range csrfTokens {
		matchedCSRFToken |= subtle.ConstantTimeCompare([]byte(claims.CSRFToken), []byte(token))
	}
	if matchedCSRFToken != 1 {
		return nil, s.refuse(ctx, refusal.OAuthCSRFMismatch, fmt.Errorf("%w: csrf mismatch", ErrUnauthenticated), refusal.Provider(claims.Provider))
	}
	if want := strings.ToLower(strings.TrimSpace(providerFromPath)); want != "" && claims.Provider != want {
		return nil, s.refuse(ctx, refusal.OAuthProviderMismatch, fmt.Errorf("%w: provider mismatch", ErrUnauthenticated), refusal.Provider(claims.Provider))
	}

	// The token's project_id claim must name the project the request
	// resolved to: a state minted for project A cannot complete a login in
	// project B, whatever prefix or host the callback arrived with.
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || claims.ProjectID != scope.ProjectID {
		return nil, s.refuse(ctx, refusal.OAuthProjectMismatch, fmt.Errorf("%w: project mismatch", ErrUnauthenticated),
			refusal.TokenProjectID(claims.ProjectID), refusal.Provider(claims.Provider))
	}

	return claims, nil
}
