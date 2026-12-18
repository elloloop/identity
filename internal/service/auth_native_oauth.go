package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/oauth"
)

// NativeIDTokenVerifier verifies a native mobile-SDK ID token (Google idToken /
// Apple identityToken / Microsoft id_token) server-side — signature, issuer,
// expiry, audience, and the nonce (Apple/Microsoft) — returning the
// provider-asserted identity. The accepted audience set and Microsoft
// issuer/tenant pinning are supplied per-request (resolved from the project
// scope) via oauth.NativeVerifyParams. It is the seam NativeOAuthLogin depends
// on instead of the concrete *oauth.NativeVerifier so the login flow's
// verification-result branches (an unverified provider email, a provider that
// returns no email) are testable without minting signed JWTs against a live
// JWKS endpoint. *oauth.NativeVerifier satisfies it.
type NativeIDTokenVerifier interface {
	Verify(ctx context.Context, params oauth.NativeVerifyParams) (*oauth.NativeVerification, error)
}

// NativeOAuthLoginParams are the inputs to NativeOAuthLogin. IDToken is the
// JWT a native SDK returned (Google idToken / Apple identityToken); Nonce is
// the RAW Apple nonce (empty for Google).
type NativeOAuthLoginParams struct {
	Provider  string
	IDToken   string
	Product   string
	Nonce     string
	IPAddr    string
	UserAgent string
}

// NativeOAuthLogin verifies a native mobile-SDK ID token against the resolved
// project's per-project config, then reuses the SAME social account-linking +
// token-issuance path as the hosted OAuthLogin.
//
// The flow is, in order:
//
//  1. gate on the enabled flag;
//  2. resolve product→project and inject a ProjectScope — this happens BEFORE
//     verification because the accepted native audiences (and Microsoft
//     issuer/tenant pinning) are PER-PROJECT (config_json), so the project must
//     be known first. This resolve-before-verify order is security-sensitive:
//     it is what binds the token to exactly one project's audiences — do not
//     revert it to verify-first;
//  3. verify the ID token server-side against the RESOLVED PROJECT's config
//     (signature, issuer, expiry, that project's native audiences; for Microsoft
//     the issuer is derived from the token's tid, optionally tenant-pinned; the
//     nonce is checked for Apple as hex(SHA-256(raw)) and for Microsoft
//     verbatim);
//  4. record the token's replay key (single-use), then link (provider, sub)
//     then email, creating the user if new, and issue the token pair.
//
// It carries the same enumeration-safety and verified-email posture as
// OAuthLogin: a provider-verified identity proves email control, so the user
// is upserted with email_verified=true and any planted credentials are cleared.
func (s *AuthService) NativeOAuthLogin(ctx context.Context, params NativeOAuthLoginParams) (*LoginResult, error) {
	if !s.cfg.NativeOAuthEnabled || s.nativeVerifier == nil {
		return nil, fmt.Errorf("%w", ErrNativeOAuthDisabled)
	}

	provider := strings.ToLower(strings.TrimSpace(params.Provider))
	switch provider {
	case "google", "apple", "microsoft":
	default:
		return nil, fmt.Errorf("%w: unsupported provider %q", ErrInvalidArgument, provider)
	}
	if strings.TrimSpace(params.IDToken) == "" {
		return nil, fmt.Errorf("%w: missing id_token", ErrInvalidArgument)
	}

	// Resolve the product to a project FIRST: the accepted native audiences are
	// per-project (config_json), so the project must be known before the token
	// can be verified. Scope the rest of the call to it so linking + token
	// issuance write under the product's project, independent of the request
	// Host (native calls carry none).
	scope, err := s.resolveNativeProject(ctx, params.Product)
	if err != nil {
		return nil, err
	}
	ctx = WithProjectScope(ctx, scope)

	// Verify the token against the resolved project's native audiences (and, for
	// Microsoft, its issuer/tenant pinning). A project that configures none for
	// the provider cannot use it natively — the verifier rejects an empty
	// audience set — so a token minted for one project cannot be redeemed under
	// another.
	verified, err := s.nativeVerifier.Verify(ctx, s.nativeVerifyParams(scope, provider, params))
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Info("native_oauth_login_failed",
			zap.String("provider", provider),
			zap.String("project", scope.ProjectID), zap.Error(err))
		s.audit.Log(
			ctx, audit.EventOAuthLogin,
			audit.WithIP(params.IPAddr), audit.WithUserAgent(params.UserAgent),
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{
				"provider": provider,
				"native":   true,
				"project":  scope.ProjectID,
				"reason":   "token_verification_failed",
			}),
		)
		return nil, s.mapOAuthErr(ctx, provider, err)
	}
	identity := verified.Identity

	// Replay protection: a native ID token is a bearer JWT valid until its
	// `exp`, so a captured token could be redeemed more than once. Record the
	// token's replay key BEFORE issuing any session; the first redemption
	// wins, a second presentation of the SAME token hits the unique index and
	// is rejected as Unauthenticated. Scoped to the resolved project (the
	// token is bound to the product's OAuth client id), mirroring every other
	// ephemeral auth artifact.
	if err := s.recordNativeRedemption(ctx, verified); err != nil {
		if errors.Is(err, ErrNativeTokenReplayed) {
			observability.LoggerFor(ctx, s.logger).Info("native_oauth_login_replay",
				zap.String("provider", provider),
				zap.String("project", scope.ProjectID))
			s.audit.Log(
				ctx, audit.EventOAuthLogin,
				audit.WithIP(params.IPAddr), audit.WithUserAgent(params.UserAgent),
				audit.WithSuccess(false),
				audit.WithDetails(map[string]any{
					"provider": provider,
					"native":   true,
					"project":  scope.ProjectID,
					"reason":   "token_replay",
				}),
			)
			return nil, fmt.Errorf("%w", ErrUnauthenticated)
		}
		return nil, err
	}

	// Canonicalize the provider email so the by-email lookup/create in
	// upsertOAuthUser → resolveOrCreateUserByEmail uses the SAME canonical key
	// every other flow stores under, rather than minting a duplicate of an
	// account held as alicesmith@gmail.com. emailaddr.Canonicalize trims + lowercases,
	// so the empty-email guard still holds. Canonicalized ONCE here; carried as
	// cemail into upsert/resolve (gate) and as email (string) for logging.
	cemail, usable := canonicalMailbox(identity.Email)
	email := string(cemail)
	if email == "" {
		return nil, fmt.Errorf("%w: provider returned no email", ErrUnauthenticated)
	}
	if !usable {
		return nil, fmt.Errorf("%w: provider returned an email with no usable mailbox", ErrUnauthenticated)
	}

	user, isNew, err := s.upsertOAuthUser(ctx, identity, cemail, params.IPAddr, params.UserAgent)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.activeProjectPolicyContext(ctx); err != nil {
		return nil, err
	}
	if err := s.checkAccountStatus(ctx, user, params.IPAddr, params.UserAgent, sessionGateSignIn); err != nil {
		return nil, err
	}

	// Project access mode (login context) — the resolved project's config is
	// bound to ctx above, so a restricted project denies a returning
	// (provider, sub) non-member here just as the hosted flow does. JIT creation
	// of a NEW user is gated as self-signup inside resolveOrCreateUserByEmail.
	// user.Email is the DB-persisted (canonical) account email; wrap once
	// (idempotent, self-heals a legacy row).
	if err := s.enforceAccountAccessLogin(ctx, user); err != nil {
		return nil, err
	}

	decision, err := s.enforceLoginPolicy(ctx, user.Email, LoginMethodOAuth)
	if err != nil {
		return nil, err
	}
	if user.TotpRequired || decision.RequireSecondFactor {
		return s.requireSecondFactor(ctx, user, decision.RequireSecondFactor, "", params.IPAddr, params.UserAgent)
	}

	accessToken, refreshToken, err := s.issueTokens(ctx, user, params.IPAddr, params.UserAgent, credentialEnrollment{Trusted: true})
	if err != nil {
		return nil, err
	}
	observability.LoggerFor(ctx, s.logger).Info(
		"native_oauth_login_success",
		zap.String("email", redactEmail(email)),
		zap.String("provider", provider),
		zap.String("project", scope.ProjectID),
		zap.String("user_id", user.ID),
	)

	s.audit.Log(
		ctx, audit.EventOAuthLogin,
		audit.WithActor(user.ID), audit.WithIP(params.IPAddr), audit.WithUserAgent(params.UserAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"provider": provider,
			"native":   true,
			"email":    email,
			"new_user": isNew,
			"project":  scope.ProjectID,
		}),
	)

	return &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}

// recordNativeRedemption records the verified token's replay key so the same
// bearer token cannot be redeemed twice. A verification with no replay key
// (only the fake verifier used in tests can produce that) skips the write —
// the concrete verifier always derives one. Returns ErrNativeTokenReplayed
// when the key was already recorded (a replay), else any infrastructure error.
func (s *AuthService) recordNativeRedemption(ctx context.Context, verified *oauth.NativeVerification) error {
	if verified.ReplayKey == "" {
		return nil
	}
	_, err := s.repo(ctx).RecordNativeTokenRedemption(ctx, &NativeTokenRedemptionRecord{
		ReplayKey: verified.ReplayKey,
		ExpiresAt: verified.ExpiresAtMs,
		CreatedAt: s.nowMs(),
	})
	return err
}

// resolveNativeProject maps a native client's product selector to the
// ProjectScope token issuance is bound to. Resolution:
//
//  1. look the product up (case-insensitively) among the selectors the
//     operator claimed for projects (AdminClaimNativeProduct); if claimed,
//     use the claiming project's id, else treat the ORIGINAL (trimmed,
//     case-preserved) product string AS a project id — project ids are
//     case-sensitive, so the fallback must not lower-case;
//  2. with a control plane (postgres), require that project to exist and be
//     active (ProjectStore.GetProjectByID via ActiveProjectByID); an unknown
//     project is InvalidArgument;
//  3. without a control plane (memory), accept only the product that resolves
//     to cfg.DefaultProjectID — there is no other project to scope to.
//
// An empty or unresolvable product is ErrInvalidArgument.
func (s *AuthService) resolveNativeProject(ctx context.Context, product string) (*ProjectScope, error) {
	product = strings.TrimSpace(product)
	if product == "" {
		return nil, fmt.Errorf("%w: missing product", ErrInvalidArgument)
	}

	// A claimed selector is case-insensitive (stored lower-cased), but the
	// fallback project id is the verbatim product — a project id may be
	// mixed-case, and lower-casing it would never match an upper-case id.
	projectID := product
	if s.nativeProducts != nil {
		claimedBy, claimed, err := s.nativeProducts.ProjectIDForNativeProduct(ctx, normalizeProductSlug(product))
		if err != nil {
			return nil, fmt.Errorf("resolve native product: %w", err)
		}
		if claimed {
			projectID = claimedBy
		}
	}

	if s.activeProjects != nil {
		p, err := s.activeProjects.ActiveProjectByID(ctx, projectID)
		if err != nil {
			// An infrastructure failure must not be reported as a client error;
			// surface it so the handler maps it to Internal.
			return nil, fmt.Errorf("resolve native project: %w", err)
		}
		if p == nil {
			return nil, fmt.Errorf("%w: unknown product %q", ErrInvalidArgument, product)
		}
		return &ProjectScope{
			ProjectID: p.ID, StorageScopeID: p.StorageScopeID, OAuth: p.OAuth, Access: p.Access,
			Products: p.Products, Jurisdictions: p.Jurisdictions, Accounts: p.Accounts, Branding: p.Branding, Links: p.Links,
			AgeGate: p.AgeGate, Guardian: p.Guardian, EmailDelivery: p.EmailDelivery,
			LoginDefaults: p.Login, Sessions: p.Sessions, Lifetimes: p.Lifetimes, Cooldowns: p.Cooldowns,
		}, nil
	}

	// No control plane: only the default project exists. Its native audiences
	// come from the env seed (nativeAudiences falls back for the default
	// project), so no config_json is loaded here; its access mode likewise comes
	// from the env-configured default (GATEWAY_DEFAULT_PROJECT_ACCESS_MODE),
	// matching the middleware's default-project pin so native login is gated the
	// same way as every other path.
	if projectID != s.cfg.DefaultProjectID {
		return nil, fmt.Errorf("%w: unknown product %q", ErrInvalidArgument, product)
	}
	scope := &ProjectScope{
		ProjectID:      projectID,
		StorageScopeID: s.cfg.DefaultTenantID,
		// Precomputed once at construction (buildDefaultProjectAccess) rather than
		// re-split/re-punycoded per login.
		Access:   s.defaultProjectAccess,
		Accounts: s.defaultProjectAccounts,
	}
	scope.TakeHostDefaults(s.cfg)
	return scope, nil
}

// nativeVerifyParams builds the per-request verifier inputs from the resolved
// project scope: the accepted native audiences for (project, provider) and, for
// Microsoft, the project's issuer/tenant pinning.
func (s *AuthService) nativeVerifyParams(scope *ProjectScope, provider string, params NativeOAuthLoginParams) oauth.NativeVerifyParams {
	vp := oauth.NativeVerifyParams{
		Provider:  provider,
		IDToken:   params.IDToken,
		RawNonce:  params.Nonce,
		Audiences: s.nativeAudiences(scope, provider),
	}
	if provider == "microsoft" {
		tenantID, allowed, issuerFormat := s.microsoftTenantPinning(scope)
		vp.MicrosoftTenantID = tenantID
		vp.MicrosoftAllowedTenants = allowed
		vp.MicrosoftIssuerFormat = issuerFormat
	}
	return vp
}

// microsoftTenantPinning resolves the Microsoft tenant-pinning inputs for the
// resolved project, mirroring nativeAudiences precedence: an authored tenant pin
// (tenant_id or allowed_tenants) in the project's config_json oauth.microsoft
// block wins; else, for the DEFAULT PROJECT (and a control-plane-less
// deployment, which pins every request to it), the env seed
// (GATEWAY_MICROSOFT_TENANT_ID / GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS). A
// project block that sets NO tenant fields (e.g. a native-audiences-only block)
// does NOT suppress the env pin — otherwise a default project that authored a
// block for audiences alone would silently lose its env tenant pin. A
// non-default project with no pin anywhere stays fully multi-tenant, so its
// Microsoft email is trusted only when the token proves xms_edov — the nOAuth
// guard the verifier enforces. The block's issuer_format is always honoured.
func (s *AuthService) microsoftTenantPinning(scope *ProjectScope) (tenantID string, allowed []string, issuerFormat string) {
	if m := scope.OAuth.Microsoft; m != nil {
		issuerFormat = m.IssuerFormat
		if m.TenantID != "" || len(m.AllowedTenants) > 0 {
			return m.TenantID, m.AllowedTenants, issuerFormat
		}
	}
	if s.cfg.IsDefaultProject(scope.ProjectID) {
		return s.cfg.MicrosoftTenantID, s.cfg.MicrosoftAllowedTenantList(), issuerFormat
	}
	return "", nil, issuerFormat
}

// nativeAudiences resolves the accepted native `aud` allow-list for a provider
// and the request's resolved project, mirroring the hosted-flow precedence:
//
//  0. none when the project's source for the provider is none;
//  1. the project's config_json oauth.<provider>.native_audiences;
//  2. else, for the DEFAULT PROJECT (and a control-plane-less deployment, which
//     pins every request to the default project), the env seed
//     GATEWAY_NATIVE_OAUTH_<PROVIDER>_AUDIENCES;
//  3. else — a non-default project with none configured — nil, which the
//     verifier rejects, so the provider is unavailable for that project.
func (s *AuthService) nativeAudiences(scope *ProjectScope, provider string) []string {
	if s.oauthResolver != nil && s.oauthResolver.sourceFor(scope.ProjectID, provider, scope.OAuth) == IntegrationSourceNone {
		// The project turned the provider off: no sign-in through it, native
		// included.
		return nil
	}
	if auds := scope.OAuth.nativeAudiences(provider); len(auds) > 0 {
		return auds
	}
	if s.cfg.IsDefaultProject(scope.ProjectID) {
		return s.cfg.NativeOAuthAudienceList(provider)
	}
	return nil
}
