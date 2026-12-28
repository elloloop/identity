package apps

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// The addresses the provider answers at, under the project's origin.
const (
	IssuerPath     = "/oidc"
	DiscoveryPath  = IssuerPath + "/.well-known/openid-configuration"
	AuthorizePath  = IssuerPath + "/authorize"
	TokenPath      = IssuerPath + "/token" //nolint:gosec // G101: a route of the protocol, not a credential.
	UserInfoPath   = IssuerPath + "/userinfo"
	EndSessionPath = IssuerPath + "/end-session"
	KeysPath       = "/.well-known/jwks.json"
	SignInPath     = identity.AppSignInPath
	SignedOutPath  = "/auth/oidc/signed-out"
	SAMLAnswerPath = "/saml/answer"
	SAMLMetaPath   = "/saml/metadata"
	SAMLSSOPath    = "/saml/sso"
	SAMLSLOPath    = "/saml/slo"
)

// samlPath returns the path one of SAML's addresses has for an app. A company's app has addresses of its own, so that
// what answers it goes by an issuer no other company shares. The project's own apps share the plain ones.
func samlPath(path, tenantID, clientID string) string {
	if tenantID == "" {
		return path
	}
	return path + "/" + clientID
}

// errNoOrigin is a project whose settings name no address of its own. No token is made in its name.
var errNoOrigin = errors.New("apps: the project has no origin")

// Issuer returns the name the project's provider goes by.
func (s *Service) Issuer(ctx context.Context) (string, error) { return s.onOrigin(ctx, IssuerPath) }

// onOrigin returns the address of a path of this service on the project's own origin. The origin is a setting of the
// project and never the host a request came to: tokens would otherwise name whatever address somebody sent.
func (s *Service) onOrigin(ctx context.Context, path string) (string, error) {
	origin, err := s.d.Origins.Of(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the origin of the project: %w", err)
	}
	if origin == "" {
		return "", errNoOrigin
	}
	return origin + path, nil
}

// Discovery returns what the provider tells a client library about itself. It is a map, so whoever serves another grant
// adds its own entries.
func (s *Service) Discovery(ctx context.Context) (map[string]any, error) {
	if _, err := s.serving(ctx); err != nil {
		return nil, err
	}
	says := map[string]any{
		"scopes_supported":         []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeGroups, ScopeRoles},
		"response_types_supported": []string{"code"},
		"response_modes_supported": []string{"query"},
		"grant_types_supported":    []string{"authorization_code", "refresh_token"},
		"subject_types_supported":  []string{"public"},
		"prompt_values_supported":  []string{promptNone, promptLogin, promptConsent, promptSelect},
		"claims_supported": []string{
			"sub", "iss", "aud", "azp", "exp", "iat", "auth_time", "nonce", "at_hash", "sid", "amr", "name",
			"preferred_username", "picture", "updated_at", "email", "email_verified", "groups", "role", "tenant", "app_role",
		},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"backchannel_logout_supported":                   true,
		"backchannel_logout_session_supported":           true,
		"claims_parameter_supported":                     false,
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
	}
	for name, path := range map[string]string{
		"issuer":                 IssuerPath,
		"authorization_endpoint": AuthorizePath,
		"token_endpoint":         TokenPath,
		"userinfo_endpoint":      UserInfoPath,
		"end_session_endpoint":   EndSessionPath,
		"jwks_uri":               KeysPath,
	} {
		address, err := s.onOrigin(ctx, path)
		if err != nil {
			return nil, err
		}
		says[name] = address
	}
	return says, nil
}
