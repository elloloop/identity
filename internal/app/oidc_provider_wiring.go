package app

import (
	"context"
	"fmt"
	"net/http"
	"time"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// OIDCProviderProcedures are the OpenID Connect provider's RPCs, which share
// its per-address budget with its browser-facing HTTP endpoints. The gRPC
// bridge throttles them by the same list.
var OIDCProviderProcedures = []string{
	identityconnectgen.IdentityServiceGetOIDCAuthorizationProcedure,
	identityconnectgen.IdentityServiceDecideOIDCAuthorizationProcedure,
	identityconnectgen.IdentityServiceAdminCreateOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminGetOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminListOIDCClientsProcedure,
	identityconnectgen.IdentityServiceAdminUpdateOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminRotateOIDCClientSecretProcedure,
	identityconnectgen.IdentityServiceCreateProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceGetProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceListProjectOIDCClientsProcedure,
	identityconnectgen.IdentityServiceUpdateProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceRotateProjectOIDCClientSecretProcedure,
}

// buildOIDCProvider builds the provider GATEWAY_OIDC_PROVIDER_ENABLED turns
// on, and hands it to the control-plane admin service when there is one. With
// the setting off the app builds none and returns nil.
func buildOIDCProvider(deps Deps, auth *service.AuthService, groups *service.GroupService, memberships *service.MembershipService, controlAdmin *service.ControlPlaneAdminService) (*service.OIDCProviderService, error) {
	if !deps.Config.OIDCProviderEnabled {
		return nil, nil //nolint:nilnil // a nil provider is how the app says the feature is off; every consumer takes nil to mean that
	}
	provider, err := service.NewOIDCProviderService(auth, deps.Repo, deps.ProjectScopes, groups, memberships)
	if err != nil {
		return nil, fmt.Errorf("OpenID Connect provider: %w", err)
	}
	if controlAdmin != nil {
		controlAdmin.WithOIDCProvider(provider, deps.ProjectScopes)
	}
	return provider, nil
}

// mountOIDCProvider serves the protocol and the hosted sign-in page. With no
// provider it mounts nothing, so every route answers not found.
func mountOIDCProvider(mux *http.ServeMux, cfg *config.Config, provider *service.OIDCProviderService, options ui.OptionsSource, returnAllow service.ReturnAllowlist) {
	if provider == nil {
		return
	}
	(&oidcProviderProtocol{service: provider}).register(mux)
	mux.Handle(service.OIDCSignInPagePath, ui.OIDCSignInHandler(options, returnAllow))
	mux.Handle(service.OIDCSignedOutPagePath, ui.OIDCSignedOutHandler())
}

// oidcProviderRateLimits are the provider's per-address budgets: the token
// endpoint's own, where a secret or a code could be guessed, and one shared
// by the browser-facing endpoints and the provider's RPCs.
func oidcProviderRateLimits(window time.Duration, cfg *config.Config) []middleware.PathLimit {
	if !cfg.OIDCProviderEnabled {
		return nil
	}
	token := middleware.NewFixedWindowLimiter(window, cfg.OIDCProviderTokenPerIP, 0)
	browser := middleware.NewFixedWindowLimiter(window, cfg.OIDCProviderPerIP, 0)
	limits := []middleware.PathLimit{{PathPrefix: service.OIDCTokenPath, Tag: "oidc_provider_token", Limiter: token}}
	for _, path := range append([]string{service.OIDCAuthorizePath, service.OIDCUserInfoPath, service.OIDCEndSessionPath}, OIDCProviderProcedures...) {
		limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: "oidc_provider", Limiter: browser})
	}
	return limits
}

// configureOIDCProviderSweep deletes, project by project, authorizations
// nothing in which can still be used.
func configureOIDCProviderSweep(sweep *sweeper, deps Deps) {
	if sweep == nil || !deps.Config.OIDCProviderEnabled {
		return
	}
	if _, ok := deps.Repo.(service.OIDCProviderRepository); !ok {
		return
	}
	sweep.oidcProviderSweep = func(ctx context.Context, beforeMs int64, limit int) error {
		return sweepOIDCProvider(ctx, deps.Repo, deps.Projects, deps.Config.DefaultProjectID, beforeMs, limit)
	}
}

func sweepOIDCProvider(ctx context.Context, base service.Repository, projects service.ProjectLister, defaultProject string, beforeMs int64, limit int) error {
	return sweepEachProject(ctx, base, projects, defaultProject, func(project service.Repository) error {
		store, ok := project.(service.OIDCProviderRepository)
		if !ok {
			return service.ErrServiceUnavailable
		}
		return store.DeleteExpiredOIDCAuthorizations(ctx, beforeMs, limit)
	})
}
