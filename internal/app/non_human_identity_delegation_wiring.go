package app

import (
	"context"
	"fmt"
	"net/http"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/service"
)

func configureNonHumanIdentityDelegationSweep(sweep *sweeper, deps Deps) {
	if sweep != nil {
		if _, ok := deps.Repo.(service.NonHumanIdentityDelegationRepository); ok {
			sweep.nonHumanIdentityDelegationSweep = func(ctx context.Context, beforeMs int64, limit int) error {
				return sweepNonHumanIdentityDelegation(ctx, deps.Repo, deps.Projects, deps.Config.DefaultProjectID, beforeMs, limit)
			}
		}
	}
}

func mountIdentityService(
	mux *http.ServeMux, deps Deps, authSvc *service.AuthService, handler *identityconnect.IdentityHandler, returnAllow service.ReturnAllowlist,
	resourceServers service.ResourceServers,
) error {
	connectOpts, err := buildConnectHandlerOptions(deps.Config)
	if err != nil {
		return fmt.Errorf("otelconnect interceptor: %w", err)
	}

	var nonHumanIdentityDelegation *service.NonHumanIdentityDelegationService
	if deps.Config.NonHumanIdentityDelegationEnabled {
		nonHumanIdentityDelegation, err = service.NewNonHumanIdentityDelegationService(authSvc, deps.Repo, resourceServers)
		if err != nil {
			return fmt.Errorf("non-human identity OAuth: %w", err)
		}
	}
	handler.WithNonHumanIdentityDelegation(nonHumanIdentityDelegation)
	if nonHumanIdentityDelegation != nil {
		(&nonHumanIdentityDelegationProtocol{service: nonHumanIdentityDelegation, auth: authSvc, issuer: deps.Config.JWTIssuer}).register(mux)
		mux.Handle(nonHumanIdentityDelegationConsentPath, ui.NonHumanIdentityConsentHandler(deps.Config, authSvc, returnAllow))
	}
	path, svcHandler := identityconnectgen.NewIdentityServiceHandler(handler, connectOpts...)
	mux.Handle(path, svcHandler)

	return nil
}
