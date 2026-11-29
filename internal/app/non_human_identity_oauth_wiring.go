package app

import (
	"context"
	"fmt"
	"net/http"

	"connectrpc.com/connect"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/service"
)

func configureNonHumanIdentityOAuthSweep(sweep *sweeper, deps Deps) {
	if sweep != nil {
		if _, ok := deps.Repo.(service.NonHumanIdentityOAuthRepository); ok {
			sweep.nonHumanIdentityOAuthSweep = func(ctx context.Context, beforeMs int64, limit int) error {
				return sweepNonHumanIdentityOAuth(ctx, deps.Repo, deps.Projects, deps.Config.DefaultProjectID, beforeMs, limit)
			}
		}
	}
}

func mountIdentityService(
	mux *http.ServeMux, deps Deps, authSvc *service.AuthService, handler *identityconnect.IdentityHandler, nonHumanIdentityKeys *service.NonHumanIdentityKeyService, returnAllow service.ReturnAllowlist,
) error {
	connectOpts, err := buildConnectHandlerOptions(deps.Config)
	if err != nil {
		return fmt.Errorf("otelconnect interceptor: %w", err)
	}

	var nonHumanIdentityOAuth *service.NonHumanIdentityOAuthService
	if deps.Config.NonHumanIdentityOAuthEnabled {
		nonHumanIdentityOAuth, err = service.NewNonHumanIdentityOAuthService(authSvc, deps.Repo)
		if err != nil {
			return fmt.Errorf("non-human identity OAuth: %w", err)
		}
	}
	handler.WithNonHumanIdentityOAuth(nonHumanIdentityOAuth)
	if nonHumanIdentityOAuth != nil {
		(&nonHumanIdentityOAuthProtocol{service: nonHumanIdentityOAuth, auth: authSvc, issuer: deps.Config.JWTIssuer}).register(mux)
		mux.Handle(nonHumanIdentityOAuthConsentPath, ui.NonHumanIdentityConsentHandler(deps.Config, authSvc, returnAllow))
	}
	connectOpts = append(connectOpts, connect.WithConditionalHandlerOptions(func(spec connect.Spec) []connect.HandlerOption {
		switch spec.Procedure {
		case identityconnectgen.IdentityServiceIntrospectNonHumanIdentityMachineProcedure, identityconnectgen.IdentityServiceCreateNonHumanIdentityMachineChallengeProcedure, identityconnectgen.IdentityServiceRegisterNonHumanIdentityMachineIdentityKeyProcedure, identityconnectgen.IdentityServiceRegisterNonHumanIdentityMachineProcedure, identityconnectgen.IdentityServiceListNonHumanIdentityMachinesProcedure, identityconnectgen.IdentityServiceSelectNonHumanIdentityMachineIdentitiesProcedure, identityconnectgen.IdentityServiceRevokeNonHumanIdentityMachineProcedure, identityconnectgen.IdentityServiceExchangeNonHumanIdentityMachineCredentialProcedure, identityconnectgen.IdentityServiceListNonHumanIdentityMachineIdentitiesProcedure:
			return []connect.HandlerOption{connect.WithReadMaxBytes(config.NonHumanIdentityMachineRequestMaxBytes)}
		default:
			return nil
		}
	}))
	path, svcHandler := identityconnectgen.NewIdentityServiceHandler(handler, connectOpts...)
	mux.Handle(path, svcHandler)
	if nonHumanIdentityKeys != nil {
		keyPath, keyHandler := identityconnectgen.NewNonHumanIdentityKeyServiceHandler(identityconnect.NewNonHumanIdentityKeyHandler(nonHumanIdentityKeys), append(connectOpts, connect.WithReadMaxBytes(config.NonHumanIdentityMachineRequestMaxBytes))...)
		mux.Handle(keyPath, keyHandler)
	}

	return nil
}
