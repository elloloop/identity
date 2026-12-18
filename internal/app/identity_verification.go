package app

import (
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/idv"
)

// projectIDVRequestTimeout bounds one call to a project's own
// identity-verification provider: connecting through the outbound guard,
// sending, and reading the answer.
const projectIDVRequestTimeout = 15 * time.Second

// buildIdentityVerification builds the identity-verification service, or
// nil when no project could verify anyone: the host has no provider and
// there is no control plane for a project to bring its own. With a control
// plane each project verifies with the provider its idv.source chooses, and
// a project's own provider connects only through the outbound address
// guard, since its endpoint is one the project supplied. The host's own
// provider is the operator's and keeps its plain client.
func buildIdentityVerification(deps Deps, repo service.Repository, minorData service.MinorDataMinimizer, logger *zap.Logger) (*service.IdentityVerificationService, error) {
	controlPlane := deps.ActiveProjects != nil && deps.ControlPlaneStore != nil
	if deps.IDVProvider == nil && !controlPlane {
		return nil, nil //nolint:nilnil // a nil service is identity verification off: its RPCs answer Unimplemented, as before.
	}
	var host idv.Provider
	if deps.IDVProvider != nil {
		host = wrapIDVProvider(deps.IDVProvider)
	}
	svc := service.NewIdentityVerificationService(repo, host, deps.Config.DefaultProjectID, logger).WithMinorDataMinimizer(minorData)
	if !controlPlane {
		return svc, nil
	}
	build, err := projectIDVProviderFactory(deps.Config)
	if err != nil {
		return nil, err
	}
	return svc.WithProjectProviders(deps.Config, deps.ActiveProjects, service.NewProjectSecretVault(deps.ProjectSecretsKey), build), nil
}

// projectIDVProviderFactory builds a project's own provider, connecting
// only through the outbound address guard cfg configures.
func projectIDVProviderFactory(cfg *config.Config) (service.ProjectIDVProviderFactory, error) {
	policy, err := cfg.OutboundPolicy()
	if err != nil {
		return nil, err
	}
	client := observability.TraceProviderClient(policy.NewDialer(projectIDVRequestTimeout).HTTPClient(projectIDVRequestTimeout))
	sessionTTL := time.Duration(cfg.IDVAzureSessionTTLSec) * time.Second
	return func(provider, endpoint, key string) (idv.Provider, error) {
		if provider != service.IDVProviderAzure {
			return nil, fmt.Errorf("%w: idv provider %q", service.ErrUnavailable, provider)
		}
		p, err := idv.NewAzureProvider(idv.AzureConfig{Endpoint: endpoint, Key: key, SessionTTL: sessionTTL, HTTPClient: client})
		if err != nil {
			return nil, err
		}
		return wrapIDVProvider(p), nil
	}, nil
}
