package service

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/pkg/idv"
)

// ErrIDVUnavailable is identity verification asked of a project that has no
// provider to verify with: its idv.source is none, or host_default on a
// server with no provider of its own.
var ErrIDVUnavailable = errors.New("identity verification is not available in this project")

// ProjectIDVProviderFactory builds a project's own provider from its
// settings and its opened key. The server's builds one that connects only
// through the outbound address guard.
type ProjectIDVProviderFactory func(provider, endpoint, key string) (idv.Provider, error)

// IdentityVerificationService orchestrates document + selfie
// verification through a pluggable idv.Provider, persisting one
// IdentityVerificationRecord per session against the user.
//
// The caller-facing identifier (VerificationID) is server-issued; the
// provider's own session id is stored alongside but never returned to
// the client.
type IdentityVerificationService struct {
	// hostProvider is the host's provider (GATEWAY_IDV_PROVIDER): the
	// default project's, and any project's whose idv.source is
	// host_default. nil when the host has none.
	hostProvider idv.Provider
	// projectProviders resolves each project's own provider; its zero
	// value, on a server without a control plane, serves the default
	// project alone, with the host's provider.
	projectProviders projectIDVProviders
	defaultProjectID string
	logger           *zap.Logger
}

// NewIdentityVerificationService constructs the service. clock and
// newID default to time.Now / a hex random id when nil.
func NewIdentityVerificationService(
	provider idv.Provider,
	projectID string,
	logger *zap.Logger,
) *IdentityVerificationService {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &IdentityVerificationService{
		hostProvider:     provider,
		defaultProjectID: projectID,
		logger:           logger,
	}
}

// projectIDVProviders is what resolving a project's own provider needs.
type projectIDVProviders struct {
	cfg      *config.Config
	projects ActiveProjectStore
	vault    *ProjectSecretVault
	build    ProjectIDVProviderFactory
}

// WithProjectProviders lets each project verify its people with the
// provider its idv settings choose (ProjectIDVConfig.providerSource): its
// own, built by build with its key opened from vault; the host's; or none.
// cfg is the server's configuration, projects the control plane's active
// projects, read afresh on every call. Returns the service for chaining.
func (s *IdentityVerificationService) WithProjectProviders(cfg *config.Config, projects ActiveProjectStore, vault *ProjectSecretVault, build ProjectIDVProviderFactory) *IdentityVerificationService {
	s.projectProviders = projectIDVProviders{cfg: cfg, projects: projects, vault: vault, build: build}
	return s
}

// The reasons a project's provider is unavailable, logged when a
// verification is refused.
const (
	idvRefusedSourceNone         = "source_none"
	idvRefusedHostDefaultMissing = "host_default_unavailable"
)

// provider is the provider the request's project verifies its people with,
// as its idv.source chooses. A project's own provider needs its key, opened
// fresh for the call; one that is not set or cannot be read fails the call
// closed (ErrProjectSecretUnavailable). A source that is none, or the host's
// default on a server with none, is ErrIDVUnavailable.
func (s *IdentityVerificationService) provider(ctx context.Context) (idv.Provider, error) {
	projectID := s.projectID(ctx)
	if s.projectProviders.projects == nil {
		// No control plane: the default project alone, as configured by the
		// server's environment.
		return s.hostDefaultProvider(projectID)
	}
	project, err := s.projectProviders.projects.ActiveProjectByID(ctx, projectID)
	if err != nil {
		s.logger.Warn("idv_project_policy_unavailable", zap.String("project_id", projectID), zap.Error(err))
		return nil, fmt.Errorf("%w: project policy unavailable", ErrUnavailable)
	}
	if project == nil {
		return nil, fmt.Errorf("%w: project is not active", ErrPermissionDenied)
	}
	policy := project.IDV
	switch policy.providerSource(s.projectProviders.cfg, projectID) {
	case IntegrationSourceHostDefault:
		return s.hostDefaultProvider(projectID)
	case IntegrationSourceProject:
		key, err := s.projectProviders.vault.Open(projectID, ProjectSecretIDVAzureKey, policy.Azure.KeyEnc, policy)
		if err != nil {
			s.logger.Warn("idv_project_key_unavailable", zap.String("project_id", projectID), zap.Error(err))
			return nil, err
		}
		return s.projectProviders.build(policy.Provider, policy.Azure.Endpoint, key)
	default:
		s.logger.Info("idv_unavailable", zap.String("project_id", projectID), zap.String("reason", idvRefusedSourceNone))
		return nil, ErrIDVUnavailable
	}
}

// Checker is the provider the request's project verifies its people with, or
// nil where it has none: it chose none, or the host's where the host has none.
// A project that cannot be read and a key that cannot be opened are errors, so
// they are never taken for a project without a provider.
func (s *IdentityVerificationService) Checker(ctx context.Context) (idv.Provider, error) {
	provider, err := s.provider(ctx)
	if errors.Is(err, ErrIDVUnavailable) {
		return nil, nil //nolint:nilnil // a project without a provider is an answer, not a failure
	}
	return provider, err
}

var _ family.Checkers = (*IdentityVerificationService)(nil)

func (s *IdentityVerificationService) hostDefaultProvider(projectID string) (idv.Provider, error) {
	if s.hostProvider == nil {
		s.logger.Info("idv_unavailable", zap.String("project_id", projectID), zap.String("reason", idvRefusedHostDefaultMissing))
		return nil, ErrIDVUnavailable
	}
	return s.hostProvider, nil
}

// projectID returns the storage shard (project) the request operates under:
// the per-request ProjectScope when present, else the boot default.
func (s *IdentityVerificationService) projectID(ctx context.Context) string {
	return requestProjectID(ctx, s.defaultProjectID)
}
