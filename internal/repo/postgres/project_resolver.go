package postgres

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/service"
)

// The control-plane ProjectStore is the postgres driver's
// service.ProjectResolver: it resolves a request's project from a
// credential public id or a serving hostname. Resolution is the read side
// of the same control-plane tables CreateProject* writes.
var _ service.ProjectResolver = (*ProjectStore)(nil)

// projectSelectorKinds are the credential kinds whose public id selects a
// request's project (X-Project-Key / ?project_key=). A directory_reader key is
// not one: it authorizes the directory reads alone, which read the key's own
// project.
var projectSelectorKinds = map[string]bool{
	service.CredentialKindPublishable: true,
	service.CredentialKindSecret:      true,
	credentialKindMTLS:                true,
}

// ResolveByCredential resolves the active project an active project-selecting
// credential public id belongs to. A revoked credential, a kind that does not
// select a project, a suspended project, an unknown id, or a blank id is a
// clean miss (nil, nil); only an infrastructure failure returns an error.
func (s *ProjectStore) ResolveByCredential(ctx context.Context, publicID string) (*service.ResolvedProject, error) {
	cred, err := s.GetProjectCredentialByPublicID(ctx, publicID)
	if err != nil {
		return nil, err
	}
	if cred == nil || cred.Status != credentialStatusActive || !projectSelectorKinds[cred.Kind] {
		return nil, nil
	}
	proj, err := s.GetProjectByID(ctx, cred.ProjectID)
	if err != nil {
		return nil, err
	}
	return s.resolved(ctx, proj)
}

// ResolveByHostname resolves the active project a serving hostname maps
// onto (case-insensitive). An unmapped hostname, a suspended project, or a
// blank hostname is a clean miss (nil, nil).
func (s *ProjectStore) ResolveByHostname(ctx context.Context, hostname string) (*service.ResolvedProject, error) {
	proj, err := s.GetProjectByAuthHostname(ctx, hostname)
	if err != nil {
		return nil, err
	}
	return s.resolved(ctx, proj)
}

// resolved maps an active project to a ResolvedProject, loading its primary
// auth-domain (for branded link building) and its per-project CORS allow-list
// (for the CORS middleware, see projectCORSOrigins). It returns nil for a nil or suspended project —
// a resolution miss; a suspended project must never resolve a request.
func (s *ProjectStore) resolved(ctx context.Context, p *Project) (*service.ResolvedProject, error) {
	if p == nil || p.Status != projectStatusActive {
		return nil, nil
	}
	primary, err := s.primaryAuthHostname(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	cfg, err := service.ParseProjectConfig(p.ConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("project %q: %w", p.ID, err)
	}
	returnURLs, err := cfg.ReturnURLs.Resolve()
	if err != nil {
		return nil, fmt.Errorf("project %q: %w", p.ID, err)
	}
	return &service.ResolvedProject{
		Guardian:           cfg.Guardian,
		AgeGate:            cfg.AgeGate,
		EmailDelivery:      cfg.EmailDelivery,
		IDV:                cfg.IDV,
		ID:                 p.ID,
		StorageScopeID:     p.StorageScopeID,
		PrimaryAuthDomain:  primary,
		CORSAllowedOrigins: s.projectCORSOrigins(p.ID, cfg.CORS),
		ReturnURLs:         returnURLs,
		Branding:           cfg.Branding,
		Passkey:            cfg.Passkey,
		LoginDefaults:      cfg.Login,
		OAuth:              cfg.OAuth,
		Access:             cfg.Access,
		Products:           cfg.Products,
		Assurance:          cfg.Assurance,
		Anonymous:          cfg.Anonymous,
		Jurisdictions:      cfg.Jurisdictions,
		Accounts:           cfg.Accounts,
		Tenants:            cfg.Tenants,
		RateLimits:         cfg.RateLimits,
		Invitations:        cfg.Invitations,
		ManagedHelp:        cfg.ManagedHelp,
		Retention:          cfg.Retention,
		RecoveryEmails:     cfg.RecoveryEmails,
		Phone:              cfg.Phone,
		NonHumanIdentities: cfg.NonHumanIdentities,
		OIDCProvider:       cfg.OIDCProvider,
		Sessions:           cfg.Sessions,
		Lifetimes:          cfg.Lifetimes,
		Cooldowns:          cfg.Cooldowns,
	}, nil
}

// projectCORSOrigins returns a project's per-project CORS allow-list, or the
// empty allow-list when it configures none. A stored list that fails
// validation (written before the admin API checked it, or under older rules)
// fails closed to the empty allow-list, so only the global floor applies to
// the project's browser requests; the rest of the project keeps serving. The
// failure is logged on every resolution (resolutions are cached) so an
// operator can find and fix the config.
func (s *ProjectStore) projectCORSOrigins(projectID string, cfg service.ProjectCORSConfig) origin.Allowlist {
	a, err := cfg.Allowlist()
	if err != nil {
		s.logger.Warn("project_cors_config_invalid_failing_closed",
			zap.String("project_id", projectID), zap.Error(err))
		return origin.Allowlist{}
	}
	return a
}

// primaryAuthDomainFilter is the SQL condition, over a project_auth_domains
// row, that picks a project's primary serving hostname: at most one row of a
// project satisfies it. When requireVerifiedAuthDomain is set (the safe
// default), an unverified is_primary host is ignored so only a DNS-verified
// hostname can drive branded link URLs — matching the verified-only
// Host→project resolver (GetProjectByAuthHostname) and the proto contract on
// is_primary. When unset, a deployer has opted into letting an unverified
// is_primary host drive branded links. Every read of a project's primary host
// uses it, so they cannot disagree on which host that is.
func (s *ProjectStore) primaryAuthDomainFilter() string {
	if s.requireVerifiedAuthDomain {
		return `is_primary AND verified_at_ms > 0`
	}
	return `is_primary`
}

// primaryAuthHostname returns the project's primary serving hostname
// (primaryAuthDomainFilter), or "" when it has none.
func (s *ProjectStore) primaryAuthHostname(ctx context.Context, projectID string) (string, error) {
	q := `SELECT hostname FROM project_auth_domains
		WHERE project_id = $1 AND ` + s.primaryAuthDomainFilter() + ` LIMIT 1`
	var hostname string
	err := s.pool.QueryRow(ctx, q, projectID).Scan(&hostname)
	if noRows(err) {
		return "", nil
	}
	if err != nil {
		return "", wrapPgErr("primaryAuthHostname", err)
	}
	return hostname, nil
}
