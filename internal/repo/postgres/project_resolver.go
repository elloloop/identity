package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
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

// resolved is the active project p as a request reaches it. It returns nil for
// a nil or suspended project — a resolution miss; a suspended project must
// never resolve a request.
func (s *ProjectStore) resolved(ctx context.Context, p *Project) (*service.ResolvedProject, error) {
	if p == nil || p.Status != projectStatusActive {
		return nil, nil
	}
	return s.described(ctx, p)
}

// described maps a project, active or suspended, to a ResolvedProject, loading
// its auth domains (for branded link building and the passkey relying party)
// and its per-project CORS allow-list (for the CORS middleware, see
// projectCORSOrigins).
func (s *ProjectStore) described(ctx context.Context, p *Project) (*service.ResolvedProject, error) {
	primary, authDomains, err := s.authHostnames(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	cfg, err := service.ParseProjectConfig(p.ConfigJSON)
	if err != nil {
		unreadable := &identity.UnreadableSettingsError{ProjectID: p.ID, Err: fmt.Errorf("project %q: %w", p.ID, err)}
		if wrong, is := errors.AsType[*json.UnmarshalTypeError](err); is {
			unreadable.Setting = wrong.Field
		}
		return nil, unreadable
	}
	rpIDShared, err := s.passkeyRPIDShared(ctx, p.ID, cfg.Passkey)
	if err != nil {
		return nil, err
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
		Suspended:          p.Status != projectStatusActive,
		StorageScopeID:     p.StorageScopeID,
		PrimaryAuthDomain:  primary,
		CORSAllowedOrigins: s.projectCORSOrigins(p.ID, cfg.CORS),
		CORSSource:         cfg.CORS.Source,
		AuthDomains:        authDomains,
		PasskeyRPIDShared:  rpIDShared,
		ReturnURLs:         returnURLs,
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
		Phone:              cfg.Phone,
		NonHumanIdentities: cfg.NonHumanIdentities,
		OIDCProvider:       cfg.OIDCProvider,
		Sessions:           cfg.Sessions,
		Lifetimes:          cfg.Lifetimes,
		Cooldowns:          cfg.Cooldowns,
		SAMLIDP:            cfg.SAMLIDP,
	}, nil
}

// passkeyRPIDShared reports whether another project has a verified auth domain
// at or under the project's own passkey rp_id (ResolvedProject.PasskeyRPIDShared).
// It looks only when the project names an rp_id, so the lookup costs a project
// with no relying party of its own nothing.
func (s *ProjectStore) passkeyRPIDShared(ctx context.Context, projectID string, passkey service.ProjectPasskeyConfig) (bool, error) {
	if passkey.RPID == "" {
		return false, nil
	}
	return s.AnotherProjectVerifiedUnder(ctx, projectID, passkey.RPID)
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

// authHostnames reads a project's auth domains in one query, for the two things
// the resolver carries from them: the primary serving hostname
// (primaryAuthDomainFilter), "" when it has none, and the lower-cased hostnames
// of the verified domains, in a stable order. The verified list never honours
// requireVerifiedAuthDomain=false: what a project may claim as its passkey
// relying party rests on a domain it has proven. One query, because every
// resolution runs ahead of the rate limiter and on each CORS preflight.
func (s *ProjectStore) authHostnames(ctx context.Context, projectID string) (primary string, verified []string, err error) {
	q := `SELECT hostname, verified_at_ms > 0, (` + s.primaryAuthDomainFilter() + `)
		FROM project_auth_domains WHERE project_id = $1 ORDER BY lower(hostname)`
	rows, err := s.pool.Query(ctx, q, projectID)
	if err != nil {
		return "", nil, wrapPgErr("authHostnames", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			hostname   string
			isVerified bool
			isPrimary  bool
		)
		if err := rows.Scan(&hostname, &isVerified, &isPrimary); err != nil {
			return "", nil, wrapPgErr("authHostnames", err)
		}
		if isVerified {
			verified = append(verified, strings.ToLower(hostname))
		}
		if isPrimary {
			primary = hostname
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, wrapPgErr("authHostnames", err)
	}
	return primary, verified, nil
}
