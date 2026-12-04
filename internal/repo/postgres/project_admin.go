package postgres

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

// The control-plane ProjectStore is also the postgres driver's
// service.ControlPlaneProjectStore: the write side the platform-operator
// admin RPCs (AdminCreateProject / AdminCreateProjectCredential /
// AdminAddProjectAuthDomain) use to provision projects out-of-band. These
// adapters translate the service-layer value types to the store's internal
// row types and delegate to the typed methods, mirroring project_resolver.go.
var _ service.ControlPlaneProjectStore = (*ProjectStore)(nil)

// The ProjectStore is also the postgres driver's service.ActiveProjectStore:
// the read-side lookup NativeOAuthLogin uses to validate a product→project id.
var _ service.ActiveProjectStore = (*ProjectStore)(nil)

// The ProjectStore is also the postgres driver's service.DirectoryCredentialStore:
// the credential read the directory lookup authenticates against.
var _ service.DirectoryCredentialStore = (*ProjectStore)(nil)

// The ProjectStore is also the postgres driver's service.ProjectLister: the
// project listing the stored-email repair walks.
var _ service.ProjectLister = (*ProjectStore)(nil)

// ActiveProjectByID resolves an ACTIVE control-plane project by id as the
// driver-agnostic service.AdminProject, or (nil, nil) when no such active
// project exists. It delegates to GetProjectByID and treats a suspended
// project as a clean miss — a native login may not be scoped to a project that
// is not serving. It also supplies guardian admission policy independently
// of transport routing, including default-project and native gRPC calls.
func (s *ProjectStore) ActiveProjectByID(ctx context.Context, projectID string) (*service.AdminProject, error) {
	p, err := s.GetProjectByID(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Status != projectStatusActive {
		return nil, nil
	}
	// Parse config_json so native login can bind the project's per-project OAuth
	// audiences/issuer to the request scope. A malformed blob is a configuration
	// error surfaced to the caller, never silently dropped.
	cfg, err := service.ParseProjectConfig(p.ConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("project %q: %w", p.ID, err)
	}
	returnURLs, err := cfg.ReturnURLs.Resolve()
	if err != nil {
		return nil, fmt.Errorf("project %q: %w", p.ID, err)
	}
	return &service.AdminProject{
		Guardian:       cfg.Guardian,
		AgeGate:        cfg.AgeGate,
		EmailDelivery:  cfg.EmailDelivery,
		IDV:            cfg.IDV,
		ID:             p.ID,
		StorageScopeID: p.StorageScopeID,
		Name:           p.Name,
		OAuth:          cfg.OAuth,
		Access:         cfg.Access,
		Products:       cfg.Products,
		ReturnURLs:     returnURLs,
		Jurisdictions:  cfg.Jurisdictions,
		Accounts:       cfg.Accounts,
		Branding:       cfg.Branding,
		Login:          cfg.Login,
		Sessions:       cfg.Sessions,
		Lifetimes:      cfg.Lifetimes,
		Cooldowns:      cfg.Cooldowns,
		Links:          cfg.Links,
	}, nil
}

// CreateProject inserts a project from the admin service's value type and
// returns its id. EnsureAuthDomain and the resolver read the same tables.
func (s *ProjectStore) CreateProject(ctx context.Context, p *service.AdminProject) (string, error) {
	row := &Project{
		ID:             p.ID,
		StorageScopeID: p.StorageScopeID,
		Name:           p.Name,
	}
	id, err := s.createProject(ctx, row)
	if err != nil {
		return "", err
	}
	p.ID = id
	return id, nil
}

// CreateProjectCredential inserts a credential from the admin service's value
// type and returns its id. Only the secret HASH is carried in — the raw
// secret never reaches the store.
func (s *ProjectStore) CreateProjectCredential(ctx context.Context, c *service.AdminProjectCredential) (string, error) {
	row := &ProjectCredential{
		ID:         c.ID,
		ProjectID:  c.ProjectID,
		Kind:       c.Kind,
		PublicID:   c.PublicID,
		SecretHash: c.SecretHash,
	}
	id, err := s.createProjectCredential(ctx, row)
	if err != nil {
		return "", err
	}
	c.ID = id
	return id, nil
}

// CredentialByPublicIDInActiveProject is the postgres driver's
// service.DirectoryCredentialStore read: the credential with publicID, revoked
// or not (Revoked says which), provided its project is ACTIVE. An unknown
// public id or a suspended project is a clean miss (nil, nil) — a suspended
// project serves nothing.
func (s *ProjectStore) CredentialByPublicIDInActiveProject(ctx context.Context, publicID string) (*service.AdminProjectCredential, error) {
	c, err := s.GetProjectCredentialByPublicID(ctx, publicID)
	if err != nil || c == nil {
		return nil, err
	}
	p, err := s.GetProjectByID(ctx, c.ProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Status != projectStatusActive {
		return nil, nil
	}
	return &service.AdminProjectCredential{
		ID:         c.ID,
		ProjectID:  c.ProjectID,
		Kind:       c.Kind,
		PublicID:   c.PublicID,
		SecretHash: c.SecretHash,
		Revoked:    c.Status != credentialStatusActive,
	}, nil
}

// CreateAuthDomain registers an UNVERIFIED custom serving hostname (the
// customer-domain flow). VerifiedAtMs is left 0 so the resolver does not
// resolve it until VerifyProjectAuthDomain proves ownership. A hostname
// already bound to any project surfaces service.ErrAlreadyExists.
func (s *ProjectStore) CreateAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool) error {
	_, err := s.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: projectID,
		Hostname:  hostname,
		IsPrimary: isPrimary,
		// VerifiedAtMs: 0 — unverified until the DNS-TXT challenge passes.
	})
	return err
}

// GetAuthDomain returns a project's own auth-domain (any state) as the admin
// service's value type, or (nil, nil) when the project has no such hostname.
func (s *ProjectStore) GetAuthDomain(ctx context.Context, projectID, hostname string) (*service.AdminProjectAuthDomain, error) {
	d, err := s.GetProjectAuthDomain(ctx, projectID, hostname)
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, nil
	}
	return authDomainToService(d), nil
}

// ListAuthDomains returns every auth-domain of a project (primary-first) as
// the admin service's value type.
func (s *ProjectStore) ListAuthDomains(ctx context.Context, projectID string) ([]*service.AdminProjectAuthDomain, error) {
	rows, err := s.ListProjectAuthDomains(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]*service.AdminProjectAuthDomain, 0, len(rows))
	for _, d := range rows {
		out = append(out, authDomainToService(d))
	}
	return out, nil
}

// VerifiedAuthHostnames returns the lower-cased hostnames of a project's
// verified auth domains, in a stable order, whether or not the project is
// active (service.ProjectAuthDomainReader). The resolver's own read of them,
// authHostnames, applies the same rule: verified_at_ms > 0.
func (s *ProjectStore) VerifiedAuthHostnames(ctx context.Context, projectID string) ([]string, error) {
	rows, err := s.ListProjectAuthDomains(ctx, projectID)
	if err != nil {
		return nil, err
	}
	hostnames := make([]string, 0, len(rows))
	for _, d := range rows {
		if d.VerifiedAtMs > 0 {
			hostnames = append(hostnames, strings.ToLower(d.Hostname))
		}
	}
	slices.Sort(hostnames)
	return hostnames, nil
}

// AnotherProjectVerifiedUnder reports whether a project other than projectID
// has a verified auth domain that is domain or a subdomain of it, whether or
// not that project is active. The suffix test compares text rather than using
// LIKE, so no character of domain is a pattern.
func (s *ProjectStore) AnotherProjectVerifiedUnder(ctx context.Context, projectID, domain string) (bool, error) {
	domain = strings.ToLower(domain)
	var found bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM project_auth_domains
		WHERE project_id <> $1 AND verified_at_ms > 0
		  AND (lower(hostname) = $2 OR right(lower(hostname), length($2) + 1) = '.' || $2))`,
		projectID, domain).Scan(&found)
	if err != nil {
		return false, wrapPgErr("AnotherProjectVerifiedUnder", err)
	}
	return found, nil
}

// SetAuthDomainVerified stamps verifiedAtMs on a project's own auth-domain,
// flipping it to resolving. A hostname the project does not own surfaces
// service.ErrNotFound.
func (s *ProjectStore) SetAuthDomainVerified(ctx context.Context, projectID, hostname string, verifiedAtMs int64) error {
	return s.SetProjectAuthDomainVerified(ctx, projectID, hostname, verifiedAtMs)
}

// SetPrimaryAuthDomain promotes a project's VERIFIED auth-domain to primary,
// atomically demoting the current primary, and returns the promoted record as
// the admin service's value type. An unverified target surfaces
// service.ErrAuthDomainNotVerified; a hostname the project does not own
// surfaces service.ErrNotFound.
func (s *ProjectStore) SetPrimaryAuthDomain(ctx context.Context, projectID, hostname string) (*service.AdminProjectAuthDomain, error) {
	d, err := s.SetPrimaryProjectAuthDomain(ctx, projectID, hostname)
	if err != nil {
		return nil, err
	}
	return authDomainToService(d), nil
}

// UpdateProjectConfig compare-and-swaps a project's config_json blob against
// expectedVersion, returning the stored (normalised) value and the new version.
// A concurrent write that advanced the version surfaces
// service.ErrProjectConfigConflict; an unknown project surfaces
// service.ErrNotFound.
func (s *ProjectStore) UpdateProjectConfig(ctx context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	return s.updateProjectConfig(ctx, projectID, expectedVersion, configJSON)
}

// GetProjectConfig returns a project's stored config_json ("{}" when unset) and
// its current config_version. An unknown project surfaces service.ErrNotFound.
func (s *ProjectStore) GetProjectConfig(ctx context.Context, projectID string) (string, int64, error) {
	return s.getProjectConfig(ctx, projectID)
}

// ListProjects returns up to limit projects of every status in id order,
// starting strictly after afterID ("" starts at the first), each with its
// config version and primary serving hostname. The order is the primary
// key's, so a page reads its own rows from projects_pkey and no sort runs,
// and a project keeps its place however many are created while a caller
// pages.
func (s *ProjectStore) ListProjects(ctx context.Context, afterID string, limit int) ([]*service.ProjectSummary, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit must be positive", service.ErrInvalidArgument)
	}
	q := `SELECT p.id, p.name, p.status, p.storage_scope_id,
			p.created_at_ms, p.updated_at_ms, p.config_version,
			COALESCE((
				SELECT hostname FROM project_auth_domains
				WHERE project_id = p.id AND ` + s.primaryAuthDomainFilter() + ` LIMIT 1
			), '')
		FROM projects p
		WHERE p.id > $1
		ORDER BY p.id
		LIMIT $2`
	rows, err := s.pool.Query(ctx, q, afterID, limit)
	if err != nil {
		return nil, wrapPgErr("ListProjects", err)
	}
	projects, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*service.ProjectSummary, error) {
		var p service.ProjectSummary
		err := row.Scan(&p.ID, &p.Name, &p.Status, &p.StorageScopeID,
			&p.CreatedAtMs, &p.UpdatedAtMs, &p.ConfigVersion, &p.PrimaryAuthDomain)
		return &p, err
	})
	if err != nil {
		return nil, wrapPgErr("ListProjects", err)
	}
	return projects, nil
}

// authDomainToService maps the store row to the driver-agnostic admin value.
func authDomainToService(d *ProjectAuthDomain) *service.AdminProjectAuthDomain {
	return &service.AdminProjectAuthDomain{
		Hostname:     d.Hostname,
		IsPrimary:    d.IsPrimary,
		VerifiedAtMs: d.VerifiedAtMs,
	}
}
