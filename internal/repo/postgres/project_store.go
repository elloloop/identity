package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
)

// This file implements the control-plane ProjectStore for the identity
// redesign. It is a self-contained, additive store layered on top of
// migration 0013's control-plane tables (projects, project_credentials,
// project_auth_domains). It deliberately does NOT touch the existing
// service.Repository interface or the memory driver — those gain
// project/tenant support in later slices.
//
// Unlike the data-plane *pgRepository (which scopes every query by
// tenant_id), the control-plane tables are platform-global: projects ARE
// the isolation entity, so the store carries no project/tenant scope. A
// request resolves its project HERE — by credential public_id or by the
// Host header → auth-domain hostname — before any data-plane query runs.
//
// Conventions mirror user.go: caller-supplied TEXT ids (random hex via
// newID when empty), *_at_ms epoch-millis timestamps stamped via nowMs,
// row scanning into the value, and wrapPgErr for SQLSTATE → service
// sentinel translation.

// Project is a control-plane registry row: one logical, control-plane
// isolation entity (a Firebase-style project) mapped onto exactly one
// physical storage scope (shard) via StorageScopeID.
type Project struct {
	ID             string
	StorageScopeID string
	Name           string
	Status         string // active | suspended
	ConfigJSON     string // JSON object; "" is normalised to "{}".
	CreatedAtMs    int64
	UpdatedAtMs    int64
}

// ProjectCredential is a lookup key used to resolve a project on a
// request, by its globally-unique PublicID.
type ProjectCredential struct {
	ID           string
	ProjectID    string
	Kind         string
	PublicID     string
	SecretHash   string
	Status       string // active | revoked
	CreatedAtMs  int64
	LastUsedAtMs int64
	RevokedAtMs  int64
}

// ProjectAuthDomain is a per-project serving hostname. One host resolves
// to exactly one project (Hostname is globally unique, case-insensitive),
// so the Host header alone can resolve a project.
type ProjectAuthDomain struct {
	ID           string
	ProjectID    string
	Hostname     string
	IsPrimary    bool
	VerifiedAtMs int64
	CreatedAtMs  int64
}

const (
	projectStatusActive    = "active"
	credentialStatusActive = "active"
	// credentialKindMTLS is the client-certificate credential kind the
	// schema admits; operators cannot mint it through the admin API yet.
	credentialKindMTLS = "mtls"
)

// ProjectStore is the Postgres-backed, control-plane registry store. It
// is platform-global (not project/tenant-scoped) and shares its caller's
// connection pool.
type ProjectStore struct {
	pool *tracedPool
	// requireVerifiedAuthDomain restricts the primary auth-domain (the host
	// that drives branded link URLs) to DNS-verified hostnames. See
	// primaryAuthHostname.
	requireVerifiedAuthDomain bool
	logger                    *zap.Logger
}

// NewProjectStore builds a control-plane store that shares the given
// repository's connection pool. The store must NOT be closed
// independently — closing the owning *pgRepository releases the pool for
// every derived store. requireVerifiedAuthDomain, when true, restricts the
// resolved primary auth-domain to DNS-verified hostnames (see
// primaryAuthHostname). logger may be nil (no logging).
func NewProjectStore(r *pgRepository, requireVerifiedAuthDomain bool, logger *zap.Logger) *ProjectStore {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ProjectStore{pool: r.pool, requireVerifiedAuthDomain: requireVerifiedAuthDomain, logger: logger}
}

// columnsPrefixed qualifies every comma-separated column in cols with the
// given table alias, so a SELECT over a join stays unambiguous while the
// bare column list remains the single source of scan ordering.
func columnsPrefixed(cols, alias string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// ── projects ──────────────────────────────────────────────────────────

const projectColumns = `
	id, storage_scope_id, name, status, config_json,
	created_at_ms, updated_at_ms`

func scanProject(row pgx.Row) (*Project, error) {
	var p Project
	if err := row.Scan(
		&p.ID, &p.StorageScopeID, &p.Name, &p.Status, &p.ConfigJSON,
		&p.CreatedAtMs, &p.UpdatedAtMs,
	); err != nil {
		return nil, err
	}
	return &p, nil
}

// createProject inserts a project. StorageScopeID is required and globally
// unique; a duplicate surfaces service.ErrAlreadyExists. The id is
// caller-supplied (random hex when empty) so it is known without a
// RETURNING round-trip; the assigned id is written back to p.ID.
//
// It is the internal, row-typed primitive shared by EnsureDefaultProject and
// the exported service.ControlPlaneProjectStore adapter (project_admin.go).
func (s *ProjectStore) createProject(ctx context.Context, p *Project) (string, error) {
	if p == nil {
		return "", errors.New("postgres: CreateProject: nil project")
	}
	if p.StorageScopeID == "" {
		return "", fmt.Errorf("%w: missing storage_scope_id", service.ErrInvalidArgument)
	}
	now := nowMs()
	if p.CreatedAtMs == 0 {
		p.CreatedAtMs = now
	}
	if p.UpdatedAtMs == 0 {
		p.UpdatedAtMs = p.CreatedAtMs
	}
	id := p.ID
	if id == "" {
		id = newID()
	}
	status := p.Status
	if status == "" {
		status = projectStatusActive
	}
	configJSON := p.ConfigJSON
	if configJSON == "" {
		configJSON = "{}"
	}
	const q = `
		INSERT INTO projects (
			id, storage_scope_id, name, status, config_json,
			created_at_ms, updated_at_ms
		) VALUES (
			$1, $2, $3, $4, $5::jsonb, $6, $7
		)`
	if _, err := s.pool.Exec(
		ctx, q,
		id, p.StorageScopeID, p.Name, status, configJSON,
		p.CreatedAtMs, p.UpdatedAtMs,
	); err != nil {
		return "", wrapPgErr("CreateProject", err)
	}
	p.ID = id
	p.Status = status
	p.ConfigJSON = configJSON
	return id, nil
}

// ListProjectIDs returns the id of every project, in id order.
func (s *ProjectStore) ListProjectIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM projects ORDER BY id`)
	if err != nil {
		return nil, wrapPgErr("ListProjectIDs", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, wrapPgErr("ListProjectIDs", err)
	}
	return ids, nil
}

// GetProjectByID returns the project with the given id, or (nil, nil) when
// no such project exists.
func (s *ProjectStore) GetProjectByID(ctx context.Context, projectID string) (*Project, error) {
	if projectID == "" {
		return nil, nil
	}
	const q = `SELECT ` + projectColumns + `
		FROM projects
		WHERE id = $1`
	p, err := scanProject(s.pool.QueryRow(ctx, q, projectID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetProjectByID", err)
	}
	return p, nil
}

// GetProjectByStorageScope returns the single project mapped onto the given
// physical storage scope, or (nil, nil) when none is. storage_scope_id is
// globally unique, so this resolves at most one project.
func (s *ProjectStore) GetProjectByStorageScope(ctx context.Context, storageScopeID string) (*Project, error) {
	if storageScopeID == "" {
		return nil, nil
	}
	const q = `SELECT ` + projectColumns + `
		FROM projects
		WHERE storage_scope_id = $1`
	p, err := scanProject(s.pool.QueryRow(ctx, q, storageScopeID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetProjectByStorageScope", err)
	}
	return p, nil
}

// staffProjectConfig is the config a staff project starts with when the
// server creates it (ADR-0023): sign-up by invitation only, so the accounts
// that may be granted platform admin are the ones someone invited.
const staffProjectConfig = `{"access":{"mode":"invite"}}`

// EnsureStaffProject returns the project with projectID, creating it when
// none exists: named name, mapped onto a storage scope of its own id, and
// with staffProjectConfig. An existing project is returned unchanged
// (created=false), so a host may point the staff setting at a project it
// already runs. A storage scope already mapped to another project is an
// error: the staff project never adopts someone else's data.
func (s *ProjectStore) EnsureStaffProject(ctx context.Context, projectID, name string) (*Project, bool, error) {
	if projectID == "" {
		return nil, false, fmt.Errorf("%w: missing staff project id", service.ErrInvalidArgument)
	}
	if existing, err := s.GetProjectByID(ctx, projectID); err != nil {
		return nil, false, err
	} else if existing != nil {
		return existing, false, nil
	}
	if other, err := s.GetProjectByStorageScope(ctx, projectID); err != nil {
		return nil, false, err
	} else if other != nil {
		return nil, false, fmt.Errorf("%w: storage scope %q already belongs to project %q", service.ErrAlreadyExists, projectID, other.ID)
	}
	p := &Project{ID: projectID, StorageScopeID: projectID, Name: name, Status: projectStatusActive, ConfigJSON: staffProjectConfig}
	if _, err := s.createProject(ctx, p); err != nil {
		if !errors.Is(err, service.ErrAlreadyExists) {
			return nil, false, err
		}
		// A replica booting alongside created it first.
		existing, gErr := s.GetProjectByID(ctx, projectID)
		if gErr != nil {
			return nil, false, gErr
		}
		if existing == nil {
			return nil, false, err
		}
		return existing, false, nil
	}
	return p, true, nil
}

// EnsureDefaultProject idempotently ensures the default Project exists,
// mapped onto the given storage scope (typically GATEWAY_DEFAULT_TENANT_ID).
// It is safe to call on every boot and from multiple instances at once: it
// returns the existing project when one is already present (looked up by id,
// then by storage scope), and otherwise creates it, tolerating a concurrent
// creator (an ErrAlreadyExists race is resolved by re-reading the row).
//
// The default project is a logical control-plane entity that POINTS AT the
// storage scope via StorageScopeID — it is not the same value as the storage
// id, and the two must not be conflated.
//
// If the storage scope is already mapped to a project (storage_scope_id is
// globally unique), that existing project is returned even when its id
// differs from projectID — the scope binding wins and no second project is
// created for the same scope.
func (s *ProjectStore) EnsureDefaultProject(ctx context.Context, projectID, storageScopeID, name string) (*Project, error) {
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing default project id", service.ErrInvalidArgument)
	}
	if storageScopeID == "" {
		return nil, fmt.Errorf("%w: missing storage_scope_id", service.ErrInvalidArgument)
	}
	// Already present, by id or by the storage scope it maps onto?
	if existing, err := s.GetProjectByID(ctx, projectID); err != nil {
		return nil, err
	} else if existing != nil {
		return existing, nil
	}
	if existing, err := s.GetProjectByStorageScope(ctx, storageScopeID); err != nil {
		return nil, err
	} else if existing != nil {
		return existing, nil
	}
	// Create it. A concurrent creator that inserted between the lookups above
	// and this insert surfaces as ErrAlreadyExists; resolve the race by
	// re-reading and returning the winner's row. Any error from that re-read
	// is propagated, not masked behind the original conflict.
	p := &Project{ID: projectID, StorageScopeID: storageScopeID, Name: name, Status: projectStatusActive}
	if _, err := s.createProject(ctx, p); err != nil {
		if !errors.Is(err, service.ErrAlreadyExists) {
			return nil, err
		}
		if existing, gErr := s.GetProjectByID(ctx, projectID); gErr != nil {
			return nil, gErr
		} else if existing != nil {
			return existing, nil
		}
		if existing, gErr := s.GetProjectByStorageScope(ctx, storageScopeID); gErr != nil {
			return nil, gErr
		} else if existing != nil {
			return existing, nil
		}
		// ErrAlreadyExists yet neither lookup resolves the row (a different
		// unique constraint, or the racing row was already removed) — surface
		// the original conflict.
		return nil, err
	}
	return p, nil
}

// updateProjectConfig REPLACES a project's config_json blob only when its
// current config_version equals expectedVersion — an optimistic-concurrency
// compare-and-swap. On a match it bumps config_version, stamps updated_at_ms,
// and returns the stored value and the new version. An empty/whitespace blob is
// normalised to "{}" (no per-project overrides). The blob is cast to jsonb so a
// non-object/malformed value is rejected by Postgres at write time.
//
// A zero-row UPDATE is ambiguous — either the project does not exist, or a
// concurrent writer advanced the version — so it re-reads the row to tell them
// apart: a missing row is service.ErrNotFound, a present row is a lost CAS and
// surfaces service.ErrProjectConfigConflict (the caller retries).
func (s *ProjectStore) updateProjectConfig(ctx context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	if projectID == "" {
		return "", 0, fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	if strings.TrimSpace(configJSON) == "" {
		configJSON = "{}"
	}
	const q = `
		UPDATE projects
		   SET config_json = $2::jsonb,
		       config_version = config_version + 1,
		       updated_at_ms = $4
		 WHERE id = $1 AND config_version = $3
		 RETURNING config_json, config_version`
	var stored string
	var newVersion int64
	err := s.pool.QueryRow(ctx, q, projectID, configJSON, expectedVersion, nowMs()).Scan(&stored, &newVersion)
	if noRows(err) {
		var cur int64
		verr := s.pool.QueryRow(ctx, `SELECT config_version FROM projects WHERE id = $1`, projectID).Scan(&cur)
		if noRows(verr) {
			return "", 0, fmt.Errorf("%w: project", service.ErrNotFound)
		}
		if verr != nil {
			return "", 0, wrapPgErr("UpdateProjectConfig", verr)
		}
		return "", 0, service.ErrProjectConfigConflict
	}
	if err != nil {
		return "", 0, wrapPgErr("UpdateProjectConfig", err)
	}
	return stored, newVersion, nil
}

// getProjectConfig returns a project's stored config_json ("{}" when unset)
// together with its current config_version (the CAS token). A project that does
// not exist surfaces service.ErrNotFound.
func (s *ProjectStore) getProjectConfig(ctx context.Context, projectID string) (string, int64, error) {
	if projectID == "" {
		return "", 0, fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	const q = `SELECT config_json, config_version FROM projects WHERE id = $1`
	var stored string
	var version int64
	err := s.pool.QueryRow(ctx, q, projectID).Scan(&stored, &version)
	if noRows(err) {
		return "", 0, fmt.Errorf("%w: project", service.ErrNotFound)
	}
	if err != nil {
		return "", 0, wrapPgErr("GetProjectConfig", err)
	}
	return stored, version, nil
}

// ── project_credentials ───────────────────────────────────────────────

// #nosec G101 -- this is a SQL column list (secret_hash is a column name),
// not a hardcoded credential.
const projectCredentialColumns = `
	id, project_id, kind, public_id, secret_hash, status,
	created_at_ms, last_used_at_ms, revoked_at_ms`

func scanProjectCredential(row pgx.Row) (*ProjectCredential, error) {
	var c ProjectCredential
	if err := row.Scan(
		&c.ID, &c.ProjectID, &c.Kind, &c.PublicID, &c.SecretHash, &c.Status,
		&c.CreatedAtMs, &c.LastUsedAtMs, &c.RevokedAtMs,
	); err != nil {
		return nil, err
	}
	return &c, nil
}

// createProjectCredential inserts a lookup credential for a project.
// PublicID is required and globally unique; a duplicate surfaces
// service.ErrAlreadyExists. The id is caller-supplied (random hex when
// empty) and written back to c.ID.
//
// It is the internal, row-typed primitive the exported
// service.ControlPlaneProjectStore adapter (project_admin.go) delegates to.
func (s *ProjectStore) createProjectCredential(ctx context.Context, c *ProjectCredential) (string, error) {
	if c == nil {
		return "", errors.New("postgres: CreateProjectCredential: nil credential")
	}
	if c.ProjectID == "" {
		return "", fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	if c.Kind == "" {
		return "", fmt.Errorf("%w: missing kind", service.ErrInvalidArgument)
	}
	if c.PublicID == "" {
		return "", fmt.Errorf("%w: missing public_id", service.ErrInvalidArgument)
	}
	now := nowMs()
	if c.CreatedAtMs == 0 {
		c.CreatedAtMs = now
	}
	id := c.ID
	if id == "" {
		id = newID()
	}
	status := c.Status
	if status == "" {
		status = credentialStatusActive
	}
	const q = `
		INSERT INTO project_credentials (
			id, project_id, kind, public_id, secret_hash, status,
			created_at_ms, last_used_at_ms, revoked_at_ms
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9
		)`
	if _, err := s.pool.Exec(
		ctx, q,
		id, c.ProjectID, c.Kind, c.PublicID, c.SecretHash, status,
		c.CreatedAtMs, c.LastUsedAtMs, c.RevokedAtMs,
	); err != nil {
		return "", wrapPgErr("CreateProjectCredential", err)
	}
	c.ID = id
	c.Status = status
	return id, nil
}

// GetProjectCredentialByPublicID resolves a credential (and thus its owning
// project_id, kind and status) by its globally-unique public_id, or returns
// (nil, nil) when none matches. This is the key-based per-request
// project-resolution path.
func (s *ProjectStore) GetProjectCredentialByPublicID(ctx context.Context, publicID string) (*ProjectCredential, error) {
	if publicID == "" {
		return nil, nil
	}
	const q = `SELECT ` + projectCredentialColumns + `
		FROM project_credentials
		WHERE public_id = $1`
	c, err := scanProjectCredential(s.pool.QueryRow(ctx, q, publicID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetProjectCredentialByPublicID", err)
	}
	return c, nil
}

// RevokeProjectCredential marks projectID's credential credentialID revoked at
// atMs (defaulting to now when zero). Revoking is idempotent: an
// already-revoked credential keeps its original revoked_at_ms and returns nil.
// A credential id the project does not own surfaces service.ErrNotFound, so a
// mistyped id is never reported as revoked. A revoked credential no longer
// resolves a project for new requests, though the row is retained for audit.
func (s *ProjectStore) RevokeProjectCredential(ctx context.Context, projectID, credentialID string, atMs int64) error {
	if projectID == "" || credentialID == "" {
		return errors.New("postgres: RevokeProjectCredential: missing project or credential id")
	}
	if atMs == 0 {
		atMs = nowMs()
	}
	const q = `
		UPDATE project_credentials
		   SET status = 'revoked',
		       revoked_at_ms = CASE WHEN status = 'revoked' THEN revoked_at_ms ELSE $3 END
		 WHERE id = $1 AND project_id = $2`
	tag, err := s.pool.Exec(ctx, q, credentialID, projectID, atMs)
	if err != nil {
		return wrapPgErr("RevokeProjectCredential", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: project %q has no credential %q", service.ErrNotFound, projectID, credentialID)
	}
	return nil
}

// projectColumnsP is projectColumns qualified with the "p" alias, for the
// auth-domain → projects join in GetProjectByAuthHostname. Computed once at
// init since a function call cannot appear in a const expression.
var projectColumnsP = columnsPrefixed(projectColumns, "p")

// ── project_auth_domains ──────────────────────────────────────────────

const projectAuthDomainColumns = `
	id, project_id, hostname, is_primary, verified_at_ms, created_at_ms`

func scanProjectAuthDomain(row pgx.Row) (*ProjectAuthDomain, error) {
	var d ProjectAuthDomain
	if err := row.Scan(
		&d.ID, &d.ProjectID, &d.Hostname, &d.IsPrimary,
		&d.VerifiedAtMs, &d.CreatedAtMs,
	); err != nil {
		return nil, err
	}
	return &d, nil
}

// CreateProjectAuthDomain inserts a serving hostname for a project.
// Hostname is globally unique on lower(hostname) — a duplicate (in any
// case) surfaces service.ErrAlreadyExists. At most one is_primary domain is
// allowed per project (partial unique index); a second primary for the same
// project likewise surfaces service.ErrAlreadyExists. The id is
// caller-supplied (random hex when empty) and written back to d.ID.
func (s *ProjectStore) CreateProjectAuthDomain(ctx context.Context, d *ProjectAuthDomain) (string, error) {
	if d == nil {
		return "", errors.New("postgres: CreateProjectAuthDomain: nil auth domain")
	}
	if d.ProjectID == "" {
		return "", fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	if d.Hostname == "" {
		return "", fmt.Errorf("%w: missing hostname", service.ErrInvalidArgument)
	}
	now := nowMs()
	if d.CreatedAtMs == 0 {
		d.CreatedAtMs = now
	}
	id := d.ID
	if id == "" {
		id = newID()
	}
	const q = `
		INSERT INTO project_auth_domains (
			id, project_id, hostname, is_primary, verified_at_ms, created_at_ms
		) VALUES (
			$1, $2, $3, $4, $5, $6
		)`
	if _, err := s.pool.Exec(
		ctx, q,
		id, d.ProjectID, d.Hostname, d.IsPrimary, d.VerifiedAtMs, d.CreatedAtMs,
	); err != nil {
		return "", wrapPgErr("CreateProjectAuthDomain", err)
	}
	d.ID = id
	return id, nil
}

// EnsureAuthDomain idempotently ensures hostname is a serving auth-domain of
// projectID. It is safe to call on every boot: if the hostname already
// exists it is a no-op when it belongs to projectID, and an error when it
// belongs to a DIFFERENT project (a misconfiguration the operator must
// resolve). verifiedAtMs marks the domain verified at seed time — used for
// deployer-owned domains, which need no DNS challenge. A concurrent creator
// is tolerated by re-reading the winner. Note: passing isPrimary=true when
// the project already has a different primary surfaces ErrAlreadyExists (the
// per-project primary partial-unique); changing the primary host is an
// explicit reconfiguration, not a silent re-seed.
func (s *ProjectStore) EnsureAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool, verifiedAtMs int64) error {
	if projectID == "" {
		return fmt.Errorf("%w: missing project id", service.ErrInvalidArgument)
	}
	if hostname == "" {
		return fmt.Errorf("%w: missing hostname", service.ErrInvalidArgument)
	}
	ownerID, err := s.authHostnameOwner(ctx, hostname)
	if err != nil {
		return err
	}
	if ownerID != "" {
		if ownerID != projectID {
			return fmt.Errorf("auth domain %q already belongs to project %q", hostname, ownerID)
		}
		return nil // already seeded for this project
	}
	if _, err := s.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID:    projectID,
		Hostname:     hostname,
		IsPrimary:    isPrimary,
		VerifiedAtMs: verifiedAtMs,
	}); err != nil {
		// On a lost race the row now exists for this project; treat as success.
		if errors.Is(err, service.ErrAlreadyExists) {
			if ownerID, gErr := s.authHostnameOwner(ctx, hostname); gErr == nil && ownerID == projectID {
				return nil
			}
		}
		return err
	}
	return nil
}

// authHostnameOwner returns the project id that owns a hostname (any state,
// verified or not), or "" when no project does. Unlike GetProjectByAuthHostname
// it does NOT filter on verified — the global hostname-uniqueness invariant
// applies to unverified rows too, so EnsureAuthDomain must see a pending,
// not-yet-verified registration to detect a cross-project conflict.
func (s *ProjectStore) authHostnameOwner(ctx context.Context, hostname string) (string, error) {
	if hostname == "" {
		return "", nil
	}
	const q = `SELECT project_id FROM project_auth_domains
		WHERE lower(hostname) = lower($1)`
	var projectID string
	err := s.pool.QueryRow(ctx, q, hostname).Scan(&projectID)
	if noRows(err) {
		return "", nil
	}
	if err != nil {
		return "", wrapPgErr("authHostnameOwner", err)
	}
	return projectID, nil
}

// GetProjectByAuthHostname resolves a project from a request's Host header.
// The hostname match is case-insensitive (lower(hostname)), matching the
// global unique index, so one host resolves to exactly one project. Only a
// VERIFIED auth-domain (verified_at_ms > 0) resolves: a customer-registered
// custom domain stays non-resolving until its DNS-TXT ownership challenge is
// proven, so an attacker cannot point an unverified hostname at a project.
// Returns (nil, nil) when no verified auth domain matches the host.
func (s *ProjectStore) GetProjectByAuthHostname(ctx context.Context, hostname string) (*Project, error) {
	if hostname == "" {
		return nil, nil
	}
	q := `SELECT ` + projectColumnsP + `
		FROM project_auth_domains d
		JOIN projects p ON p.id = d.project_id
		WHERE lower(d.hostname) = lower($1) AND d.verified_at_ms > 0`
	p, err := scanProject(s.pool.QueryRow(ctx, q, hostname))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetProjectByAuthHostname", err)
	}
	return p, nil
}

// GetProjectAuthDomain returns a project's auth-domain by hostname
// (case-insensitive), or (nil, nil) when the project has no such domain. It
// is scoped to projectID — a hostname owned by a different project is a miss
// — so the custom-domain RPCs only ever read/verify a project's own domains.
// Unlike GetProjectByAuthHostname it does NOT filter on verified, so the
// caller can observe (and verify) a still-unverified domain.
func (s *ProjectStore) GetProjectAuthDomain(ctx context.Context, projectID, hostname string) (*ProjectAuthDomain, error) {
	if projectID == "" || hostname == "" {
		return nil, nil
	}
	const q = `SELECT ` + projectAuthDomainColumns + `
		FROM project_auth_domains
		WHERE project_id = $1 AND lower(hostname) = lower($2)`
	d, err := scanProjectAuthDomain(s.pool.QueryRow(ctx, q, projectID, hostname))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetProjectAuthDomain", err)
	}
	return d, nil
}

// SetProjectAuthDomainVerified stamps verified_at_ms on a project's
// auth-domain, flipping it from non-resolving to resolving. verifiedAtMs must
// be > 0 (the resolver treats 0 as unverified); atMs defaulting is the
// caller's job. The update is scoped to projectID so one project cannot mark
// another's domain verified. A hostname the project does not own affects no
// row and surfaces ErrNotFound, so a caller can distinguish a no-op verify
// from a successful one.
func (s *ProjectStore) SetProjectAuthDomainVerified(ctx context.Context, projectID, hostname string, verifiedAtMs int64) error {
	if projectID == "" {
		return fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	if hostname == "" {
		return fmt.Errorf("%w: missing hostname", service.ErrInvalidArgument)
	}
	if verifiedAtMs <= 0 {
		return fmt.Errorf("%w: verified_at_ms must be positive", service.ErrInvalidArgument)
	}
	const q = `
		UPDATE project_auth_domains
		   SET verified_at_ms = $3
		 WHERE project_id = $1 AND lower(hostname) = lower($2)`
	tag, err := s.pool.Exec(ctx, q, projectID, hostname, verifiedAtMs)
	if err != nil {
		return wrapPgErr("SetProjectAuthDomainVerified", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: auth domain", service.ErrNotFound)
	}
	return nil
}

// SetPrimaryProjectAuthDomain promotes a project's VERIFIED auth-domain to its
// primary serving host, atomically demoting the current primary in the SAME
// transaction so the per-project partial-unique primary index is never violated
// — even under concurrent promotions, which serialize on the project row.
// Only a verified (verified_at_ms > 0) domain may be promoted: an unverified target is
// ErrAuthDomainNotVerified. A hostname the project does not own is ErrNotFound.
// Promoting the already-primary host is a no-op that returns its record.
func (s *ProjectStore) SetPrimaryProjectAuthDomain(ctx context.Context, projectID, hostname string) (*ProjectAuthDomain, error) {
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", service.ErrInvalidArgument)
	}
	if hostname == "" {
		return nil, fmt.Errorf("%w: missing hostname", service.ErrInvalidArgument)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain begin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Different target domains do not share a row lock. Serialize on their
	// project before reading either the target or the current primary, so a
	// waiting promotion sees the preceding promotion's committed primary.
	var lockedProjectID string
	if err := tx.QueryRow(ctx, `SELECT id FROM projects WHERE id = $1 FOR NO KEY UPDATE`, projectID).Scan(&lockedProjectID); err != nil {
		if noRows(err) {
			return nil, fmt.Errorf("%w: project", service.ErrNotFound)
		}
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain lock project", err)
	}

	const selectQ = `SELECT ` + projectAuthDomainColumns + `
		FROM project_auth_domains
		WHERE project_id = $1 AND lower(hostname) = lower($2)
		FOR UPDATE`
	target, err := scanProjectAuthDomain(tx.QueryRow(ctx, selectQ, projectID, hostname))
	if noRows(err) {
		return nil, fmt.Errorf("%w: auth domain", service.ErrNotFound)
	}
	if err != nil {
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain select", err)
	}
	if target.VerifiedAtMs <= 0 {
		return nil, fmt.Errorf("%w: %q", service.ErrAuthDomainNotVerified, hostname)
	}
	if target.IsPrimary {
		if err := tx.Commit(ctx); err != nil {
			return nil, wrapPgErr("SetPrimaryProjectAuthDomain commit", err)
		}
		return target, nil
	}

	// Demote the current primary (if any) BEFORE promoting the target, so the
	// partial-unique index never sees two primaries at once.
	const demoteQ = `UPDATE project_auth_domains
		SET is_primary = false
		WHERE project_id = $1 AND is_primary AND id <> $2`
	if _, err := tx.Exec(ctx, demoteQ, projectID, target.ID); err != nil {
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain demote", err)
	}
	const promoteQ = `UPDATE project_auth_domains
		SET is_primary = true
		WHERE id = $1
		RETURNING ` + projectAuthDomainColumns
	promoted, err := scanProjectAuthDomain(tx.QueryRow(ctx, promoteQ, target.ID))
	if err != nil {
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain promote", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, wrapPgErr("SetPrimaryProjectAuthDomain commit", err)
	}
	return promoted, nil
}

// ListProjectAuthDomains returns every auth domain for a project, ordered
// primary-first then by creation time, so callers can pick the
// link-building host deterministically. An unknown project yields an empty
// slice.
func (s *ProjectStore) ListProjectAuthDomains(ctx context.Context, projectID string) ([]*ProjectAuthDomain, error) {
	if projectID == "" {
		return nil, nil
	}
	const q = `SELECT ` + projectAuthDomainColumns + `
		FROM project_auth_domains
		WHERE project_id = $1
		ORDER BY is_primary DESC, created_at_ms ASC, id ASC`
	rows, err := s.pool.Query(ctx, q, projectID)
	if err != nil {
		return nil, wrapPgErr("ListProjectAuthDomains", err)
	}
	defer rows.Close()
	var out []*ProjectAuthDomain
	for rows.Next() {
		d, err := scanProjectAuthDomain(rows)
		if err != nil {
			return nil, wrapPgErr("ListProjectAuthDomains scan", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapPgErr("ListProjectAuthDomains rows", err)
	}
	return out, nil
}
