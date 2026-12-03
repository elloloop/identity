package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// A resource server is an API that accepts the access tokens a project's
// non-human identities are delegated (ADR-0025), and authenticates to the
// introspection endpoint to check them. Each one is registered with one
// project, under a resource (the audience its tokens name) unique in that
// project, with a credential id and a secret the server generated and
// showed once; only the secret's SHA-256 digest is kept. A project's
// registrations are its own: a credential of one project never introspects
// another's tokens, and one project's resource is not another's.
const (
	// MaxResourceServersPerProject bounds a project's registrations.
	MaxResourceServersPerProject = config.MaxNonHumanIdentityDelegationResources
	// resourceServerIDPrefix starts the credential id of a resource server
	// registered through the RPCs.
	resourceServerIDPrefix = "rs_"
	// resourceServerIDBytes is the randomness of a generated credential id.
	resourceServerIDBytes = 12
	// resourceServerSecretPrefix starts a generated secret, so one that
	// leaks is recognisable for what it is.
	resourceServerSecretPrefix = "rssec_" // #nosec G101 -- a prefix, not a credential.
	// resourceServerSecretBytes is the randomness of a generated secret.
	resourceServerSecretBytes = 32
)

var (
	// ErrResourceServerLimit is a project that already holds
	// MaxResourceServersPerProject resource servers.
	ErrResourceServerLimit = errors.New("the project holds the most resource servers it may register")
	// ErrResourceServerResourceTaken is a resource the project has already
	// registered a resource server for.
	ErrResourceServerResourceTaken = fmt.Errorf("%w: resource: the project already has a resource server for this resource", ErrAlreadyExists)
)

// ResourceServerRecord is a resource server as it is stored. SecretSHA256 is
// the digest of its secret; nothing returns it.
type ResourceServerRecord struct {
	ProjectID     string
	ID            string
	Resource      string
	SecretSHA256  []byte
	CreatedAtMs   int64
	SecretSetAtMs int64
}

// ResourceServer is what a read of a resource server shows. It never
// carries the secret or its digest.
type ResourceServer struct {
	ID            string
	Resource      string
	CreatedAtMs   int64
	SecretSetAtMs int64
}

func (r *ResourceServerRecord) view() *ResourceServer {
	return &ResourceServer{ID: r.ID, Resource: r.Resource, CreatedAtMs: r.CreatedAtMs, SecretSetAtMs: r.SecretSetAtMs}
}

// ResourceServers resolves a project's resource servers for delegated OAuth.
// Every lookup is scoped to the project it names, and answers nil for one
// the project has not registered.
type ResourceServers interface {
	// ResourceServer returns projectID's resource server whose credential id
	// is id, or nil.
	ResourceServer(ctx context.Context, projectID, id string) (*ResourceServerRecord, error)
	// ResourceServerFor returns projectID's resource server for resource, or
	// nil.
	ResourceServerFor(ctx context.Context, projectID, resource string) (*ResourceServerRecord, error)
}

// ResourceServerStore is the control plane's store of resource servers.
// Every call is scoped to the project it names: a credential id of another
// project finds nothing.
type ResourceServerStore interface {
	ResourceServers
	// CreateResourceServer stores rec, refusing a project that already holds
	// limit resource servers (ErrResourceServerLimit), a resource it already
	// has one for (ErrResourceServerResourceTaken) or an unknown project
	// (ErrNotFound), counting and inserting as one step.
	CreateResourceServer(ctx context.Context, rec *ResourceServerRecord, limit int) error
	// ListResourceServers returns projectID's resource servers in id order.
	ListResourceServers(ctx context.Context, projectID string) ([]*ResourceServerRecord, error)
	// DeleteResourceServer deletes it, reporting whether there was one.
	DeleteResourceServer(ctx context.Context, projectID, id string) (bool, error)
	// SetResourceServerSecret replaces its secret's digest, reporting
	// whether there was one.
	SetResourceServerSecret(ctx context.Context, projectID, id string, secretSHA256 []byte, setAtMs int64) (bool, error)
	// ImportResourceServers stores recs and records the upgrade step step as
	// done, in one transaction, unless the step is already done. It reports
	// whether it stored them.
	ImportResourceServers(ctx context.Context, step string, recs []*ResourceServerRecord, doneAtMs int64) (bool, error)
}

// resourceServerSecretDigest is the digest a resource server's secret is
// kept and checked as.
func resourceServerSecretDigest(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// authenticateResourceServer reports whether secret is rec's. A missing
// record is compared against a digest no secret has, so the answer takes
// the same time whether the credential id exists or not.
func authenticateResourceServer(rec *ResourceServerRecord, secret string) bool {
	expected := make([]byte, sha256.Size)
	if rec != nil {
		expected = rec.SecretSHA256
	}
	return subtle.ConstantTimeCompare(resourceServerSecretDigest(secret), expected) == 1 && rec != nil
}

// ProjectResourceServers manages projects' resource servers. The operator's
// and the console's calls are admitted before they reach it, and pass the
// project the admission resolved.
type ProjectResourceServers struct {
	store   ResourceServerStore
	audit   *audit.Logger
	nowFunc func() time.Time
}

// NewProjectResourceServers returns the manager over the control plane's
// store. A nil audit logger records nothing.
func NewProjectResourceServers(store ResourceServerStore, auditLog *audit.Logger) *ProjectResourceServers {
	return &ProjectResourceServers{store: store, audit: auditLog, nowFunc: time.Now}
}

// Register registers a resource server for resource with projectID and
// returns it with its secret, which no later call returns.
func (m *ProjectResourceServers) Register(ctx context.Context, projectID, resource string) (*ResourceServer, string, error) {
	resource = strings.TrimSpace(resource)
	if !config.ValidNonHumanIdentityDelegationResource(resource) {
		return nil, "", fmt.Errorf("%w: resource: an https URL with a host and no user info or fragment, or a urn", ErrInvalidArgument)
	}
	secret := resourceServerSecretPrefix + randomToken(resourceServerSecretBytes)
	now := m.nowFunc().UnixMilli()
	rec := &ResourceServerRecord{
		ProjectID: projectID, ID: resourceServerIDPrefix + randomToken(resourceServerIDBytes), Resource: resource,
		SecretSHA256: resourceServerSecretDigest(secret), CreatedAtMs: now, SecretSetAtMs: now,
	}
	if err := m.store.CreateResourceServer(ctx, rec, MaxResourceServersPerProject); err != nil {
		return nil, "", err
	}
	m.log(ctx, audit.EventResourceServerRegistered, projectID, rec)
	return rec.view(), secret, nil
}

// List lists projectID's resource servers.
func (m *ProjectResourceServers) List(ctx context.Context, projectID string) ([]*ResourceServer, error) {
	recs, err := m.store.ListResourceServers(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]*ResourceServer, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.view())
	}
	return out, nil
}

// Delete removes projectID's resource server id. Its credential stops
// authenticating at once.
func (m *ProjectResourceServers) Delete(ctx context.Context, projectID, id string) error {
	rec, err := m.existing(ctx, projectID, id)
	if err != nil {
		return err
	}
	deleted, err := m.store.DeleteResourceServer(ctx, projectID, rec.ID)
	if err != nil {
		return err
	}
	if !deleted {
		return fmt.Errorf("%w: resource server", ErrNotFound)
	}
	m.log(ctx, audit.EventResourceServerDeleted, projectID, rec)
	return nil
}

// RotateSecret gives projectID's resource server id a new secret, returned
// once. The old one stops authenticating at once.
func (m *ProjectResourceServers) RotateSecret(ctx context.Context, projectID, id string) (*ResourceServer, string, error) {
	rec, err := m.existing(ctx, projectID, id)
	if err != nil {
		return nil, "", err
	}
	secret := resourceServerSecretPrefix + randomToken(resourceServerSecretBytes)
	now := m.nowFunc().UnixMilli()
	updated, err := m.store.SetResourceServerSecret(ctx, projectID, rec.ID, resourceServerSecretDigest(secret), now)
	if err != nil {
		return nil, "", err
	}
	if !updated {
		return nil, "", fmt.Errorf("%w: resource server", ErrNotFound)
	}
	rec.SecretSetAtMs = now
	m.log(ctx, audit.EventResourceServerSecretRotated, projectID, rec)
	return rec.view(), secret, nil
}

func (m *ProjectResourceServers) existing(ctx context.Context, projectID, id string) (*ResourceServerRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: missing resource_server_id", ErrInvalidArgument)
	}
	rec, err := m.store.ResourceServer(ctx, projectID, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: resource server", ErrNotFound)
	}
	return rec, nil
}

func (m *ProjectResourceServers) log(ctx context.Context, event audit.EventType, projectID string, rec *ResourceServerRecord) {
	if m.audit == nil {
		return
	}
	m.audit.Log(ctx, event, audit.WithTarget(rec.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"project_id": projectID, "resource": rec.Resource}))
}
