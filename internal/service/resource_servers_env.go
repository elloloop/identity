package service

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON is read in
// one of two ways, by whether the server has a control plane:
//
//   - Without one (SQLite, memory) the server has exactly one project, the
//     default project, and the variable is that project's resource servers:
//     its only configuration surface (NewSingleProjectResourceServers).
//   - With one (Postgres) a project's resource servers are its rows, and the
//     variable is only what the first boot of this release imports into them
//     (ResourceServerImport). It is never read to authenticate.

// resourceServerImportStep is the upgrade step that records the import.
const resourceServerImportStep = "resource_servers_from_environment"

// resourceServerRecord is the stored form of a declared credential: its id,
// project and resource as declared, and its secret's digest decoded.
func resourceServerRecord(credential config.NonHumanIdentityDelegationResourceCredential, nowMs int64) (*ResourceServerRecord, error) {
	digest, err := hex.DecodeString(credential.SecretSHA256)
	if err != nil {
		return nil, err
	}
	return &ResourceServerRecord{
		ProjectID: credential.ProjectID, ID: credential.ID, Resource: credential.Resource,
		SecretSHA256: digest, CreatedAtMs: nowMs, SecretSetAtMs: nowMs,
	}, nil
}

// singleProjectResourceServers is the default project's resource servers on
// a server without a control plane, as the environment declares them.
type singleProjectResourceServers struct {
	projectID string
	byID      map[string]*ResourceServerRecord
}

// NewSingleProjectResourceServers returns the resource servers credentials
// declares for a server whose only project is defaultProjectID. A credential
// that names another project is refused, as is a resource declared twice:
// there is no other project on such a server for it to serve, and a token's
// audience must name one resource server.
func NewSingleProjectResourceServers(defaultProjectID string, credentials []config.NonHumanIdentityDelegationResourceCredential) (ResourceServers, error) {
	out := &singleProjectResourceServers{projectID: defaultProjectID, byID: map[string]*ResourceServerRecord{}}
	resources := map[string]bool{}
	for i, credential := range credentials {
		entry := fmt.Sprintf("%s[%d]", config.EnvNonHumanIdentityDelegationResourceCredentialsJson, i)
		if credential.ProjectID != defaultProjectID {
			return nil, fmt.Errorf("%s names project %q, but this server's driver has no control plane and serves only the default project %q",
				entry, credential.ProjectID, defaultProjectID)
		}
		if resources[credential.Resource] {
			return nil, fmt.Errorf("%s declares resource %q a second time; a project has one resource server per resource", entry, credential.Resource)
		}
		resources[credential.Resource] = true
		rec, err := resourceServerRecord(credential, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry, err)
		}
		out.byID[credential.ID] = rec
	}
	return out, nil
}

// ResourceServer implements ResourceServers.
func (s *singleProjectResourceServers) ResourceServer(_ context.Context, projectID, id string) (*ResourceServerRecord, error) {
	if projectID != s.projectID {
		return nil, nil //nolint:nilnil // ResourceServers: nil is "the project has none by that id".
	}
	return s.byID[id], nil
}

// ResourceServerFor implements ResourceServers.
func (s *singleProjectResourceServers) ResourceServerFor(_ context.Context, projectID, resource string) (*ResourceServerRecord, error) {
	if projectID == s.projectID {
		for _, rec := range s.byID {
			if rec.Resource == resource {
				return rec, nil
			}
		}
	}
	return nil, nil //nolint:nilnil // ResourceServers: nil is "the project has none for that resource".
}

// ResourceServerImport moves the resource servers the environment declares
// into their projects' registrations, once, at the first boot of a server
// with a control plane that has this release. Each credential goes to the
// project it names, keeping its id and its secret's digest, so a resource
// server authenticates with the secret it already holds. The rows and the
// record that the step is done are written in one transaction: a boot that
// fails part way imports nothing, and the next boot tries again. Once the
// step is done the variable is never read again; a boot that still finds it
// set warns.
type ResourceServerImport struct {
	Store    ResourceServerStore
	Steps    UpgradeStepStore
	Projects ActiveProjectStore
	Audit    *audit.Logger
	Logger   *zap.Logger
	Now      func() time.Time
}

// Run imports the resource servers cfg declares, unless an earlier boot did.
// It returns how many it imported. The variable is read only while the
// import has not run, so once it has, a stale value warns and never stops
// the server. One that does not parse (it holds at most
// MaxResourceServersPerProject, so no project gets more than it may hold), a
// credential whose project is not active, or a resource declared twice in
// one project fails the import with a message naming the variable or the
// entry, and nothing is imported.
func (im ResourceServerImport) Run(ctx context.Context, cfg *config.Config) (int, error) {
	_, done, err := im.Steps.UpgradeStepDoneAt(ctx, resourceServerImportStep)
	if err != nil {
		return 0, fmt.Errorf("resource server import: %w", err)
	}
	if done {
		if strings.TrimSpace(cfg.NonHumanIdentityDelegationResourceCredentialsJSON) != "" {
			observability.LoggerFor(ctx, im.Logger).Warn("resource_servers_environment_ignored",
				zap.String("setting", config.EnvNonHumanIdentityDelegationResourceCredentialsJson),
				zap.String("hint", "the resource servers were imported into their projects at an earlier boot and are managed with the resource server RPCs; this value is not read, so remove it"))
		}
		return 0, nil
	}
	credentials, err := cfg.NonHumanIdentityDelegationCredentials()
	if err != nil {
		return 0, fmt.Errorf("resource server import: %s: %w", config.EnvNonHumanIdentityDelegationResourceCredentialsJson, err)
	}
	now := im.Now()
	recs, err := im.records(ctx, credentials, now.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("resource server import: %w", err)
	}
	imported, err := im.Store.ImportResourceServers(ctx, resourceServerImportStep, recs, now.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("resource server import: %w", err)
	}
	if !imported {
		return 0, nil
	}
	im.auditImport(ctx, recs)
	return len(recs), nil
}

func (im ResourceServerImport) records(ctx context.Context, credentials []config.NonHumanIdentityDelegationResourceCredential, nowMs int64) ([]*ResourceServerRecord, error) {
	recs := make([]*ResourceServerRecord, 0, len(credentials))
	resources := map[string]bool{}
	for i, credential := range credentials {
		entry := fmt.Sprintf("%s[%d]", config.EnvNonHumanIdentityDelegationResourceCredentialsJson, i)
		project, err := im.Projects.ActiveProjectByID(ctx, credential.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("%s: reading project %q: %w", entry, credential.ProjectID, err)
		}
		if project == nil {
			return nil, fmt.Errorf("%s names project %q, which is not an active project", entry, credential.ProjectID)
		}
		key := credential.ProjectID + "\x00" + credential.Resource
		if resources[key] {
			return nil, fmt.Errorf("%s declares resource %q for project %q a second time; a project has one resource server per resource", entry, credential.Resource, credential.ProjectID)
		}
		resources[key] = true
		rec, err := resourceServerRecord(credential, nowMs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry, err)
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

// auditImport records one resource_servers_imported event per project,
// under that project, naming the credentials it received.
func (im ResourceServerImport) auditImport(ctx context.Context, recs []*ResourceServerRecord) {
	byProject := map[string][]string{}
	var order []string
	for _, rec := range recs {
		if _, ok := byProject[rec.ProjectID]; !ok {
			order = append(order, rec.ProjectID)
		}
		byProject[rec.ProjectID] = append(byProject[rec.ProjectID], rec.ID)
	}
	for _, projectID := range order {
		observability.LoggerFor(ctx, im.Logger).Info("resource_servers_imported", zap.String("project_id", projectID),
			zap.Int("resource_servers", len(byProject[projectID])), zap.Strings("resource_server_ids", byProject[projectID]))
		if im.Audit == nil {
			continue
		}
		scoped := WithProjectScope(ctx, &ProjectScope{ProjectID: projectID})
		im.Audit.Log(scoped, audit.EventResourceServersImported, audit.WithActor(resourceServerUpgradeActor), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"project_id": projectID, "resource_server_ids": byProject[projectID], "source": config.EnvNonHumanIdentityDelegationResourceCredentialsJson}))
	}
}

// resourceServerUpgradeActor is the actor of the audit events the import
// writes.
const resourceServerUpgradeActor = "system:upgrade"
