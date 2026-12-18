package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// A project's SCIM bearer token is its own (ADR-0027). The server generates
// it, shows it once, and keeps only its SHA-256 digest under the project, so
// an identity provider holding one project's token provisions that project's
// people and no one else's. GATEWAY_SCIM_ENABLED stays the server's switch
// for the whole surface.
const (
	// scimTokenPrefix starts a generated token, so one that leaks is
	// recognisable for what it is.
	scimTokenPrefix = "scim_" // #nosec G101 -- a prefix, not a credential.
	// scimImportStep is the upgrade step that records the import of
	// GATEWAY_SCIM_BEARER_TOKEN.
	scimImportStep = "scim_token_from_environment"
)

// ErrSCIMDisabled is a call on a project's SCIM token to a server that does
// not serve SCIM (GATEWAY_SCIM_ENABLED is off).
var ErrSCIMDisabled = errors.New("this server does not serve SCIM")

// SCIMTokenStatus is what a read of a project's SCIM token shows: whether it
// has one and when it was set, never the token.
type SCIMTokenStatus struct {
	Set     bool
	SetAtMs int64
}

// SCIMTokenStore is the control plane's store of projects' SCIM token
// digests, one per project at most.
type SCIMTokenStore interface {
	// SCIMTokenDigest returns projectID's digest and when it was set; a nil
	// digest when it has none.
	SCIMTokenDigest(ctx context.Context, projectID string) (digest []byte, setAtMs int64, err error)
	// SetSCIMToken stores digest as projectID's, replacing any it had. An
	// unknown project is ErrNotFound.
	SetSCIMToken(ctx context.Context, projectID string, digest []byte, setAtMs int64) error
	// DeleteSCIMToken removes projectID's, reporting whether it had one.
	DeleteSCIMToken(ctx context.Context, projectID string) (bool, error)
	// ImportSCIMToken stores digest as projectID's and records the upgrade
	// step step as done, in one transaction, unless the step is already
	// done. A nil digest records the step alone. It reports whether the
	// step was recorded by this call.
	ImportSCIMToken(ctx context.Context, step, projectID string, digest []byte, doneAtMs int64) (bool, error)
}

// SCIMTokens is where the SCIM surface reads the token a project's identity
// provider must present. ProjectSCIMTokenDigest returns a nil digest when
// the project has none, which refuses every request to it.
type SCIMTokens interface {
	ProjectSCIMTokenDigest(ctx context.Context, projectID string) ([]byte, error)
}

// scimTokenDigest is what is stored and compared for a token.
func scimTokenDigest(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// SCIMTokenMatches reports whether token is the one digest was made from,
// in time independent of where they differ. A nil digest matches nothing.
func SCIMTokenMatches(digest []byte, token string) bool {
	if len(digest) != sha256.Size || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare(digest, scimTokenDigest(token)) == 1
}

// storedSCIMTokens reads a project's token on a server with a control plane:
// the digest its row holds.
type storedSCIMTokens struct{ store SCIMTokenStore }

// NewStoredSCIMTokens returns the tokens the control plane holds.
func NewStoredSCIMTokens(store SCIMTokenStore) SCIMTokens { return storedSCIMTokens{store: store} }

func (s storedSCIMTokens) ProjectSCIMTokenDigest(ctx context.Context, projectID string) ([]byte, error) {
	digest, _, err := s.store.SCIMTokenDigest(ctx, projectID)
	return digest, err
}

// singleProjectSCIMToken is the default project's token on a server without
// a control plane, as GATEWAY_SCIM_BEARER_TOKEN gives it.
type singleProjectSCIMToken struct {
	projectID string
	digest    []byte
}

// NewSingleProjectSCIMToken returns the token cfg gives the only project of a
// server without a control plane. GATEWAY_SCIM_PROJECT_ID must name that
// project (config.Validate checks it): there is no other to provision.
func NewSingleProjectSCIMToken(cfg *config.Config) SCIMTokens {
	if cfg.SCIMBearerToken == "" {
		return singleProjectSCIMToken{projectID: cfg.DefaultProjectID}
	}
	return singleProjectSCIMToken{projectID: cfg.DefaultProjectID, digest: scimTokenDigest(cfg.SCIMBearerToken)}
}

func (s singleProjectSCIMToken) ProjectSCIMTokenDigest(_ context.Context, projectID string) ([]byte, error) {
	if projectID != s.projectID {
		return nil, nil
	}
	return s.digest, nil
}

// ProjectSCIM manages projects' SCIM tokens. The operator's RPCs and the
// console's both use it.
type ProjectSCIM struct {
	store   SCIMTokenStore
	audit   *audit.Logger
	nowFunc func() time.Time
}

// NewProjectSCIM returns the manager over the control plane's store. A nil
// audit logger records nothing.
func NewProjectSCIM(store SCIMTokenStore, auditLog *audit.Logger) *ProjectSCIM {
	return &ProjectSCIM{store: store, audit: auditLog, nowFunc: time.Now}
}

// Rotate gives projectID a new SCIM token, returned this once, and ends the
// one it had at once.
func (p *ProjectSCIM) Rotate(ctx context.Context, projectID string) (string, SCIMTokenStatus, error) {
	token := scimTokenPrefix + rand.Text() + rand.Text()
	now := p.nowFunc().UnixMilli()
	if err := p.store.SetSCIMToken(ctx, projectID, scimTokenDigest(token), now); err != nil {
		return "", SCIMTokenStatus{}, err
	}
	p.log(ctx, audit.EventSCIMTokenRotated, projectID)
	return token, SCIMTokenStatus{Set: true, SetAtMs: now}, nil
}

// Revoke removes projectID's SCIM token, so its identity provider is refused
// until a new one is issued.
func (p *ProjectSCIM) Revoke(ctx context.Context, projectID string) error {
	removed, err := p.store.DeleteSCIMToken(ctx, projectID)
	if err != nil {
		return err
	}
	if !removed {
		return fmt.Errorf("%w: the project has no SCIM token", ErrNotFound)
	}
	p.log(ctx, audit.EventSCIMTokenRevoked, projectID)
	return nil
}

// Status reports whether projectID has a SCIM token and when it was set.
func (p *ProjectSCIM) Status(ctx context.Context, projectID string) (SCIMTokenStatus, error) {
	digest, setAtMs, err := p.store.SCIMTokenDigest(ctx, projectID)
	if err != nil {
		return SCIMTokenStatus{}, err
	}
	if digest == nil {
		return SCIMTokenStatus{}, nil
	}
	return SCIMTokenStatus{Set: true, SetAtMs: setAtMs}, nil
}

func (p *ProjectSCIM) log(ctx context.Context, event audit.EventType, projectID string) {
	if p.audit == nil {
		return
	}
	p.audit.Log(ctx, event, audit.WithSuccess(true), audit.WithDetails(map[string]any{"project_id": projectID}))
}

// SCIMTokenImport moves GATEWAY_SCIM_BEARER_TOKEN into the project
// GATEWAY_SCIM_PROJECT_ID names, once, at the first boot of a server with a
// control plane that has this release. Only the token's digest is stored,
// the same one the identity provider's token already matches, so nothing
// rotates. The digest and the record that the step is done are written in
// one transaction. Once the step is done the variables are never read
// again; a boot that still finds them set warns.
type SCIMTokenImport struct {
	Store    SCIMTokenStore
	Steps    UpgradeStepStore
	Projects ActiveProjectStore
	Audit    *audit.Logger
	Logger   *zap.Logger
	Now      func() time.Time
}

// Run imports cfg's token, unless an earlier boot did, and reports whether
// it imported one. A token whose project is not an active project fails it,
// and nothing is imported.
func (im SCIMTokenImport) Run(ctx context.Context, cfg *config.Config) (bool, error) {
	_, done, err := im.Steps.UpgradeStepDoneAt(ctx, scimImportStep)
	if err != nil {
		return false, fmt.Errorf("SCIM token import: %w", err)
	}
	if done {
		if cfg.SCIMBearerToken != "" || cfg.SCIMProjectID != "" {
			observability.LoggerFor(ctx, im.Logger).Warn("scim_token_environment_ignored",
				zap.Strings("settings", []string{config.EnvScimBearerToken, config.EnvScimProjectId}),
				zap.String("hint", "the token was imported into its project at an earlier boot and is managed with the SCIM token RPCs; these values are not read, so remove them"))
		}
		return false, nil
	}
	// Read only now, while the import has not run: once it has, a stale or
	// malformed pair warns above and never stops the server.
	if err := cfg.ValidateSCIMEnvironmentToken(); err != nil {
		return false, fmt.Errorf("SCIM token import: %w", err)
	}
	var (
		projectID string
		digest    []byte
	)
	if cfg.SCIMBearerToken != "" {
		projectID, digest = cfg.SCIMProjectID, scimTokenDigest(cfg.SCIMBearerToken)
		project, err := im.Projects.ActiveProjectByID(ctx, projectID)
		if err != nil {
			return false, fmt.Errorf("SCIM token import: reading project %q: %w", projectID, err)
		}
		if project == nil {
			return false, fmt.Errorf("SCIM token import: %s %q is not an active project", config.EnvScimProjectId, projectID)
		}
	}
	imported, err := im.Store.ImportSCIMToken(ctx, scimImportStep, projectID, digest, im.Now().UnixMilli())
	if err != nil {
		return false, fmt.Errorf("SCIM token import: %w", err)
	}
	if !imported || digest == nil {
		return false, nil
	}
	// The token has no id of its own: the project it provisions names it.
	observability.LoggerFor(ctx, im.Logger).Info("scim_token_imported", zap.String("project_id", projectID), zap.String("source", config.EnvScimBearerToken))
	if im.Audit != nil {
		scoped := WithProjectScope(ctx, &ProjectScope{ProjectID: projectID})
		im.Audit.Log(scoped, audit.EventSCIMTokenImported, audit.WithActor(upgradeAuditActor), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"project_id": projectID, "source": config.EnvScimBearerToken}))
	}
	return true, nil
}
