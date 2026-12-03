package service

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/samlidp"
)

// ErrSAMLIDPDisabled means the request's project does not serve a SAML
// identity: the server's switch is off, the project has not turned it on, or
// it has no origin to derive an identity from. The HTTP surface answers it
// not found, so a project that does not serve SAML looks like one that never
// did.
var ErrSAMLIDPDisabled = errors.New("the SAML identity provider is not enabled for this project")

// ProjectSAMLIDPConfig is the saml_idp section of a project's config: whether
// the project is a SAML 2.0 identity provider for the service providers that
// trust it. The server's GATEWAY_SAML_IDP_ENABLED, and its signing key and
// certificate, must be set as well; the project's identity (entityID and
// endpoints) is derived from the origin it serves on and is never a setting.
type ProjectSAMLIDPConfig struct {
	Enabled bool `json:"enabled,omitempty"`
}

// SAMLIDPIdentities answers which SAML identity the request's project
// serves. Projects share nothing here: each serves the identity derived from
// its own origin, and only when it opted in.
type SAMLIDPIdentities struct {
	cfg *config.Config
}

// NewSAMLIDPIdentities returns the resolver for a server configured by cfg.
func NewSAMLIDPIdentities(cfg *config.Config) *SAMLIDPIdentities {
	return &SAMLIDPIdentities{cfg: cfg}
}

// IdentityFor returns the identity of the project the request resolved to, or
// ErrSAMLIDPDisabled. The default project, which the server's own switch is
// the opt-in of, serves whenever the switch is on; every other project serves
// only with saml_idp.enabled. The identity comes from the project's origin
// (see projectProtocolOrigin), never from the request's Host header.
func (r *SAMLIDPIdentities) IdentityFor(ctx context.Context) (samlidp.Identity, error) {
	if !r.cfg.SAMLIDPEnabled {
		return samlidp.Identity{}, ErrSAMLIDPDisabled
	}
	scope := ProjectScopeFromContext(ctx)
	projectID := ProjectIDFromContext(ctx, r.cfg.DefaultProjectID)
	if !r.cfg.IsDefaultProject(projectID) && (scope == nil || !scope.SAMLIDP.Enabled) {
		return samlidp.Identity{}, ErrSAMLIDPDisabled
	}
	origin, ok := projectProtocolOrigin(scope, projectID, r.cfg)
	if !ok {
		return samlidp.Identity{}, ErrSAMLIDPDisabled
	}
	return samlidp.IdentityAt(origin), nil
}
