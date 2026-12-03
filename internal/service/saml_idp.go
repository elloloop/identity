package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/samlidp"
)

// ErrSAMLIDPDisabled means the request's project does not serve a SAML
// identity: the server's switch is off, the project has not turned it on, it
// has no origin to derive an identity from, or its key source is none. The
// HTTP surface answers it not found, so a project that does not serve SAML
// looks like one that never did.
var ErrSAMLIDPDisabled = errors.New("the SAML identity provider is not enabled for this project")

// ErrSAMLSigningKeyUnavailable means the project serves SAML but the key it
// signs with cannot be used: its own key cannot be read, or it is on the
// host's key and the host has none. It fails closed: the project never falls
// back to another source's key.
var ErrSAMLSigningKeyUnavailable = errors.New("the project's SAML signing key is not available")

// ProjectSAMLIDPConfig is the saml_idp section of a project's config: whether
// the project is a SAML 2.0 identity provider for the service providers that
// trust it, and whose key signs for it. The server's GATEWAY_SAML_IDP_ENABLED
// must be set as well; the project's identity (entityID and endpoints) is
// derived from the origin it serves on and is never a setting. Only the
// operator changes the section (ownerSettingsCeiling).
type ProjectSAMLIDPConfig struct {
	Enabled bool `json:"enabled,omitempty"`
	// KeySource is IntegrationSourceProject (the project's own generated
	// key), IntegrationSourceHostDefault (the server's key, shared by every
	// project on it) or IntegrationSourceNone. Empty is none, except for the
	// default project, the host's own, which is on the host's key.
	KeySource string `json:"key_source,omitempty"`
	// SigningKeyEnc is the project's own signing key and certificate, sealed
	// (ProjectSecretVault). Only AdminRotateProjectSAMLKey writes it, and no
	// read of the config returns it.
	SigningKeyEnc string `json:"signing_key_enc,omitempty"`
	// RetiringCertificateEnc is the certificate of the key the last rotation
	// replaced, sealed with the time its publication ends.
	RetiringCertificateEnc string `json:"retiring_certificate_enc,omitempty"`
}

// keySource is the project's source for the key it signs with; isDefault says
// whether the project is the host's own.
func (c ProjectSAMLIDPConfig) keySource(isDefault bool) string {
	switch {
	case c.KeySource != "":
		return c.KeySource
	case isDefault:
		return IntegrationSourceHostDefault
	default:
		return IntegrationSourceNone
	}
}

// validate holds the section to what serving needs, so a project cannot be
// left on a key it does not have: with key_source project the key must exist.
func (c ProjectSAMLIDPConfig) validate() error {
	if err := validateIntegrationSource("saml_idp.key_source", c.KeySource); err != nil {
		return err
	}
	if c.KeySource == IntegrationSourceProject && c.SigningKeyEnc == "" {
		return fmt.Errorf("%w: saml_idp.key_source %q needs the project's key, generated with %s",
			ErrInvalidArgument, IntegrationSourceProject, rpcRotateProjectSAMLKey)
	}
	return nil
}

// SAMLIDPServing is what answers one request: the identity the project
// presents and the issuer holding the key it signs with.
type SAMLIDPServing struct {
	Identity samlidp.Identity
	Issuer   samlidp.Issuer
}

// SAMLIDPResolver answers which SAML identity, signed with which key, the
// request's project serves. Projects share nothing here: each serves the
// identity derived from its own origin, only when it opted in, and signs with
// its own key unless it was assigned the host's.
type SAMLIDPResolver struct {
	cfg     *config.Config
	host    samlidp.Issuer
	vault   *ProjectSecretVault
	nowFunc func() time.Time

	mu sync.Mutex
	// issuers holds at most one parsed key per project, so the metadata
	// endpoint, which anyone can call, does not open and parse a private key
	// on every request. An entry is valid for the sealed values it was built
	// from: a rotation changes them, and the next request builds anew.
	issuers map[string]projectIssuerEntry
}

// projectIssuerEntry is a project's parsed key. The sealed values it was built
// from are summarised by sealed; withRetiring publishes the certificate the
// last rotation replaced as well, until retiringUntil.
type projectIssuerEntry struct {
	sealed        [sha256.Size]byte
	current       samlidp.Issuer
	withRetiring  samlidp.Issuer
	retiringUntil time.Time
}

// issuerAt is the issuer to serve at now: the one that also publishes the
// retiring certificate while its publication lasts.
func (e projectIssuerEntry) issuerAt(now time.Time) samlidp.Issuer {
	if e.withRetiring != nil && now.Before(e.retiringUntil) {
		return e.withRetiring
	}
	return e.current
}

// NewSAMLIDPResolver returns the resolver for a server configured by cfg whose
// own signing key is host (the no-op issuer when the server serves no SAML),
// opening projects' keys with vault.
func NewSAMLIDPResolver(cfg *config.Config, host samlidp.Issuer, vault *ProjectSecretVault) *SAMLIDPResolver {
	return &SAMLIDPResolver{cfg: cfg, host: host, vault: vault, nowFunc: time.Now, issuers: make(map[string]projectIssuerEntry)}
}

// Enabled reports whether the server serves SAML at all: its switch is on and
// it has a key of its own.
func (r *SAMLIDPResolver) Enabled() bool {
	return r.cfg.SAMLIDPEnabled && r.host != nil && r.host.Enabled()
}

// Resolve returns what serves the project the request resolved to, or
// ErrSAMLIDPDisabled, or ErrSAMLSigningKeyUnavailable. The default project,
// which the server's own switch is the opt-in of, serves whenever the switch
// is on; every other project serves only with saml_idp.enabled. The identity
// comes from the project's origin (see projectProtocolOrigin), never from the
// request's Host header, and the key from the project's key source.
func (r *SAMLIDPResolver) Resolve(ctx context.Context) (SAMLIDPServing, error) {
	if !r.Enabled() {
		return SAMLIDPServing{}, ErrSAMLIDPDisabled
	}
	scope := ProjectScopeFromContext(ctx)
	projectID := ProjectIDFromContext(ctx, r.cfg.DefaultProjectID)
	isDefault := r.cfg.IsDefaultProject(projectID)
	var section ProjectSAMLIDPConfig
	if scope != nil {
		section = scope.SAMLIDP
	}
	if !isDefault && !section.Enabled {
		return SAMLIDPServing{}, ErrSAMLIDPDisabled
	}
	origin, ok := projectProtocolOrigin(scope, projectID, r.cfg)
	if !ok {
		return SAMLIDPServing{}, ErrSAMLIDPDisabled
	}
	issuer, err := r.issuerFor(projectID, section, isDefault)
	if err != nil {
		return SAMLIDPServing{}, err
	}
	return SAMLIDPServing{Identity: samlidp.IdentityAt(origin), Issuer: issuer}, nil
}

// issuerFor returns the issuer holding the key the project's source names.
func (r *SAMLIDPResolver) issuerFor(projectID string, section ProjectSAMLIDPConfig, isDefault bool) (samlidp.Issuer, error) {
	switch section.keySource(isDefault) {
	case IntegrationSourceHostDefault:
		return r.host, nil
	case IntegrationSourceProject:
		return r.projectIssuer(projectID, section)
	default:
		return nil, ErrSAMLIDPDisabled
	}
}

// projectIssuer returns the issuer for the project's own key, parsed once and
// reused until the sealed values change (a rotation). A retiring certificate
// that cannot be read, or whose publication has ended, is left out: it never
// signs, so the project still serves with its current key.
func (r *SAMLIDPResolver) projectIssuer(projectID string, section ProjectSAMLIDPConfig) (samlidp.Issuer, error) {
	sealed := sha256.Sum256([]byte(section.SigningKeyEnc + "\x00" + section.RetiringCertificateEnc))
	now := r.nowFunc()
	r.mu.Lock()
	entry, hit := r.issuers[projectID]
	r.mu.Unlock()
	if hit && entry.sealed == sealed {
		return entry.issuerAt(now), nil
	}
	entry, err := r.buildProjectIssuer(projectID, section)
	if err != nil {
		return nil, err
	}
	entry.sealed = sealed
	r.mu.Lock()
	r.issuers[projectID] = entry
	r.mu.Unlock()
	return entry.issuerAt(now), nil
}

// buildProjectIssuer opens the project's key and certificates and parses them.
func (r *SAMLIDPResolver) buildProjectIssuer(projectID string, section ProjectSAMLIDPConfig) (projectIssuerEntry, error) {
	var entry projectIssuerEntry
	pair, err := openSAMLSigningKey(r.vault, projectID, section.SigningKeyEnc)
	if err != nil {
		return entry, fmt.Errorf("%w: %w", ErrSAMLSigningKeyUnavailable, err)
	}
	if entry.current, err = samlidp.NewRSAIssuerFromKeyPair(pair); err != nil {
		return entry, fmt.Errorf("%w: %w", ErrSAMLSigningKeyUnavailable, err)
	}
	// A retiring certificate that cannot be read or used is left out: it is
	// published for the convenience of service providers that have not
	// refreshed, and the current key serves without it.
	if cert, until, retiringErr := openSAMLRetiringCertificate(r.vault, projectID, section.RetiringCertificateEnc); retiringErr == nil {
		if withRetiring, issuerErr := samlidp.NewRSAIssuerFromKeyPair(pair, cert); issuerErr == nil {
			entry.withRetiring, entry.retiringUntil = withRetiring, until
		}
	}
	return entry, nil
}
