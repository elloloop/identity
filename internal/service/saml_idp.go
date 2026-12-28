package service

import (
	"fmt"
)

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
	// host's own projects, which are on the host's key (sourceForProject).
	KeySource string `json:"key_source,omitempty"`
	// SigningKeyEnc is the project's own signing key and certificate, sealed
	// (ProjectSecretVault). Only AdminRotateProjectSAMLKey writes it, and no
	// read of the config returns it.
	SigningKeyEnc string `json:"signing_key_enc,omitempty"`
	// RetiringCertificateEnc is the certificate of the key the last rotation
	// replaced, sealed with the time its publication ends.
	RetiringCertificateEnc string `json:"retiring_certificate_enc,omitempty"`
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
