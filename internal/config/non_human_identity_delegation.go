package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultNonHumanIdentityDelegationProtocolPerIP      = 30
	DefaultNonHumanIdentityDelegationIntrospectionPerIP = 1200
	DefaultNonHumanIdentityDelegationAccessSeconds      = 300
	DefaultNonHumanIdentityDelegationConsentSeconds     = 86400
	DefaultNonHumanIdentityDelegationRefreshIdleSeconds = 3600
	NonHumanIdentityDelegationRequestLifetime           = 5 * time.Minute
	NonHumanIdentityDelegationCodeLifetime              = time.Minute
	maxNonHumanIdentityDelegationCredentialIDBytes      = 128
	maxIssuerBytes                                      = 2048
	maxNonHumanIdentityDelegationAccessSeconds          = 900
	maxNonHumanIdentityDelegationConsentDuration        = 30 * 24 * time.Hour
	maxNonHumanIdentityDelegationResources              = 64
	maxNonHumanIdentityDelegationCredentialJSONBytes    = 65536
)

type NonHumanIdentityDelegationResourceCredential struct {
	ID           string `json:"id"`
	ProjectID    string `json:"project_id"`
	Resource     string `json:"resource"`
	SecretSHA256 string `json:"secret_sha256"`
}

func (c *Config) NonHumanIdentityDelegationCredentials() ([]NonHumanIdentityDelegationResourceCredential, error) {
	if len(c.NonHumanIdentityDelegationResourceCredentialsJSON) > maxNonHumanIdentityDelegationCredentialJSONBytes {
		return nil, errors.New("config: delegated resource credentials exceed size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(c.NonHumanIdentityDelegationResourceCredentialsJSON))
	decoder.DisallowUnknownFields()
	var credentials []NonHumanIdentityDelegationResourceCredential
	if err := decoder.Decode(&credentials); err != nil {
		return nil, errors.New("config: invalid delegated resource credential JSON")
	}
	if len(credentials) == 0 || len(credentials) > maxNonHumanIdentityDelegationResources {
		return nil, errors.New("config: configure between 1 and 64 delegated resource credentials")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("config: trailing delegated resource credential data")
	}
	seen := map[string]bool{}
	for _, credential := range credentials {
		key := credential.ProjectID + "\x00" + credential.ID
		secret, err := hex.DecodeString(credential.SecretSHA256)
		resource, uriErr := url.Parse(credential.Resource)
		if credential.ID == "" || len(credential.ID) > maxNonHumanIdentityDelegationCredentialIDBytes || strings.ContainsAny(credential.ID, " :\t\n\r") || strings.ContainsFunc(credential.ID, unicode.IsControl) || credential.ProjectID == "" || len(credential.ProjectID) > maxNonHumanIdentityDelegationCredentialIDBytes || seen[key] || err != nil || len(secret) != sha256.Size || credential.SecretSHA256 != strings.ToLower(credential.SecretSHA256) || uriErr != nil || resource.Fragment != "" || (resource.Scheme != "https" && resource.Scheme != "urn") || resource.User != nil || (resource.Scheme == "https" && resource.Hostname() == "") || (resource.Scheme == "urn" && resource.Opaque == "") {
			return nil, errors.New("config: invalid or duplicate delegated resource credential")
		}
		seen[key] = true
	}
	return credentials, nil
}

func (c *Config) ValidateNonHumanIdentityDelegation() error {
	if !c.NonHumanIdentityDelegationEnabled {
		return nil
	}
	if c.NonHumanIdentityDelegationProtocolPerIP == 0 {
		c.NonHumanIdentityDelegationProtocolPerIP = DefaultNonHumanIdentityDelegationProtocolPerIP
	}
	if c.NonHumanIdentityDelegationIntrospectionPerIP == 0 {
		c.NonHumanIdentityDelegationIntrospectionPerIP = DefaultNonHumanIdentityDelegationIntrospectionPerIP
	}
	if c.NonHumanIdentityDelegationProtocolPerIP < 0 || c.NonHumanIdentityDelegationIntrospectionPerIP < 0 {
		return errors.New("config: delegated OAuth rate limits cannot be disabled: GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP and GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP must not be negative")
	}
	if err := c.validateNonHumanIdentityTokenIssuance(EnvNonHumanIdentityDelegationEnabled); err != nil {
		return err
	}
	if c.NonHumanIdentityDelegationAccessSeconds < 1 || c.NonHumanIdentityDelegationAccessSeconds > maxNonHumanIdentityDelegationAccessSeconds || c.NonHumanIdentityDelegationConsentSeconds < c.NonHumanIdentityDelegationAccessSeconds || c.NonHumanIdentityDelegationConsentSeconds > int(maxNonHumanIdentityDelegationConsentDuration.Seconds()) || c.NonHumanIdentityDelegationRefreshIdleSeconds < c.NonHumanIdentityDelegationAccessSeconds || c.NonHumanIdentityDelegationRefreshIdleSeconds > c.NonHumanIdentityDelegationConsentSeconds {
		return errors.New("config: invalid delegated access, consent or refresh lifetime")
	}
	_, err := c.NonHumanIdentityDelegationCredentials()
	return err
}

// validateNonHumanIdentityTokenIssuance is what every feature that issues a
// non-human identity a token outside a session needs, whichever setting
// (feature) turns it on: non-human identities, so that turning them off stops
// the tokens; session revocation, so that the human who authorizes the
// non-human identity does it from a session the server can still end; and an
// issuer that is an HTTPS origin.
func (c *Config) validateNonHumanIdentityTokenIssuance(feature string) error {
	if !c.NonHumanIdentitiesEnabled || c.RevocationMode != RevocationModeSession {
		return errors.New("config: " + feature + " requires " + EnvNonHumanIdentitiesEnabled + " and " + EnvRevocationMode + "=" + string(RevocationModeSession))
	}
	return c.requireHTTPSIssuerOrigin(feature)
}

// requireHTTPSIssuerOrigin refuses, for the feature that needs it, an issuer
// that is not an HTTPS origin: a relying party or resource compares the iss
// it is handed with this string exactly, and builds discovery and endpoint
// URLs on it.
func (c *Config) requireHTTPSIssuerOrigin(feature string) error {
	issuer, err := url.Parse(c.JWTIssuer)
	if err != nil || len(c.JWTIssuer) > maxIssuerBytes || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.Path != "" || issuer.RawPath != "" || issuer.Opaque != "" || issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(c.JWTIssuer, "#") {
		return errors.New("config: " + feature + " requires " + EnvJwtIssuer + " to be an HTTPS origin without path, query, fragment or trailing slash")
	}
	return nil
}
