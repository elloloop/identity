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
	DefaultNonHumanIdentityOAuthProtocolPerIP      = 30
	DefaultNonHumanIdentityMachineChallengePerIP   = 60
	DefaultNonHumanIdentityOAuthIntrospectionPerIP = 1200
	DefaultNonHumanIdentityOAuthAccessSeconds      = 300
	DefaultNonHumanIdentityOAuthConsentSeconds     = 86400
	DefaultNonHumanIdentityOAuthRefreshIdleSeconds = 3600
	NonHumanIdentityMachineRequestMaxBytes         = 64 << 10
	NonHumanIdentityOAuthRequestLifetime           = 5 * time.Minute
	NonHumanIdentityOAuthCodeLifetime              = time.Minute
	NonHumanIdentityOAuthRecentSignIn              = 5 * time.Minute
	maxNonHumanIdentityOAuthCredentialIDBytes      = 128
	maxNonHumanIdentityOAuthIssuerBytes            = 2048
	maxNonHumanIdentityOAuthAccessSeconds          = 900
	maxNonHumanIdentityOAuthConsentDuration        = 30 * 24 * time.Hour
	maxNonHumanIdentityOAuthResources              = 64
	maxNonHumanIdentityOAuthCredentialJSONBytes    = 65536
)

type NonHumanIdentityOAuthResourceCredential struct {
	ID           string `json:"id"`
	ProjectID    string `json:"project_id"`
	Resource     string `json:"resource"`
	SecretSHA256 string `json:"secret_sha256"`
}

func (c *Config) NonHumanIdentityOAuthCredentials() ([]NonHumanIdentityOAuthResourceCredential, error) {
	if len(c.NonHumanIdentityOAuthResourceCredentialsJSON) > maxNonHumanIdentityOAuthCredentialJSONBytes {
		return nil, errors.New("config: delegated resource credentials exceed size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(c.NonHumanIdentityOAuthResourceCredentialsJSON))
	decoder.DisallowUnknownFields()
	var credentials []NonHumanIdentityOAuthResourceCredential
	if err := decoder.Decode(&credentials); err != nil {
		return nil, errors.New("config: invalid delegated resource credential JSON")
	}
	if len(credentials) == 0 || len(credentials) > maxNonHumanIdentityOAuthResources {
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
		if credential.ID == "" || len(credential.ID) > maxNonHumanIdentityOAuthCredentialIDBytes || strings.ContainsAny(credential.ID, " :\t\n\r") || strings.ContainsFunc(credential.ID, unicode.IsControl) || credential.ProjectID == "" || len(credential.ProjectID) > maxNonHumanIdentityOAuthCredentialIDBytes || seen[key] || err != nil || len(secret) != sha256.Size || credential.SecretSHA256 != strings.ToLower(credential.SecretSHA256) || uriErr != nil || resource.Fragment != "" || (resource.Scheme != "https" && resource.Scheme != "urn") || resource.User != nil || (resource.Scheme == "https" && resource.Hostname() == "") || (resource.Scheme == "urn" && resource.Opaque == "") {
			return nil, errors.New("config: invalid or duplicate delegated resource credential")
		}
		seen[key] = true
	}
	return credentials, nil
}

func (c *Config) ValidateNonHumanIdentityOAuth() error {
	if !c.NonHumanIdentityOAuthEnabled {
		if c.NonHumanIdentityMachineEnabled {
			return errors.New("config: durable machine access requires GATEWAY_NON_HUMAN_IDENTITY_OAUTH_ENABLED")
		}
		return nil
	}
	if c.NonHumanIdentityOAuthProtocolPerIP == 0 {
		c.NonHumanIdentityOAuthProtocolPerIP = DefaultNonHumanIdentityOAuthProtocolPerIP
	}
	if c.NonHumanIdentityOAuthIntrospectionPerIP == 0 {
		c.NonHumanIdentityOAuthIntrospectionPerIP = DefaultNonHumanIdentityOAuthIntrospectionPerIP
	}
	if c.NonHumanIdentityMachineChallengePerIP == 0 {
		c.NonHumanIdentityMachineChallengePerIP = DefaultNonHumanIdentityMachineChallengePerIP
	}
	if c.NonHumanIdentityOAuthProtocolPerIP < 0 || c.NonHumanIdentityOAuthIntrospectionPerIP < 0 || c.NonHumanIdentityMachineChallengePerIP < 0 {
		return errors.New("config: delegated OAuth rate limits cannot be disabled: GATEWAY_NON_HUMAN_IDENTITY_OAUTH_PROTOCOL_PER_IP, GATEWAY_NON_HUMAN_IDENTITY_OAUTH_INTROSPECTION_PER_IP and GATEWAY_NON_HUMAN_IDENTITY_MACHINE_CHALLENGE_PER_IP must not be negative")
	}
	if err := c.validateNonHumanIdentityTokenIssuance(EnvNonHumanIdentityOauthEnabled); err != nil {
		return err
	}
	if c.NonHumanIdentityOAuthAccessSeconds < 1 || c.NonHumanIdentityOAuthAccessSeconds > maxNonHumanIdentityOAuthAccessSeconds || c.NonHumanIdentityOAuthConsentSeconds < c.NonHumanIdentityOAuthAccessSeconds || c.NonHumanIdentityOAuthConsentSeconds > int(maxNonHumanIdentityOAuthConsentDuration.Seconds()) || c.NonHumanIdentityOAuthRefreshIdleSeconds < c.NonHumanIdentityOAuthAccessSeconds || c.NonHumanIdentityOAuthRefreshIdleSeconds > c.NonHumanIdentityOAuthConsentSeconds {
		return errors.New("config: invalid delegated access, consent or refresh lifetime")
	}
	_, err := c.NonHumanIdentityOAuthCredentials()
	return err
}

// validateNonHumanIdentityTokenIssuance is what every feature that issues a
// non-human identity a token outside a session needs, whichever setting
// (feature) turns it on: non-human identities, so that turning them off stops
// the tokens; session revocation, so that the person who authorizes the
// non-human identity does it from a session the server can still end; and an
// issuer that is an HTTPS origin.
func (c *Config) validateNonHumanIdentityTokenIssuance(feature string) error {
	if !c.NonHumanIdentitiesEnabled || c.RevocationMode != RevocationModeSession {
		return errors.New("config: " + feature + " requires " + EnvNonHumanIdentitiesEnabled + " and " + EnvRevocationMode + "=" + string(RevocationModeSession))
	}
	issuer, err := url.Parse(c.JWTIssuer)
	if err != nil || len(c.JWTIssuer) > maxNonHumanIdentityOAuthIssuerBytes || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.Path != "" || issuer.RawPath != "" || issuer.Opaque != "" || issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(c.JWTIssuer, "#") {
		return errors.New("config: " + feature + " requires " + EnvJwtIssuer + " to be an HTTPS origin without path, query, fragment or trailing slash")
	}
	return nil
}
