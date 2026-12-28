package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlSigningKeyPayload is what the signing-key secret holds: the key as
// PKCS#8 and its certificate, both DER (JSON base64).
type samlSigningKeyPayload struct {
	KeyDER  []byte `json:"k"`
	CertDER []byte `json:"c"`
}

// samlRetiringPayload is what the retiring-certificate secret holds: the
// certificate of the key a rotation replaced, and when its publication ends.
type samlRetiringPayload struct {
	CertDER []byte `json:"c"`
	UntilMs int64  `json:"u"`
}

// openSAMLSigningKey returns the key pair the project's sealed signing-key
// secret holds. It fails closed (ErrProjectSecretUnavailable) for one that is
// not set, cannot be read or was sealed for another project.
func openSAMLSigningKey(vault *ProjectSecretVault, projectID, ciphertext string) (samlidp.KeyPair, error) {
	plain, err := vault.Open(projectID, ProjectSecretSAMLSigningKey, ciphertext, nil)
	if err != nil {
		return samlidp.KeyPair{}, err
	}
	var payload samlSigningKeyPayload
	if json.Unmarshal([]byte(plain), &payload) != nil || len(payload.KeyDER) == 0 || len(payload.CertDER) == 0 {
		return samlidp.KeyPair{}, ErrProjectSecretUnavailable
	}
	return samlidp.KeyPair{KeyDER: payload.KeyDER, CertDER: payload.CertDER}, nil
}

// openSAMLRetiringCertificate returns the certificate of the key the last
// rotation replaced and when its publication ends.
func openSAMLRetiringCertificate(vault *ProjectSecretVault, projectID, ciphertext string) (certDER []byte, until time.Time, err error) {
	plain, err := vault.Open(projectID, ProjectSecretSAMLRetiringCertificate, ciphertext, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	var payload samlRetiringPayload
	if json.Unmarshal([]byte(plain), &payload) != nil || len(payload.CertDER) == 0 {
		return nil, time.Time{}, ErrProjectSecretUnavailable
	}
	return payload.CertDER, time.UnixMilli(payload.UntilMs), nil
}

// SAMLSigningKey is what a project signs its SAML answers with, and the
// certificate of the key before it, which stays published until RetiringUntilMs.
type SAMLSigningKey struct {
	Pair            samlidp.KeyPair
	RetiringCertDER []byte
	RetiringUntilMs int64
}

// SAMLSigningKeys generates and rotates the signing keys of projects that
// serve SAML with a key of their own. It is the only writer of the two
// secrets the keys are stored in.
type SAMLSigningKeys struct {
	secrets *ProjectSecrets
	// cfg says which projects are the host's own, and host is the key of the
	// host's that they and the projects on host_default sign with, or nil.
	cfg    *config.Config
	host   *samlidp.KeyPair
	logger *zap.Logger
}

// NewSAMLSigningKeys returns the key writer over secrets. A nil audit logger
// records nothing.
func NewSAMLSigningKeys(secrets *ProjectSecrets) *SAMLSigningKeys {
	return &SAMLSigningKeys{secrets: secrets, cfg: &config.Config{}, logger: zap.NewNop()}
}

// WithHostKey gives the keys the server's configuration and the host's own
// pair, nil where it has none, and returns them for chaining.
func (k *SAMLSigningKeys) WithHostKey(cfg *config.Config, host *samlidp.KeyPair, logger *zap.Logger) *SAMLSigningKeys {
	k.cfg, k.host, k.logger = cfg, host, logger
	return k
}

// Open returns the key the request's project signs with, or nil where it has
// none. The project's setting says whose it is, and no other key stands in for
// one that cannot be used.
func (k *SAMLSigningKeys) Open(ctx context.Context) (*SAMLSigningKey, error) {
	projectID := ProjectIDFromContext(ctx, k.cfg.DefaultProjectID)
	var section ProjectSAMLIDPConfig
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		section = scope.SAMLIDP
	}
	switch source := sourceForProject(k.cfg, projectID, section.KeySource, true); {
	case source == IntegrationSourceProject:
		key, err := k.sealedKey(projectID, section)
		if err != nil {
			return nil, fmt.Errorf("opening the SAML key of a project: %w", err)
		}
		return key, nil
	case source == IntegrationSourceHostDefault && k.host != nil:
		return &SAMLSigningKey{Pair: *k.host}, nil
	case section.KeySource == IntegrationSourceHostDefault:
		return nil, errors.New("opening the SAML key of a project: it is on the host's, and the host has none")
	default:
		return nil, nil //nolint:nilnil // a project without a key is an answer
	}
}

// sealedKey opens the key a project's own section holds. The certificate before
// it is left out where it cannot be read: it signs nothing, and the project goes
// on with the key it has.
func (k *SAMLSigningKeys) sealedKey(projectID string, section ProjectSAMLIDPConfig) (*SAMLSigningKey, error) {
	pair, err := openSAMLSigningKey(k.secrets.vault, projectID, section.SigningKeyEnc)
	if err != nil {
		return nil, err
	}
	key := &SAMLSigningKey{Pair: pair}
	if section.RetiringCertificateEnc == "" {
		return key, nil
	}
	cert, until, err := openSAMLRetiringCertificate(k.secrets.vault, projectID, section.RetiringCertificateEnc)
	if err != nil {
		k.logger.Warn("saml_retiring_certificate_unreadable", refusal.ProjectID(projectID), zap.Error(err))
		return key, nil
	}
	key.RetiringCertDER, key.RetiringUntilMs = cert, until.UnixMilli()
	return key, nil
}

// Replace seals and saves what next makes of the key of the request's project as
// it stands, in one change of its settings. next gets nil where there is no key
// or it cannot be opened, and runs again where another change of the settings
// came first. An error of next saves nothing and comes back as it is.
func (k *SAMLSigningKeys) Replace(ctx context.Context, next func(current *SAMLSigningKey) (SAMLSigningKey, error)) error {
	if !k.secrets.vault.HasKey() {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ServerKeyMissing, "This server has no key to encrypt secrets with.")
	}
	projectID := ProjectIDFromContext(ctx, k.cfg.DefaultProjectID)
	if projectID == "" {
		return errors.New("replacing the SAML key of a project: the request has no project")
	}
	_, err := k.secrets.write(ctx, projectID, func(configJSON string) ([]secretChange, error) {
		stored, err := parseStoredConfig(configJSON)
		if err != nil {
			return nil, err
		}
		var current *SAMLSigningKey
		if key, err := k.sealedKey(projectID, stored.SAMLIDP); err == nil {
			current = key
		}
		key, err := next(current)
		if err != nil {
			return nil, err
		}
		return samlKeyChanges(key)
	})
	return err
}

// samlKeyChanges is the two secrets key is stored in. One without a certificate
// before it clears the one that was there.
func samlKeyChanges(key SAMLSigningKey) ([]secretChange, error) {
	pair, err := json.Marshal(samlSigningKeyPayload{KeyDER: key.Pair.KeyDER, CertDER: key.Pair.CertDER})
	if err != nil {
		return nil, fmt.Errorf("saml signing key: %w", err)
	}
	changes := []secretChange{{def: signingKeyDef, value: string(pair)}, {def: retiringCertificateDef}}
	if len(key.RetiringCertDER) == 0 {
		return changes, nil
	}
	retiring, err := json.Marshal(samlRetiringPayload{CertDER: key.RetiringCertDER, UntilMs: key.RetiringUntilMs})
	if err != nil {
		return nil, fmt.Errorf("saml retiring certificate: %w", err)
	}
	changes[1].value = string(retiring)
	return changes, nil
}

// signingKeyDef and retiringCertificateDef are the declarations of the two
// secrets a key is stored in.
var (
	signingKeyDef          = mustProjectSecretDef(ProjectSecretSAMLSigningKey)
	retiringCertificateDef = mustProjectSecretDef(ProjectSecretSAMLRetiringCertificate)
)

func mustProjectSecretDef(name string) ProjectSecretDef {
	def, err := projectSecretDef(name)
	if err != nil {
		panic(err)
	}
	return def
}
