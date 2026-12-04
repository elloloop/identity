package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/samlidp"
)

// A project that serves SAML signs with a key of its own, generated for it,
// stored sealed with GATEWAY_PROJECT_SECRETS_KEY like every other project
// secret, and published in that project's metadata only. A key is replaced
// by rotation: the new key signs from that moment, and the one it replaced
// stays in the metadata, signing nothing, for an overlap window, so service
// providers that have not refreshed the metadata yet keep trusting what they
// were sent before.
const (
	// DefaultSAMLKeyOverlap is how long a replaced key's certificate stays in
	// the metadata when the rotation names no window. Service providers
	// refresh metadata on the order of days.
	DefaultSAMLKeyOverlap = 14 * 24 * time.Hour
	// MaxSAMLKeyOverlap bounds a rotation's overlap: a replaced key that stays
	// published for long is a key that is still trusted for long.
	MaxSAMLKeyOverlap = 90 * 24 * time.Hour
	// samlKeyValidity is how long a generated certificate is valid. Rotation
	// is the operator's decision, so the certificate outlives any plan.
	samlKeyValidity = 10 * 365 * 24 * time.Hour
	// samlKeySubjectSuffix follows the project id in a generated certificate's
	// common name.
	samlKeySubjectSuffix = " SAML signing key"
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

// ErrSAMLKeyOverlapRunning refuses a rotation while the key the last one
// replaced is still published: a third key would push it out of the metadata
// before its overlap ended. Mapped to CodeFailedPrecondition.
var ErrSAMLKeyOverlapRunning = errors.New("the key the last rotation replaced is still published")

// SAMLKeyRotationRequest asks for a project's signing key to be replaced.
type SAMLKeyRotationRequest struct {
	// Overlap is how long the replaced key's certificate stays published; 0
	// is DefaultSAMLKeyOverlap. At most MaxSAMLKeyOverlap.
	Overlap time.Duration
	// DropPrevious takes the replaced key out of the metadata at once, for a
	// key that must stop being trusted now. It ignores Overlap, and is the
	// only way to rotate while an earlier rotation's overlap is running.
	DropPrevious bool
}

// SAMLKeyRotation is what a rotation did, naming the new certificate by its
// fingerprint so the operator can compare it with what a service provider
// imported. It never carries key material.
type SAMLKeyRotation struct {
	// CertificateSHA256 is the new certificate's SHA-256 fingerprint in hex.
	CertificateSHA256 string
	// NotAfterMs is when the new certificate expires, in epoch milliseconds.
	NotAfterMs int64
	// PreviousPublishedUntilMs is when the replaced key stops being published,
	// in epoch milliseconds; 0 when there was none, or it was dropped.
	PreviousPublishedUntilMs int64
}

// SAMLSigningKeys generates and rotates the signing keys of projects that
// serve SAML with a key of their own. It is the only writer of the two
// secrets the keys are stored in.
type SAMLSigningKeys struct {
	secrets *ProjectSecrets
	audit   *audit.Logger
	nowFunc func() time.Time
}

// NewSAMLSigningKeys returns the key writer over secrets. A nil audit logger
// records nothing.
func NewSAMLSigningKeys(secrets *ProjectSecrets, auditLog *audit.Logger) *SAMLSigningKeys {
	return &SAMLSigningKeys{secrets: secrets, audit: auditLog, nowFunc: time.Now}
}

// Rotate gives the project a new signing key and certificate, and publishes
// the key it replaced for the overlap the request names. The first rotation of
// a project makes its first key. Rotating while an earlier rotation's overlap
// is running is refused, since a third key would push the first
// out of the metadata before its overlap ended (ErrSAMLKeyOverlapRunning);
// DropPrevious is the way past it. ctx carries the actor to record. An unknown project is ErrNotFound.
func (k *SAMLSigningKeys) Rotate(ctx context.Context, projectID string, req SAMLKeyRotationRequest) (SAMLKeyRotation, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return SAMLKeyRotation{}, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	overlap, err := req.overlap()
	if err != nil {
		return SAMLKeyRotation{}, err
	}
	now := k.nowFunc()
	// Generated before the config is read: it is the slow part, and a
	// concurrent config write must not make it run again.
	pair, err := samlidp.GenerateKeyPair(projectID+samlKeySubjectSuffix, now, samlKeyValidity)
	if err != nil {
		return SAMLKeyRotation{}, err
	}
	var rotation SAMLKeyRotation
	_, err = k.secrets.write(ctx, projectID, func(current string) ([]secretChange, error) {
		changes, built, err := k.rotationChanges(projectID, current, pair, overlap, req.DropPrevious, now)
		rotation = built
		return changes, err
	})
	if err != nil {
		return SAMLKeyRotation{}, err
	}
	k.auditRotation(ctx, projectID, rotation, req.DropPrevious)
	return rotation, nil
}

// overlap is the window the request asks for, or the default, refusing one
// outside the bounds.
func (r SAMLKeyRotationRequest) overlap() (time.Duration, error) {
	switch {
	case r.Overlap < 0 || r.Overlap > MaxSAMLKeyOverlap:
		return 0, fmt.Errorf("%w: the overlap is between 0 and %s", ErrInvalidArgument, MaxSAMLKeyOverlap)
	case r.Overlap == 0:
		return DefaultSAMLKeyOverlap, nil
	default:
		return r.Overlap, nil
	}
}

// rotationChanges is the two secrets a rotation writes for the stored config
// current: the new key, and the certificate of the key it replaces, or none.
func (k *SAMLSigningKeys) rotationChanges(projectID, current string, pair samlidp.KeyPair, overlap time.Duration, dropPrevious bool, now time.Time) ([]secretChange, SAMLKeyRotation, error) {
	stored, err := parseStoredConfig(current)
	if err != nil {
		return nil, SAMLKeyRotation{}, err
	}
	vault := k.secrets.vault
	_, until, retiringErr := openSAMLRetiringCertificate(vault, projectID, stored.SAMLIDP.RetiringCertificateEnc)
	if retiringErr == nil && until.After(now) && !dropPrevious {
		return nil, SAMLKeyRotation{}, fmt.Errorf("%w until %s; wait, or rotate with drop_previous",
			ErrSAMLKeyOverlapRunning, until.UTC().Format(time.RFC3339))
	}
	notAfter, err := samlidp.CertificateNotAfter(pair.CertDER)
	if err != nil {
		return nil, SAMLKeyRotation{}, err
	}
	newKey, err := json.Marshal(samlSigningKeyPayload{KeyDER: pair.KeyDER, CertDER: pair.CertDER})
	if err != nil {
		return nil, SAMLKeyRotation{}, fmt.Errorf("saml signing key: %w", err)
	}
	rotation := SAMLKeyRotation{CertificateSHA256: samlidp.CertificateFingerprint(pair.CertDER), NotAfterMs: notAfter.UnixMilli()}
	changes := []secretChange{{def: signingKeyDef, value: string(newKey)}}

	previous, readable := readableSAMLSigningKey(vault, projectID, stored.SAMLIDP.SigningKeyEnc)
	if !readable || dropPrevious {
		// Nothing to publish: there was no readable key (a first rotation, or
		// one this server lost), or it is dropped.
		return append(changes, secretChange{def: retiringCertificateDef}), rotation, nil
	}
	publishedUntil := now.Add(overlap)
	retiring, err := json.Marshal(samlRetiringPayload{CertDER: previous.CertDER, UntilMs: publishedUntil.UnixMilli()})
	if err != nil {
		return nil, SAMLKeyRotation{}, fmt.Errorf("saml retiring certificate: %w", err)
	}
	rotation.PreviousPublishedUntilMs = publishedUntil.UnixMilli()
	return append(changes, secretChange{def: retiringCertificateDef, value: string(retiring)}), rotation, nil
}

// readableSAMLSigningKey is the project's stored key, and whether this server
// can read one. A rotation replaces a key it cannot read (none stored yet, or
// sealed under a vault key it no longer has), so unreadable is not an error
// there.
func readableSAMLSigningKey(vault *ProjectSecretVault, projectID, sealed string) (samlidp.KeyPair, bool) {
	key, err := openSAMLSigningKey(vault, projectID, sealed)
	return key, err == nil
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

func (k *SAMLSigningKeys) auditRotation(ctx context.Context, projectID string, rotation SAMLKeyRotation, dropped bool) {
	if k.audit == nil {
		return
	}
	k.audit.Log(ctx, audit.EventProjectSAMLKeyRotated, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id":                  projectID,
		"certificate_sha256":          rotation.CertificateSHA256,
		"previous_published_until_ms": rotation.PreviousPublishedUntilMs,
		"dropped_previous":            dropped,
	}))
}

// WithSAMLSigningKeys lets the operator rotate projects' SAML signing keys and
// returns the service for chaining. Without it AdminRotateProjectSAMLKey is
// ErrUnimplemented.
func (s *ControlPlaneAdminService) WithSAMLSigningKeys(keys *SAMLSigningKeys) *ControlPlaneAdminService {
	s.samlKeys = keys
	return s
}

// AdminRotateProjectSAMLKey gives the project a new SAML signing key
// (SAMLSigningKeys.Rotate). It is the operator's alone, the admin secret or a
// platform admin, never a tenant_operator credential: the key decides who the
// project's service providers trust.
func (s *ControlPlaneAdminService) AdminRotateProjectSAMLKey(ctx context.Context, call OperatorCall, req SAMLKeyRotationRequest) (SAMLKeyRotation, error) {
	ctx, err := s.operatorSecretsCall(ctx, call, operatorWrite)
	if err != nil {
		return SAMLKeyRotation{}, err
	}
	if s.samlKeys == nil {
		return SAMLKeyRotation{}, ErrUnimplemented
	}
	return s.samlKeys.Rotate(ctx, call.ProjectID, req)
}
