package apps

// Each company's SAML apps are signed with a key of the company's own. Many products check the certificate and not the
// issuer: with one key for all, an admin of one company could register an app under the entity id and address that
// another company's copy of such a product has, and that copy would let their people in.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

// tenantKeyBinding names what a sealed key is and whose, so that it opens as nothing else and for no other company.
func tenantKeyBinding(tenantID string) string { return "tenant_saml_key:" + tenantID }

// errNothingToSealBy refuses to make a key on a host that could not keep it.
func errNothingToSealBy() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ServerKeyMissing,
		"This server has no key to encrypt secrets with.")
}

// makeTenantKey makes the key of a company that has none. Making one takes long, so it is called in no transaction. Of
// two calls at once one writes its key, and a key that no app uses in the end harms nobody.
func (s *Service) makeTenantKey(ctx context.Context, tenantID string) error {
	there, err := s.d.TenantKeys.Of(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("reading the SAML key of a company: %w", err)
	}
	if there != nil {
		return nil
	}
	shown, err := s.d.Looks.Shown(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("reading a company that is to have a SAML key: %w", err)
	}
	if _, is := shown[tenantID]; !is {
		return nil // Whoever adds the app refuses it, in the words for a company that is not there.
	}
	if !s.d.Seals.HasKey() {
		return errNothingToSealBy()
	}
	now := s.now()
	pair, _, err := makeSAMLPair(ctx, now)
	if err != nil {
		return err
	}
	row, err := s.tenantKeyRow(ctx, tenantID, pair, now)
	if err != nil {
		return err
	}
	if _, err := s.d.TenantKeys.Add(ctx, row); err != nil {
		return fmt.Errorf("writing the SAML key of a company: %w", err)
	}
	return nil
}

// tenantKeyRow is the row of a company's new key, with its private half sealed.
func (s *Service) tenantKeyRow(
	ctx context.Context, tenantID string, pair samlidp.KeyPair, nowMs int64,
) (identity.TenantSAMLKey, error) {
	projectID := identity.ProjectOf(ctx).ID
	sealed, err := s.d.Seals.SealRecordSecret(projectID, tenantKeyBinding(tenantID),
		base64.StdEncoding.EncodeToString(pair.KeyDER), time.UnixMilli(nowMs))
	if err != nil {
		return identity.TenantSAMLKey{}, fmt.Errorf("sealing the SAML key of a company: %w", err)
	}
	return identity.TenantSAMLKey{
		ProjectID: projectID, TenantID: tenantID, SealedKey: sealed, Certificate: pair.CertDER,
		MadeAtMs: nowMs, MadeBy: identity.CallerOf(ctx).By(),
	}, nil
}

// openTenantKey returns the key a company's apps are signed with, or nil where it has none. One that cannot be opened is
// an error, and no other key is given in its place.
func (s *Service) openTenantKey(ctx context.Context, tenantID string) (*SAMLKey, error) {
	row, err := s.d.TenantKeys.Of(ctx, tenantID)
	if err != nil || row == nil {
		return nil, err
	}
	sealed, err := s.d.Seals.OpenRecordSecret(identity.ProjectOf(ctx).ID, tenantKeyBinding(tenantID), row.SealedKey)
	if err != nil {
		return nil, fmt.Errorf("opening the SAML key of a company: %w", err)
	}
	keyDER, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, errors.New("opening the SAML key of a company: what was sealed is no key")
	}
	return &SAMLKey{
		Pair:            samlidp.KeyPair{KeyDER: keyDER, CertDER: row.Certificate},
		RetiringCertDER: row.RetiringCertificate, RetiringUntilMs: row.RetiringUntilMs,
	}, nil
}

// rotateTenantKey writes pair over the key of a company, and tells the audit list in the same transaction: the
// project's, and the company's own, as whoever looks after its apps gives them the new certificate.
func (s *Service) rotateTenantKey(
	ctx context.Context, want KeyChange, pair samlidp.KeyPair, changed KeyChanged, nowMs int64,
) (KeyChanged, error) {
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		current, err := s.d.TenantKeys.Lock(ctx, want.TenantID)
		if err != nil {
			return fmt.Errorf("locking the SAML key of a company: %w", err)
		}
		if current == nil {
			return identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "no such company has a SAML key")
		}
		// The certificate before is read in the clear, so a key that cannot be opened is replaced like any other.
		next, err := nextKey(&SAMLKey{
			Pair: samlidp.KeyPair{CertDER: current.Certificate}, RetiringUntilMs: current.RetiringUntilMs,
		}, pair, want, nowMs)
		if err != nil {
			return err
		}
		row, err := s.tenantKeyRow(ctx, want.TenantID, next.Pair, nowMs)
		if err != nil {
			return err
		}
		row.RetiringCertificate, row.RetiringUntilMs = next.RetiringCertDER, next.RetiringUntilMs
		written, err := s.d.TenantKeys.Replace(ctx, row)
		if err != nil {
			return fmt.Errorf("saving the SAML key of a company: %w", err)
		}
		if !written {
			return errors.New("saving the SAML key of a company: the row that was locked is gone")
		}
		changed.PreviousPublishedUntilMs = next.RetiringUntilMs
		if err := s.noteKeyChanged(ctx, want.TenantID, changed, want.DropPrevious); err != nil {
			return err
		}
		return s.noteTenantKeyChanged(ctx, want.TenantID, changed)
	})
	if err != nil {
		return KeyChanged{}, err
	}
	return changed, nil
}

// noteTenantKeyChanged writes the line that tells a company's owners and admins that its apps are signed with a new
// key.
func (s *Service) noteTenantKeyChanged(ctx context.Context, tenantID string, changed KeyChanged) error {
	details, err := json.Marshal(map[string]any{
		"what":                        "app_key_changed",
		"certificate_sha256":          changed.CertificateSHA256,
		"previous_published_until_ms": changed.PreviousPublishedUntilMs,
	})
	if err != nil {
		return fmt.Errorf("writing what a company's new SAML key is: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "staff_change", TenantID: tenantID, Target: tenantID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing that the staff renewed a company's SAML key: %w", err)
	}
	return nil
}
