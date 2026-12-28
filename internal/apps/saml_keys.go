package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/samlidp"
)

// How long the certificate before a new one stays published, and how long a certificate is made for. An app takes a
// certificate by hand, so its time is long and it is changed on purpose, not by the clock.
const (
	defaultOverlapSeconds = 14 * 24 * 60 * 60
	maxOverlapSeconds     = 90 * 24 * 60 * 60
	certificateYears      = 10
)

// KeyChange is what a project's operator asks of its SAML key.
type KeyChange struct {
	// TenantID names the company whose apps get the new key. Empty: the apps of the project itself.
	TenantID string
	// OverlapSeconds is how long the certificate before stays published. 0 is defaultOverlapSeconds.
	OverlapSeconds int64
	// DropPrevious stops publishing the certificate before at once, for a key that got out.
	DropPrevious bool
}

// KeyChanged is the certificate that signs from now on.
type KeyChanged struct {
	CertificateSHA256        string
	NotAfterMs               int64
	PreviousPublishedUntilMs int64
}

// RotateSAMLKey gives the SAML apps of a company, or the project's own where none is named, a new key, and keeps the
// certificate before it published for a while.
//
// A company's key is saved together with the lines of the audit list, or not at all. The project's is saved before its
// line is written: where that line fails the caller gets an error, and sees in the metadata that the key is new.
func (s *Service) RotateSAMLKey(ctx context.Context, projectID string, want KeyChange) (KeyChanged, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return KeyChanged{}, err
	}
	if want.OverlapSeconds < 0 || want.OverlapSeconds > maxOverlapSeconds {
		return KeyChanged{}, identity.Refuse(connect.CodeInvalidArgument, refusal.SAMLKeyTimeInvalid,
			"overlap_seconds: from 0 to "+strconv.Itoa(maxOverlapSeconds))
	}
	if want.OverlapSeconds == 0 {
		want.OverlapSeconds = defaultOverlapSeconds
	}
	if want.TenantID != "" && !s.d.Seals.HasKey() {
		return KeyChanged{}, errNothingToSealBy()
	}

	now := s.now()
	// It takes long, so it is made before anything is held.
	pair, notAfter, err := makeSAMLPair(ctx, now)
	if err != nil {
		return KeyChanged{}, err
	}
	changed := KeyChanged{CertificateSHA256: samlidp.CertificateFingerprint(pair.CertDER), NotAfterMs: notAfter.UnixMilli()}
	if want.TenantID != "" {
		return s.rotateTenantKey(ctx, want, pair, changed, now)
	}
	var saved SAMLKey
	err = s.d.SAMLKeys.Replace(ctx, func(current *SAMLKey) (SAMLKey, error) {
		next, err := nextKey(current, pair, want, now)
		saved = next
		return next, err
	})
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return KeyChanged{}, err
	}
	if err != nil {
		return KeyChanged{}, fmt.Errorf("saving the SAML key of a project: %w", err)
	}

	changed.PreviousPublishedUntilMs = saved.RetiringUntilMs
	if err := s.noteKeyChanged(ctx, "", changed, want.DropPrevious); err != nil {
		return KeyChanged{}, err
	}
	return changed, nil
}

// makeSAMLPair makes a key and its certificate, which is in the project's name, and says until when that is good.
func makeSAMLPair(ctx context.Context, nowMs int64) (samlidp.KeyPair, time.Time, error) {
	from := time.UnixMilli(nowMs)
	pair, err := samlidp.GenerateKeyPair(identity.ProjectOf(ctx).Look.Name+" SAML signing key", from,
		from.AddDate(certificateYears, 0, 0).Sub(from))
	if err != nil {
		return samlidp.KeyPair{}, time.Time{}, fmt.Errorf("making a SAML key: %w", err)
	}
	notAfter, err := samlidp.CertificateNotAfter(pair.CertDER)
	if err != nil {
		return samlidp.KeyPair{}, time.Time{}, fmt.Errorf("reading the certificate of a new SAML key: %w", err)
	}
	return pair, notAfter, nil
}

// nextKey returns the key to save after the current one, or why it is too early: a third certificate would push out one
// that apps may still rely on.
func nextKey(current *SAMLKey, pair samlidp.KeyPair, want KeyChange, nowMs int64) (SAMLKey, error) {
	next := SAMLKey{Pair: pair}
	if current == nil || want.DropPrevious {
		return next, nil
	}
	if current.RetiringUntilMs > nowMs {
		return SAMLKey{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps,
			"the certificate before is still published")
	}
	next.RetiringCertDER = current.Pair.CertDER
	next.RetiringUntilMs = nowMs + want.OverlapSeconds*1000
	return next, nil
}

// noteKeyChanged writes to the project's audit list that the apps of a company, or its own with an empty tenantID, are
// signed with a new key from now on. A certificate is public, and nothing here is of the key.
func (s *Service) noteKeyChanged(ctx context.Context, tenantID string, changed KeyChanged, dropped bool) error {
	details, err := json.Marshal(map[string]any{
		"certificate_sha256":          changed.CertificateSHA256,
		"previous_published_until_ms": changed.PreviousPublishedUntilMs,
		"dropped_previous":            dropped,
	})
	if err != nil {
		return fmt.Errorf("writing what a new SAML key is: %w", err)
	}
	projectID := identity.ProjectOf(ctx).ID
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "project_saml_key_rotated", TenantID: tenantID, Target: projectID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing to the audit list that there is a new SAML key: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("saml_key_changed", refusal.ProjectID(projectID),
			refusal.TenantID(tenantID), zap.Int64("previous_published_until_ms", changed.PreviousPublishedUntilMs),
			zap.Bool("dropped_previous", dropped))
	})
	return nil
}
