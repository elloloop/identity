package nonhuman

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// Rotate adds an identity's next key on the word of one it holds: an assertion for rotation, signed by the old key,
// which carries the new one. The old key works a while longer, so a program with two copies loses neither. The new key
// has the old one's first adder and first day: a rotated key is no younger, and stops with the same person.
//
// Its open sessions stay, as either key renews them.
func (s *Service) Rotate(ctx context.Context, assertion string) (next, previous identity.NonHumanKey, err error) {
	what := attempt{
		typ:   jwt.NonHumanIdentityRotationType,
		step:  audit.EventNonHumanIdentityKeyRotated,
		alone: true,
		tenant: func(_ context.Context, _ *jwt.NonHumanIdentityAssertion, who store.NonHumanAccount) (string, error) {
			return who.OwnerTenantID, nil
		},
	}
	err = s.signed(ctx, assertion, what, func(ctx context.Context, a accepted) (reason refusal.Reason, err error) {
		next, previous, reason, err = s.replace(ctx, a)
		return reason, err
	})
	if err != nil {
		return identity.NonHumanKey{}, identity.NonHumanKey{}, err
	}
	return next, previous, nil
}

// replace adds the next key of an identity and brings forward the end of the one that signed for it, in the transaction
// of a rotation, or returns why not. The identity and its key are locked for change.
//
// Whoever answers for the identity is told of every one: a rotation nobody expected is a stolen key.
func (s *Service) replace(ctx context.Context, a accepted) (next, previous identity.NonHumanKey, reason refusal.Reason, err error) {
	none := identity.NonHumanKey{}
	if reason := mayRotate(a.policy, a.who.LastRotatedAtMs, a.atMs); reason != "" {
		return none, none, reason, nil
	}
	// A key that opens nothing in its company makes no other there.
	if reason := shutOut(a, identity.CallerOf(ctx).Network); reason != "" {
		return none, none, reason, nil
	}
	next, reason = nextKey(a)
	if reason != "" {
		return none, none, reason, nil
	}
	next, err = s.place(ctx, next)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return none, none, refused.Reason, nil
	}
	if err != nil {
		return none, none, "", err
	}
	projectID := identity.ProjectOf(ctx).ID
	previous = a.key
	previous.LastUsedAtMs = max(previous.LastUsedAtMs, a.atMs)
	previous.ExpiresAtMs, err = s.d.Keys.Shorten(ctx, projectID, a.who.ID, a.key.ID, a.atMs+a.policy.RotationOverlapMs)
	if err != nil {
		return none, none, "", fmt.Errorf("bringing forward the end of a rotated key: %w", err)
	}
	if err := s.d.Accounts.Active(ctx, projectID, a.who.ID, a.atMs, true); err != nil {
		return none, none, "", fmt.Errorf("writing when a non-human identity rotated its key: %w", err)
	}
	details := map[string]any{
		"key_id": next.ID, "fingerprint": Fingerprint(next.PublicKey),
		"previous_key_id": previous.ID, "previous_expires_at_ms": previous.ExpiresAtMs,
	}
	if err := s.did(ctx, audit.EventNonHumanIdentityKeyRotated, a, details); err != nil {
		return none, none, "", err
	}
	if err := s.told(ctx, a.who, next); err != nil {
		return none, none, "", err
	}
	return next, previous, "", nil
}

// nextKey is the key a rotation asks for, or why it cannot be. It lasts as long as an added one may, and a company's
// own never past the day the key it comes from gets too old: from then on it would open nothing.
func nextKey(a accepted) (identity.NonHumanKey, refusal.Reason) {
	asked, algorithm := a.claims.NewKey, ""
	for word, signs := range keyAlgorithms {
		if signs == asked.Algorithm {
			algorithm = word
		}
	}
	name, err := readKey(asked.Name, algorithm, asked.PublicKey)
	if err != nil {
		return identity.NonHumanKey{}, refusal.NewKeyInvalid
	}
	companysOwn := a.who.OwnerTenantID != ""
	endsMs := a.atMs + longestKey(a.policy, a.entrance.project, a.entrance.rule, companysOwn)
	if companysOwn {
		if oldestMs := door.OldestKeyMs(a.entrance.project, a.entrance.rule, true); oldestMs > 0 {
			endsMs = min(endsMs, a.key.FirstAddedAtMs+oldestMs)
		}
	}
	if endsMs <= a.atMs {
		return identity.NonHumanKey{}, refusal.NonHumanKeyOld
	}
	return identity.NonHumanKey{
		IdentityID:     a.who.ID,
		Name:           name,
		Algorithm:      algorithm,
		PublicKey:      asked.PublicKey,
		CreatedBy:      a.who.ID,
		FirstAddedBy:   a.key.FirstAddedBy,
		FirstAddedAtMs: a.key.FirstAddedAtMs,
		CreatedAtMs:    a.atMs,
		ExpiresAtMs:    endsMs,
	}, ""
}

// mayRotate says why an identity may not give itself another key now, or "". One that never did has a
// lastRotatedAtMs of 0.
func mayRotate(p Policy, lastRotatedAtMs, nowMs int64) refusal.Reason {
	if !p.SelfRotation {
		return refusal.SelfRotationOff
	}
	if lastRotatedAtMs != 0 && nowMs < lastRotatedAtMs+rotateEveryMs {
		return refusal.RotatedRecently
	}
	return ""
}
