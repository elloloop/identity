package account

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// RemovePasskeys takes every passkey of an account away, as after a device was lost, and says how many there were. What
// they alone had proved is proved no more, so a session they opened alone is over, and so is every proof the account
// had begun. It takes the last way in as well: whoever calls it gives the account another.
//
// It runs in the caller's transaction, with the account locked, and whether they may is for the caller. The holder is
// told once, however many passkeys there were.
func (s *Service) RemovePasskeys(ctx context.Context, userID string) (int, error) {
	have, err := s.PasskeysOf(ctx, userID)
	if err != nil {
		return 0, err
	}
	if len(have) == 0 {
		return 0, s.voidProofsOf(ctx, userID)
	}
	gone, err := s.d.Passkeys.Delete(ctx, userID)
	if err != nil {
		return 0, fmt.Errorf("deleting the passkeys of an account: %w", err)
	}
	if err := s.d.Marks.ClearGone(ctx, userID); err != nil {
		return 0, fmt.Errorf("clearing the marks of passkeys that are gone: %w", err)
	}
	if err := s.voidProofsOf(ctx, userID); err != nil {
		return 0, err
	}
	_, err = s.d.Ending.Unproved(ctx, identity.ProjectOf(ctx).ID, gone,
		identity.End{Why: whyWaysChanged, By: identity.CallerOf(ctx).By()})
	if err != nil {
		return 0, fmt.Errorf("ending the sessions of passkeys: %w", err)
	}
	if err := s.tellPasskey(ctx, tellWayRemoved, have[0]); err != nil {
		return 0, err
	}
	for _, credentialID := range gone {
		if err := s.auditPasskey(ctx, auditPasskeyRemoved, userID, credentialID); err != nil {
			return 0, err
		}
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("passkeys_removed", zap.String("user_id", userID), zap.Int("passkeys", len(gone)))
	})
	return len(gone), nil
}
