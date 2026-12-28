package store

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/identity"
)

// NativeTokenRedemptions remembers the tokens of a provider's kit that were used, until they run out. What is kept is
// a token's key, by which it is known again, and nothing of the token.
//
// Table: native_token_redemptions
type NativeTokenRedemptions struct{ db *DB }

// NewNativeTokenRedemptions returns the store of db.
func NewNativeTokenRedemptions(db *DB) *NativeTokenRedemptions {
	return &NativeTokenRedemptions{db: db}
}

type nativeTokenRedemption struct {
	ID          string `db:"id"`
	ProjectID   string `db:"project_id"`
	ReplayKey   string `db:"replay_key"`
	ExpiresAtMs int64  `db:"expires_at_ms"`
	CreatedAtMs int64  `db:"created_at_ms"`
}

// Take keeps a token's key until the token runs out, in the project of the context. It is false when the key is there
// already: the token was used.
//
// Of two requests with one token at the same moment the second waits for the first one's transaction. Where that is
// undone the second gets true, so a sign-in that failed uses no token up. A key whose time is over is still taken
// until the sweep comes: nobody can present such a token again.
func (n *NativeTokenRedemptions) Take(ctx context.Context, key string, expiresAtMs, nowMs int64) (bool, error) {
	if key == "" { // Every token without a key would be the same one.
		return false, errors.New("store: a token to redeem has no key")
	}
	written, err := insertNew(ctx, n.db, "native_token_redemptions", "(project_id, replay_key)", nativeTokenRedemption{
		ID:          identity.NewID(),
		ProjectID:   identity.ProjectOf(ctx).ID,
		ReplayKey:   key,
		ExpiresAtMs: expiresAtMs,
		CreatedAtMs: nowMs,
	})
	return written == 1, err
}
