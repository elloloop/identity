package ways

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/totp"
)

// recoveryCode proves an account's second step by one of the codes it was given to write down. Each works once.
type recoveryCode struct{ s *Service }

func (recoveryCode) Way() string { return identity.WayRecoveryCode }

// Ask has nothing to send. The codes stand in for the authenticator and go when it goes, so it is what is looked for.
// How many codes are left is not said here.
func (w recoveryCode) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	return w.s.after(ctx, a, st, w.s.hasAuthenticator)
}

// Check only prepares the code. Whether the account has it is found out where it is used up, by one statement in the
// transaction that finishes the proof. So there is nothing between looking and taking, and a code whose use cannot be
// written down signs nobody in.
func (w recoveryCode) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	userID, err := accountOf(a)
	if err != nil {
		return identity.Proven{}, err
	}
	hash := totp.HashRecoveryCode(answer.Code, w.s.Pepper)
	if hash == "" {
		return identity.Proven{}, refuse(refusal.CodeWrong)
	}
	return identity.Proven{Way: identity.WayRecoveryCode, UserID: userID, Spend: w.spend(userID, hash)}, nil
}

// spend uses the code up. One that was used, one of another account and one that never was are refused alike.
func (w recoveryCode) spend(userID, hash string) func(context.Context) error {
	return func(ctx context.Context) error {
		had, err := w.s.Credentials.SpendRecoveryCode(ctx, userID, hash)
		if err != nil {
			return fmt.Errorf("using up a recovery code: %w", err)
		}
		if !had {
			return refuse(refusal.CodeWrong)
		}
		return nil
	}
}
