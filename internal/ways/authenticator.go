package ways

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

// secondStep is what an attempt keeps for a way that names nobody: the account whose earlier step it follows.
type secondStep struct {
	UserID string `json:"user_id"`
}

// authenticator proves that somebody has an account's authenticator, by the code it shows now. It opens nothing alone.
type authenticator struct{ s *Service }

func (authenticator) Way() string { return identity.WayAuthenticator }

// Ask has nothing to send. It says whether the account has an authenticator at all, which whoever got here may know:
// they proved the account's first step.
func (w authenticator) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	return w.s.after(ctx, a, st, w.s.hasAuthenticator)
}

// Check compares the code, and says which half minute it was for. An account's codes are taken in the order of their
// half minutes and each once, so the same code finishes no second proof, however close together two requests are.
//
// The code is not compared with the last one here, as two requests at once would both find it unused. The
// authenticator's own row decides that in Spend.
func (w authenticator) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	userID, err := accountOf(a)
	if err != nil {
		return identity.Proven{}, err
	}
	record, err := w.s.Credentials.Authenticator(ctx, userID)
	if err != nil {
		return identity.Proven{}, fmt.Errorf("reading an authenticator: %w", err)
	}
	if record == nil {
		return identity.Proven{}, refuse(refusal.CodeWrong)
	}
	secret, err := secretcrypto.Decrypt(record.SecretEncrypted, w.s.SecretKey)
	if err != nil {
		return identity.Proven{}, fmt.Errorf("opening the secret of authenticator %s: %w", record.NodeID, err)
	}
	step, ok := totp.StepOf(secret, readCode(answer.Code), time.UnixMilli(w.s.now()))
	if !ok {
		return identity.Proven{}, refuse(refusal.CodeWrong)
	}
	return identity.Proven{
		Way:      identity.WayAuthenticator,
		UserID:   userID,
		CodeStep: step,
		Spend:    w.spend(userID, record.NodeID, totp.StepStart(step).UnixMilli()),
	}, nil
}

// spend takes the code's half minute, which refuses it and every one before it from then on.
func (w authenticator) spend(userID, id string, stepStartMs int64) func(context.Context) error {
	return func(ctx context.Context) error {
		first, err := w.s.Credentials.AuthenticatorUsed(ctx, userID, id, stepStartMs)
		if err != nil {
			return fmt.Errorf("using up an authenticator's code: %w", err)
		}
		if !first {
			return refuse(refusal.CodeWrong)
		}
		return nil
	}
}

// hasAuthenticator says whether an account finished setting an authenticator up.
func (s *Service) hasAuthenticator(ctx context.Context, userID string) (bool, error) {
	record, err := s.Credentials.Authenticator(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading an authenticator: %w", err)
	}
	return record != nil, nil
}

// after is Ask for a way that only follows another one.
func (s *Service) after(ctx context.Context, a identity.ProofAttempt, st identity.Start, has func(ctx context.Context, userID string) (bool, error)) (identity.Asked, error) {
	if st.UserID == "" {
		return identity.Asked{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.SecondStepAlone,
			"This only follows another way of proving who you are.")
	}
	there, err := has(ctx, st.UserID)
	if err != nil {
		return identity.Asked{}, err
	}
	if !there {
		return identity.Asked{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.WayNotSetUp,
			"This account has not set that up.")
	}
	a.Challenge, err = keep(secondStep{UserID: st.UserID})
	if err != nil {
		return identity.Asked{}, err
	}
	return identity.Asked{Attempt: a}, nil
}

// accountOf returns the account whose further step an attempt is. Ask begins none without it.
func accountOf(a identity.ProofAttempt) (string, error) {
	step, err := kept[secondStep](a)
	if err != nil {
		return "", err
	}
	if step.UserID == "" {
		return "", errors.New("proof " + a.ID + " is a further step of no account")
	}
	return step.UserID, nil
}
