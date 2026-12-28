package account

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

// recoveryCodesEach is how many recovery codes an account is given at a time.
const recoveryCodesEach = 10

// Authenticating is what an app shows somebody who sets an authenticator up. It is shown once and kept nowhere in
// this form.
type Authenticating struct {
	Secret        string
	QRURI         string
	RecoveryCodes []string
}

// BeginAuthenticator makes the secret of a new authenticator and ten recovery codes. The authenticator that is there,
// and its codes, go on working until the new one has shown a code.
//
// The recovery codes are not kept yet. They come out of the secret again when the authenticator is finished, so one
// that never is takes nothing from the account.
func (s *Service) BeginAuthenticator(ctx context.Context) (Authenticating, error) {
	secret, err := totp.GenerateSecret()
	if err != nil {
		return Authenticating{}, fmt.Errorf("making the secret of an authenticator: %w", err)
	}
	sealed, err := secretcrypto.Encrypt(secret, []byte(s.d.SecretKey))
	if err != nil {
		return Authenticating{}, fmt.Errorf("sealing the secret of an authenticator: %w", err)
	}
	project := identity.ProjectOf(ctx)
	name := s.d.Looks.AuthenticatorName(project.Look)
	var u identity.User
	err = s.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
		if u, err = s.callersAccount(ctx); err != nil {
			return err
		}
		if u.IsNonHumanIdentity() || u.IsAnonymous {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotHuman,
				"An authenticator is for the account of a person with a name to sign in by.")
		}
		// An entry with no name in an app helps nobody.
		if name == "" {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.LookNameMissing,
				"The project has no name an authenticator app could show.")
		}
		err = s.d.Authenticators.Begin(ctx, store.TotpSecret{
			ID: identity.NewID(), ProjectID: project.ID, UserID: u.ID, SecretEncrypted: sealed, CreatedAtMs: s.now(),
		})
		if err != nil {
			return fmt.Errorf("keeping an authenticator that was begun: %w", err)
		}
		return nil
	})
	if err != nil {
		return Authenticating{}, err
	}
	observability.LoggerFor(ctx, s.d.Log).Info("authenticator_begun", zap.String("user_id", u.ID))
	label := cmp.Or(u.Email, u.Username, u.PhoneNumber, u.ID)
	return Authenticating{
		Secret:        secret,
		QRURI:         totp.GenerateQRURI(secret, label, name),
		RecoveryCodes: codesOf(secret, s.d.Pepper),
	}, nil
}

// codesOf returns the recovery codes that belong to an authenticator's secret. The same secret gives the same ten.
// Whoever has the secret in their app cannot make them, as they need the pepper, and whoever reads the tables has
// neither.
func codesOf(secret, pepper string) []string {
	codes := make([]string, recoveryCodesEach)
	for i := range codes {
		mac := hmac.New(sha256.New, []byte(pepper))
		mac.Write([]byte("recovery code\x00" + secret + "\x00" + strconv.Itoa(i)))
		codes[i] = base32.StdEncoding.EncodeToString(mac.Sum(nil))[:totp.RecoveryCodeLength]
	}
	return codes
}

// FinishAuthenticator puts the authenticator that was begun to work, once it showed a right code. That code signs
// nobody in after it. A wrong one counts nothing against the account, as whoever asks was shown the secret a moment
// ago.
func (s *Service) FinishAuthenticator(ctx context.Context, code string) error {
	if code == "" {
		return wrongAuthenticatorCode()
	}
	// A wrong code is refused after the transaction, which keeps the line about it.
	var refused error
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		refused = nil
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		begun, err := s.d.Authenticators.Of(ctx, u.ID, false)
		if err != nil {
			return fmt.Errorf("reading an authenticator that was begun: %w", err)
		}
		if begun == nil {
			return noAuthenticatorBegun()
		}
		secret, err := s.openAuthenticator(*begun)
		if err != nil {
			return err
		}
		step, ok := totp.StepOf(secret, code, time.UnixMilli(s.now()))
		if !ok {
			refused = wrongAuthenticatorCode()
			return s.auditAuthenticator(ctx, identity.AuditEvent{
				EventType: auditTotpOn, Target: u.ID, Details: json.RawMessage(`{"reason":"invalid_code"}`),
			})
		}
		return s.turnOn(ctx, u.ID, begun.ID, secret, step)
	})
	if err != nil {
		return err
	}
	return refused
}

// turnOn makes an authenticator that was begun the one of its account, with the recovery codes of its secret. step is
// the half minute of the code it showed. It runs in the caller's transaction, with the account locked.
func (s *Service) turnOn(ctx context.Context, userID, id, secret string, step int64) error {
	// Whose way it counts as is decided by what the account had before.
	v, err := s.visitor(ctx, userID)
	if err != nil {
		return err
	}
	there, err := s.d.Authenticators.Finish(ctx, userID, id, totp.StepStart(step).UnixMilli())
	if err != nil {
		return fmt.Errorf("finishing an authenticator: %w", err)
	}
	if !there {
		return noAuthenticatorBegun()
	}
	if err := s.setRecoveryCodes(ctx, userID, codesOf(secret, s.d.Pepper)); err != nil {
		return err
	}
	if err := s.d.Users.SetTwoSteps(ctx, userID, true, s.now()); err != nil {
		return fmt.Errorf("asking an account for a second step: %w", err)
	}
	holder := door.HeldBy(v.Visitor)
	for _, kind := range []string{door.HeldAuthenticator, door.HeldRecoveryCodes} {
		if err := s.mark(ctx, userID, kind, "", holder); err != nil {
			return err
		}
	}
	// The recovery codes came with the authenticator, so the message names that alone.
	if err := s.tellAuthenticator(ctx, tellWayAdded, userID, whatAuthenticator); err != nil {
		return err
	}
	return s.auditAuthenticator(ctx, identity.AuditEvent{EventType: auditTotpOn, Target: userID, Success: true})
}

// setRecoveryCodes gives an account these codes and no others. It runs in the caller's transaction, with the account
// locked.
func (s *Service) setRecoveryCodes(ctx context.Context, userID string, codes []string) error {
	digests := make([]string, len(codes))
	for i, code := range codes {
		digest, err := s.recoveryDigest(code)
		if err != nil {
			return err
		}
		if digest == "" {
			return errors.New("a recovery code with nothing in it")
		}
		digests[i] = digest
	}
	if err := s.d.RecoveryCodes.Replace(ctx, userID, digests, s.now()); err != nil {
		return fmt.Errorf("writing recovery codes: %w", err)
	}
	return nil
}

// recoveryDigest is what is kept of a recovery code. It is empty for a text with no letter of one in it.
func (s *Service) recoveryDigest(code string) (string, error) {
	if len(s.d.Pepper) < totp.MinRecoveryPepperBytes {
		return "", errors.New("the pepper of recovery codes has fewer than " + strconv.Itoa(totp.MinRecoveryPepperBytes) + " bytes")
	}
	return totp.HashRecoveryCode(code, []byte(s.d.Pepper)), nil
}

// StopAuthenticator takes the caller's authenticator and recovery codes away. A session keeps the first step it
// proved. What the second step opened shuts by itself, as the door counts no step by an authenticator that is gone.
// Asked for again, there is nothing left to do and the answer is the same.
func (s *Service) StopAuthenticator(ctx context.Context, password string) error {
	if err := s.confirm(ctx, password); err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		worked, err := s.d.Authenticators.Delete(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("deleting an authenticator: %w", err)
		}
		if err := s.d.RecoveryCodes.Replace(ctx, u.ID, nil, s.now()); err != nil {
			return fmt.Errorf("deleting recovery codes: %w", err)
		}
		if !worked {
			return nil
		}
		if err := s.d.Users.SetTwoSteps(ctx, u.ID, false, s.now()); err != nil {
			return fmt.Errorf("asking an account for one step again: %w", err)
		}
		if err := s.d.Marks.ClearGone(ctx, u.ID); err != nil {
			return fmt.Errorf("clearing the marks of an authenticator that is gone: %w", err)
		}
		if err := s.voidProofsOf(ctx, u.ID); err != nil {
			return err
		}
		if err := s.tellAuthenticator(ctx, tellWayRemoved, u.ID, whatAuthenticator); err != nil {
			return err
		}
		return s.auditAuthenticator(ctx, identity.AuditEvent{EventType: auditTotpOff, Target: u.ID, Success: true})
	})
}

// voidProofsOf ends every proof that was begun with a name of an account and not used, with the steps after it, as one of
// them may rest on what the account no longer has. One by a passkey alone stands under no name, and counts for nothing
// once that passkey is gone.
func (s *Service) voidProofsOf(ctx context.Context, userID string) error {
	rows, err := s.d.Identifiers.Of(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	names := make([]identity.Name, len(rows))
	for i, row := range rows {
		names[i] = row.Name()
	}
	if len(names) == 0 {
		return nil
	}
	if _, err := s.d.Proofs.Void(ctx, names...); err != nil {
		return fmt.Errorf("ending the open proofs of an account: %w", err)
	}
	return nil
}

// NewRecoveryCodes gives the caller ten new recovery codes, and none of the old ones works any more. Whoever has the
// account is told, as somebody was shown a way past its authenticator.
func (s *Service) NewRecoveryCodes(ctx context.Context, password string) ([]string, error) {
	if err := s.confirm(ctx, password); err != nil {
		return nil, err
	}
	codes := totp.GenerateRecoveryCodes(recoveryCodesEach)
	var userID string
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		userID = u.ID
		works, err := s.Authenticator(ctx, userID)
		if err != nil {
			return err
		}
		if works == nil {
			return identity.Refuse(connect.CodeNotFound, refusal.AuthenticatorNotOn, "The account has no authenticator.")
		}
		v, err := s.visitor(ctx, userID)
		if err != nil {
			return err
		}
		if err := s.setRecoveryCodes(ctx, userID, codes); err != nil {
			return err
		}
		if err := s.mark(ctx, userID, door.HeldRecoveryCodes, "", door.HeldBy(v.Visitor)); err != nil {
			return err
		}
		return s.tellAuthenticator(ctx, tellWayAdded, userID, whatRecoveryCodes)
	})
	if err != nil {
		return nil, err
	}
	observability.LoggerFor(ctx, s.d.Log).Info("recovery_codes_made", zap.String("user_id", userID))
	return codes, nil
}

// confirm asks for the caller's password again, and counts a wrong one. An account without a password is asked
// nothing: the gate let only a session in that proved a way of its own a short while ago. It is called outside a
// transaction, as CheckPassword is.
func (s *Service) confirm(ctx context.Context, password string) error {
	userID := identity.CallerOf(ctx).UserID
	if password == "" {
		u, err := s.User(ctx, userID)
		if err != nil {
			return err
		}
		if u != nil && u.PasswordHash != "" {
			return noPassword()
		}
		return nil
	}
	_, err := s.CheckPassword(ctx, userID, password)
	return err
}

// secondStep checks the code of an authenticator or a recovery code and uses it up. way is empty for a wrong one, and
// for one that was used before. It runs in the caller's transaction, with the account locked, so the code is used if
// and only if what it was for is done.
func (s *Service) secondStep(ctx context.Context, userID, code string) (way string, err error) {
	works, err := s.d.Authenticators.Of(ctx, userID, true)
	if err != nil {
		return "", fmt.Errorf("reading an authenticator: %w", err)
	}
	if works != nil {
		// A secret nobody can read is a fault of ours, never a wrong code.
		secret, err := s.openAuthenticator(*works)
		if err != nil {
			return "", err
		}
		if step, ok := totp.StepOf(secret, code, time.UnixMilli(s.now())); ok {
			first, err := s.AuthenticatorUsed(ctx, userID, works.ID, totp.StepStart(step).UnixMilli())
			if err != nil || !first {
				return "", err
			}
			return identity.WayAuthenticator, nil
		}
	}
	digest, err := s.recoveryDigest(code)
	if err != nil || digest == "" {
		return "", err
	}
	spent, err := s.SpendRecoveryCode(ctx, userID, digest)
	if err != nil || !spent {
		return "", err
	}
	return identity.WayRecoveryCode, nil
}

// openAuthenticator returns the secret of an authenticator as its app has it.
func (s *Service) openAuthenticator(t store.TotpSecret) (string, error) {
	secret, err := secretcrypto.Decrypt(t.SecretEncrypted, []byte(s.d.SecretKey))
	if err != nil {
		return "", fmt.Errorf("opening the secret of authenticator %s: %w", t.ID, err)
	}
	return secret, nil
}

// Authenticator returns an account's authenticator once its setup was finished, or nil.
func (s *Service) Authenticator(ctx context.Context, userID string) (*identity.TotpCredRecord, error) {
	works, err := s.d.Authenticators.Of(ctx, userID, true)
	if err != nil {
		return nil, fmt.Errorf("reading an authenticator: %w", err)
	}
	if works == nil {
		return nil, nil //nolint:nilnil // An account without one is no error.
	}
	record := authenticatorOf(*works)
	return &record, nil
}

// authenticatorOf is an authenticator as other parts read it.
func authenticatorOf(t store.TotpSecret) identity.TotpCredRecord {
	return identity.TotpCredRecord{
		NodeID: t.ID, UserID: t.UserID, SecretEncrypted: t.SecretEncrypted, Verified: t.Verified,
		CreatedAt: t.CreatedAtMs, LastUsedAt: t.LastUsedAtMs,
	}
}

// AuthenticatorUsed writes for which half minute an authenticator's code was taken, by when that began. It is false
// when a code of that half minute or a later one was taken before, or when the authenticator is no longer there.
func (s *Service) AuthenticatorUsed(ctx context.Context, userID, id string, stepStartMs int64) (bool, error) {
	first, err := s.d.Authenticators.Used(ctx, userID, id, stepStartMs)
	if err != nil {
		return false, fmt.Errorf("writing that an authenticator's code was used: %w", err)
	}
	return first, nil
}

// SpendRecoveryCode marks the account's recovery code with this digest as used. It is false when the account has none
// that is unused.
func (s *Service) SpendRecoveryCode(ctx context.Context, userID, digest string) (bool, error) {
	spent, err := s.d.RecoveryCodes.Spend(ctx, userID, digest, s.now())
	if err != nil {
		return false, fmt.Errorf("writing that a recovery code was used: %w", err)
	}
	if !spent {
		return false, nil
	}
	left, err := s.d.RecoveryCodes.Left(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("counting the recovery codes of an account: %w", err)
	}
	// The code is used only once the transaction it is part of is kept.
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("recovery_code_used", zap.String("user_id", userID), zap.Int("left", left))
	})
	return true, nil
}

// tellAuthenticator tells the holder of an account what was added to the ways of it, or taken off.
func (s *Service) tellAuthenticator(ctx context.Context, kind, userID, what string) error {
	err := s.d.Teller.Tell(ctx, kind, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Fields: map[string]string{"what": what},
	})
	if err != nil {
		return fmt.Errorf("telling the holder of an account of its authenticator: %w", err)
	}
	return nil
}

// auditAuthenticator writes a line about an authenticator to the audit list.
func (s *Service) auditAuthenticator(ctx context.Context, line identity.AuditEvent) error {
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of an authenticator: %w", err)
	}
	return nil
}

func wrongAuthenticatorCode() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid,
		"The code is not one the authenticator shows now.")
}

func noAuthenticatorBegun() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AuthenticatorNotBegun, "No authenticator was begun.")
}
