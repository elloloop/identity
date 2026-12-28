package account

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/passwords"
)

// Fit refuses a password that is too short or too weak for whoever will hold a name. An empty name is held to the
// project's own rule alone.
func (s *Service) Fit(ctx context.Context, password string, n identity.Name) error {
	if password == "" {
		return noPassword()
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	least := policy.PasswordMinLength
	if n.Domain != "" {
		company, err := s.d.Rules.Controller(ctx, n.Domain)
		if err != nil {
			return fmt.Errorf("reading what a company asks of a password: %w", err)
		}
		if company != nil {
			least = max(least, int(company.Rule.PasswordMinLength))
		}
	}
	issues := passwords.ValidateStrengthWithPolicy(password, passwords.StrengthPolicy{MinLength: least})
	if saysName(password, n) {
		issues = append(issues, "Password must not be the name it is for")
	}
	if len(issues) > 0 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, strings.Join(issues, ". ")+".")
	}
	return nil
}

// saysName says whether a password is a name itself, or the part of it before the "@", in any case.
func saysName(password string, n identity.Name) bool {
	for _, name := range []string{n.Value, n.Address} {
		local, _, _ := strings.Cut(name, "@")
		if strings.EqualFold(password, name) || strings.EqualFold(password, local) {
			return true
		}
	}
	return false
}

// policyNow reads what the project of the context and the server say about accounts.
func (s *Service) policyNow(ctx context.Context) (Policy, error) {
	policy, err := s.d.Policies(ctx)
	if err != nil {
		return Policy{}, fmt.Errorf("reading what the project says about accounts: %w", err)
	}
	return policy, nil
}

// Hash returns what is kept of a password. It is slow on purpose, so it never runs inside a transaction.
func (s *Service) Hash(ctx context.Context, password string) (string, error) {
	if store.Inside(ctx) {
		return "", errSlowInside
	}
	hash, err := passwords.Hash(password)
	if err != nil {
		return "", fmt.Errorf("hashing a password: %w", err)
	}
	return hash, nil
}

// errSlowInside is the fault of whoever hashes or compares a password while a transaction waits for it.
var errSlowInside = errors.New("a password is hashed and compared outside a transaction")

// MinLength returns the shortest password the project of the context takes.
func (s *Service) MinLength(ctx context.Context) (int32, error) {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return 0, err
	}
	least := max(policy.PasswordMinLength, passwords.MinPasswordLength)
	return int32(least), nil //nolint:gosec // G115: a length of the settings, which a password of 72 bytes has to reach.
}

// SetPassword gives an account the password that whoever cares for it chose, or with an empty hash takes it away. It is
// no company's from then on, also where the one before it was: a child keeps it when it leaves that company. What was
// proved with the one before and not used yet is worth nothing. The caller has the account locked, and its sessions, the
// audit line and the message are the caller's.
func (s *Service) SetPassword(ctx context.Context, userID, hash string) error {
	if err := s.setPassword(ctx, userID, hash); err != nil {
		return err
	}
	if err := s.voidProofsOf(ctx, userID); err != nil {
		return err
	}
	return s.mark(ctx, userID, door.HeldPassword, "", "")
}

// setPassword gives an account a password hash, lifts a lock and a demand to change the password, and ends the links
// that were mailed to set one. Whose way the password counts as stays what it was, and is the caller's to change.
func (s *Service) setPassword(ctx context.Context, userID, hash string) error {
	now := s.now()
	if err := s.d.Users.SetPassword(ctx, userID, hash, false, now); err != nil {
		return fmt.Errorf("keeping the password of an account: %w", err)
	}
	// A link mailed before would set another password after this one.
	if err := s.d.Resets.Void(ctx, userID, nil, now); err != nil {
		return fmt.Errorf("ending the links that set the password of an account: %w", err)
	}
	return nil
}

// Keep makes hash the password of an account that has none, in the transaction of the caller, who made the account a
// moment ago.
func (s *Service) Keep(ctx context.Context, userID, hash string) error {
	locked, err := s.Lock(ctx, userID)
	if err != nil {
		return err
	}
	if len(locked) != 1 {
		return errors.New("keeping a first password: there is no such account")
	}
	if locked[0].PasswordHash != "" {
		return errors.New("keeping a first password: the account has one")
	}
	return s.setOwn(ctx, locked[0], hash)
}

// setOwn gives an account the password its holder chose, and does what goes with a way that was added or changed. The
// caller has the account locked.
//
// While only one company's ways open the account, the password is that company's way. Set from a way of the person's
// own it is the person's, whatever the one before it was.
func (s *Service) setOwn(ctx context.Context, u identity.User, hash string) error {
	v, err := s.visitor(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := s.setPassword(ctx, u.ID, hash); err != nil {
		return err
	}
	if err := s.mark(ctx, u.ID, door.HeldPassword, "", door.HeldBy(v.Visitor)); err != nil {
		return err
	}
	// One that takes the place of another is told as well: the account can be opened by a password it did not have.
	err = s.d.Teller.Tell(ctx, tellWayAdded, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID,
		UserID:    u.ID,
		Fields:    map[string]string{"what": whatPassword},
	})
	if err != nil {
		return fmt.Errorf("telling the holder of an account of a password: %w", err)
	}
	return nil
}

// CheckPassword refuses a wrong password, and counts it against the account. has is false for an account without one,
// and then nothing was checked. It is called outside a transaction, as comparing is slow.
func (s *Service) CheckPassword(ctx context.Context, userID, password string) (has bool, err error) {
	hash, err := s.compared(ctx, userID, password)
	return hash != "", err
}

// compared refuses a wrong password, counts it, and returns the hash the password was compared with. It is empty for an
// account without a password, where nothing was compared.
func (s *Service) compared(ctx context.Context, userID, password string) (hash string, err error) {
	if store.Inside(ctx) {
		return "", errSlowInside
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", identity.Refuse(connect.CodeNotFound, refusal.AccountUnknown, "There is no such account.")
	}
	if u.PasswordHash == "" {
		return "", nil
	}
	if u.LockedUntil > s.now() {
		return u.PasswordHash, wrongPassword()
	}
	if !passwords.Verify(password, u.PasswordHash) {
		if err := s.Wrong(ctx, userID); err != nil {
			return u.PasswordHash, err
		}
		return u.PasswordHash, wrongPassword()
	}
	// Wrong ones may have locked the account while this one was compared, and clearing the count would lift that lock.
	if err := s.Locked(ctx, userID); err != nil {
		return u.PasswordHash, err
	}
	return u.PasswordHash, s.Right(ctx, userID)
}

// wrongPassword is the one refusal for a wrong password and for a right one of a locked account. Whoever guesses must
// not learn that an account is there and locked.
func wrongPassword() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.PasswordWrong, "The password is not right.")
}

func noPassword() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordMissing, "A password is needed.")
}

// PasswordStill says whether an account still has this password hash and is not locked, and locks its row, so neither
// changes before the transaction ends.
func (s *Service) PasswordStill(ctx context.Context, userID, hash string) (bool, error) {
	still, err := s.d.Users.PasswordStill(ctx, userID, hash, s.now())
	if err != nil {
		return false, fmt.Errorf("reading whether an account still has its password: %w", err)
	}
	return still, nil
}

// Locked refuses an account with too many wrong tries behind it, until its time is over.
func (s *Service) Locked(ctx context.Context, userID string) error {
	u, err := s.User(ctx, userID)
	if err != nil {
		return err
	}
	if u != nil && u.LockedUntil > s.now() {
		return wrongPassword()
	}
	return nil
}

// Wrong counts one wrong try against an account, and locks it where that was one too many. It is called outside a
// transaction: inside one the count would be undone with the refusal that follows it.
func (s *Service) Wrong(ctx context.Context, userID string) error {
	if store.Inside(ctx) {
		return errors.New("counting a wrong password inside a transaction, whose refusal would undo it")
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	if policy.WrongMost == 0 {
		return nil
	}
	now := s.now()
	count, err := s.d.Users.CountWrong(ctx, userID, policy.WrongMost, now+policy.LockMs, now)
	if err != nil {
		return fmt.Errorf("counting a wrong password: %w", err)
	}
	if count != policy.WrongMost { // The one that locks has exactly this count, and those after it have more.
		return nil
	}
	return s.auditPassword(ctx, identity.AuditEvent{
		EventType: auditLocked, Target: userID,
		Details: fmt.Appendf(nil, `{"lockout_seconds":%d,"max_attempts":%d}`, policy.LockMs/1000, policy.WrongMost),
	})
}

// auditPassword writes a line about the password of an account to the audit list. The account did it, also where nobody
// is signed in: whoever typed its name counts as it.
func (s *Service) auditPassword(ctx context.Context, line identity.AuditEvent) error {
	line.Actor = line.Target
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line %s: %w", line.EventType, err)
	}
	return nil
}

// Right clears what Wrong counted.
func (s *Service) Right(ctx context.Context, userID string) error {
	if err := s.d.Users.ClearWrong(ctx, userID); err != nil {
		return fmt.Errorf("clearing the wrong passwords of an account: %w", err)
	}
	return nil
}
