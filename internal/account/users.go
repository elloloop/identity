package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// errLockOutside is an account locked where the lock would be gone at once.
var errLockOutside = errors.New("an account is locked inside a transaction")

// User returns an account with the names it is known by, or nil when there is none. One that was merged into another
// comes back as it is, and whoever asks reads its status.
func (s *Service) User(ctx context.Context, userID string) (*identity.User, error) {
	u, err := s.d.Users.Get(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading an account: %w", err)
	}
	return u, nil
}

// Some returns those of the accounts that exist, each with its names, in one statement. They come in the order of
// their ids and once each, so the caller compares by id.
func (s *Service) Some(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	users, err := s.d.Users.Some(ctx, userIDs)
	if err != nil {
		return nil, fmt.Errorf("reading some accounts: %w", err)
	}
	return users, nil
}

// Lock locks accounts until the transaction ends, in the order of their ids, and returns them as they are once locked.
// Every change of an account takes it first, before any company.
func (s *Service) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errLockOutside
	}
	locked, err := s.d.Users.Lock(ctx, userIDs...)
	if err != nil {
		return nil, fmt.Errorf("locking accounts: %w", err)
	}
	ids := make([]string, len(locked))
	for i, u := range locked {
		ids[i] = u.ID
	}
	// The statement that locks reads the names before it has the lock. This one sees what the holder before committed.
	return s.Some(ctx, ids...)
}

// callersAccount locks the caller's own account for a change they ask for, and refuses where its state allows none.
func (s *Service) callersAccount(ctx context.Context) (identity.User, error) {
	u, err := s.lockOne(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return identity.User{}, err
	}
	if u == nil {
		return identity.User{}, accountUnknown()
	}
	if err := mayChange(*u); err != nil {
		return identity.User{}, err
	}
	return *u, nil
}

// mayChange refuses a change of an account whose state allows none.
func mayChange(u identity.User) error {
	switch {
	case u.MergedIntoUserID != "":
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountMerged,
			"This account was merged into another one.")
	case u.Status == identity.StatusPendingDeletion:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountDeletionWaits,
			"This account waits to be deleted. Signing in calls that off.")
	case !identity.IsActiveStatus(u.Status):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
			"This account is not active.")
	}
	return nil
}

// Stay calls off the deletion an account waits for, because its holder signed in. It runs in the transaction that opens
// the session, and writes nothing for an account that waits for none.
func (s *Service) Stay(ctx context.Context, userID string) error {
	return s.callOff(ctx, userID, backBySignIn)
}

// Seen notes that an account was used, and whether by signing in. It never moves a time back.
//
// An account from before its project issued addresses gets one at its next sign-in, in the transaction of that sign-in.
func (s *Service) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	if err := s.d.Users.Seen(ctx, userID, signIn, atMs); err != nil {
		return fmt.Errorf("noting that an account was used: %w", err)
	}
	if !signIn {
		return nil
	}
	policy, err := s.policyNow(ctx)
	if err != nil || policy.AddressDomain == "" {
		return err
	}
	u, err := s.User(ctx, userID)
	if err != nil || u == nil {
		// Whoever signs in to an account that is gone is refused by the one that opens the session.
		return err
	}
	return s.issue(ctx, u, policy.AddressDomain, false)
}

// Idle returns the accounts without a name that nobody has used since a moment, at most limit of them and the longest
// unused first. An account that got a name is never among them, whatever its age.
func (s *Service) Idle(ctx context.Context, beforeMs int64, limit int) ([]string, error) {
	ids, err := s.d.Users.Idle(ctx, beforeMs, limit)
	if err != nil {
		return nil, fmt.Errorf("reading which accounts without a name nobody uses: %w", err)
	}
	return ids, nil
}

// Upgrade gives an account without a name its first ones, in the transaction that proved them. The account keeps its
// id, its date of birth, its market and whatever the product hung on it. Of n it takes the names, the person's name,
// the password and the language.
//
// A name that somebody holds is refused, and the transaction then leaves the account without one.
func (s *Service) Upgrade(ctx context.Context, userID string, n identity.NewAccount) error {
	if len(n.Names) == 0 {
		return errors.New("giving an account its first names: there are none")
	}
	u, err := s.lockWith(ctx, userID, n.Names...)
	if err != nil {
		return err
	}
	if u == nil {
		return accountUnknown()
	}
	if !u.IsAnonymous || !identity.IsActiveStatus(u.Status) {
		return hasName()
	}
	if err := s.maySignUp(ctx, n.Names, n.InvitationID != "" || n.TenantID != ""); err != nil {
		return err
	}
	if err := s.putFirst(ctx, *u, n); err != nil {
		return err
	}
	if err := s.issueNow(ctx, userID, false); err != nil {
		return err
	}
	if n.Language != "" {
		if err := s.d.Languages.Heard(ctx, userID, n.Language); err != nil {
			return fmt.Errorf("keeping the language of an account: %w", err)
		}
	}
	return s.tellNamed(ctx, userID, n.Names)
}

// putFirst writes the first names of an account, and its password where it starts with one.
func (s *Service) putFirst(ctx context.Context, u identity.User, n identity.NewAccount) error {
	now := s.now()
	how := placed{Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: now}
	if n.Unproved {
		how.State, how.ProvedAtMs = identity.IdentifierUnproved, 0
	}
	rows, err := s.put(ctx, u.ID, n.Names, how)
	if err != nil {
		return err
	}
	if _, err := s.settleMain(ctx, u.ID, rows); err != nil {
		return err
	}
	if n.PasswordHash != "" {
		// Read before the password is there, which would count as a way of the person's own.
		v, err := s.visitor(ctx, u.ID)
		if err != nil {
			return err
		}
		if err := s.mark(ctx, u.ID, door.HeldPassword, "", door.HeldBy(v.Visitor)); err != nil {
			return err
		}
	}
	named, err := s.d.Users.GetName(ctx, u.ID, cmp.Or(n.Profile.Name, u.Name), n.PasswordHash, now)
	if err != nil {
		return fmt.Errorf("making an account without a name one of a person: %w", err)
	}
	if !named {
		return hasName()
	}
	return nil
}

// tellNamed writes that an account without a name got one. It is no new account, so nobody is told of one.
func (s *Service) tellNamed(ctx context.Context, userID string, names []identity.Name) error {
	if err := s.tellUpdated(ctx, userID); err != nil {
		return err
	}
	kinds := make([]string, len(names))
	for i, name := range names {
		kinds[i] = name.Kind
	}
	return s.auditAbout(ctx, identity.AuditEvent{EventType: auditSignUp, Target: userID, Success: true},
		map[string]any{"kinds": kinds, "upgraded": true})
}

// hasName refuses to give first names to an account that has some, or that is not active.
func hasName() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		"Only an active account without a name can be given its first one.")
}

// Standing returns what is true of an account now, as a new token would say it: its role in the project and its kind,
// and no other field, as company, address and proofs are the visitor's. It is for an area that acts for an account that
// is not the caller, so nothing is read from a token.
func (s *Service) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	u, err := s.User(ctx, userID)
	if err != nil {
		return identity.Claims{}, err
	}
	if u == nil || !identity.IsActiveStatus(u.Status) {
		return identity.Claims{}, accountUnknown()
	}
	kind, err := s.claimKind(ctx, *u)
	if err != nil {
		return identity.Claims{}, err
	}
	claims := identity.Claims{Kind: kind}
	// A token says no other role of a project.
	if u.Role == roleAdmin {
		claims.Role = roleAdmin
	}
	return claims, nil
}

// claimKind is the word a token says what an account is with.
func (s *Service) claimKind(ctx context.Context, u identity.User) (string, error) {
	switch {
	case u.IsNonHumanIdentity():
		return identity.ClaimNonHuman, nil
	case u.IsAnonymous:
		return identity.ClaimAnonymous, nil
	}
	managed, err := s.d.Family.Managed(ctx, u.ID)
	if err != nil {
		return "", fmt.Errorf("asking whether a guardian manages an account: %w", err)
	}
	if managed {
		return identity.ClaimChild, nil
	}
	return identity.ClaimPerson, nil
}
