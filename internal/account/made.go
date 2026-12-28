package account

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// takenByReset is why an identifier went that somebody had put on an account a company made, when the company has the
// account set up anew.
const takenByReset = "removed"

// StartAgain clears everything that signs in to an account a company made but its names on the company's domains,
// lifts a lock, and makes it one that waits to be set up. The caller has the account locked. Sessions, proofs, app
// passwords, attached logins and messages are the caller's, as it ends them with its own reason.
func (s *Service) StartAgain(ctx context.Context, userID, tenantID string) error {
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || tenantID == "" || u.ManagedByTenantID != tenantID {
		return errors.New("setting up an account anew: the company did not make it")
	}
	names, err := s.d.Identifiers.Controlled(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading the names of an account and whose they are: %w", err)
	}
	if foreign := notOfCompany(names, tenantID); len(foreign) > 0 {
		if _, err := s.end(ctx, userID, foreign, takenByReset, tenantID); err != nil {
			return err
		}
	}
	if err := s.dropAnswers(ctx, userID); err != nil {
		return err
	}
	if _, err := s.d.Users.StartSetup(ctx, userID, true, s.now()); err != nil {
		return fmt.Errorf("letting an account wait to be set up: %w", err)
	}
	// After the password went too, so that no mark is left of a credential the account no longer has.
	if err := s.d.Marks.ClearGone(ctx, userID); err != nil {
		return fmt.Errorf("clearing whose way the credentials of an account were: %w", err)
	}
	return nil
}

// notOfCompany returns those names of an account that its company did not give it: all but its username and its
// addresses on the company's domains.
func notOfCompany(names []store.ControlledIdentifier, tenantID string) []identity.Identifier {
	var foreign []identity.Identifier
	for _, name := range names {
		if name.Kind == identity.KindUsername || name.Kind == identity.KindEmail && name.TenantID == tenantID {
			continue
		}
		foreign = append(foreign, name.Identifier)
	}
	return foreign
}

// dropAnswers deletes everything an account answers with beside its password: its passkeys, its authenticator, its
// recovery codes and the links that set a password.
func (s *Service) dropAnswers(ctx context.Context, userID string) error {
	now := s.now()
	if _, err := s.d.Passkeys.Delete(ctx, userID); err != nil {
		return fmt.Errorf("deleting the passkeys of an account: %w", err)
	}
	if _, err := s.d.Authenticators.Delete(ctx, userID); err != nil {
		return fmt.Errorf("deleting the authenticator of an account: %w", err)
	}
	if err := s.d.RecoveryCodes.Replace(ctx, userID, nil, now); err != nil {
		return fmt.Errorf("deleting the recovery codes of an account: %w", err)
	}
	if err := s.d.Resets.Void(ctx, userID, nil, now); err != nil {
		return fmt.Errorf("ending the links that set the password of an account: %w", err)
	}
	return nil
}

// NextSetup ends every set-up link and code an account has out, and returns the number of its next one. It changes
// nothing else about the account.
func (s *Service) NextSetup(ctx context.Context, userID string) (epoch int64, err error) {
	epoch, err = s.d.Users.StartSetup(ctx, userID, false, s.now())
	if err != nil {
		return 0, fmt.Errorf("numbering the next set-up of an account: %w", err)
	}
	return epoch, nil
}

// SetUp gives an account that waits to be set up its name and its password hash, and makes it active. It says whether
// this was the first time: only then the project's listeners hear that the account was made. An empty name leaves the
// one it has, and an empty hash sets no password.
func (s *Service) SetUp(ctx context.Context, userID, name, passwordHash string) (first bool, err error) {
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return false, err
	}
	if u == nil {
		return false, accountUnknown()
	}
	if name == "" {
		name = u.Name
	}
	first, ok, err := s.d.Users.SetUp(ctx, userID, name, passwordHash, u.SetupEpoch, s.now())
	if err != nil {
		return false, fmt.Errorf("setting up an account: %w", err)
	}
	if !ok {
		return false, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
			"This account does not wait to be set up any more.")
	}
	if u.ManagedByTenantID != "" && passwordHash != "" {
		if err := s.mark(ctx, userID, door.HeldPassword, "", u.ManagedByTenantID); err != nil {
			return false, err
		}
	}
	if !first {
		return false, nil
	}
	if err := s.d.Events.Write(ctx, identity.Event{Type: eventCreated, UserID: userID}); err != nil {
		return false, fmt.Errorf("writing that an account was made: %w", err)
	}
	return true, s.issueNow(ctx, userID, false)
}

// issueNow gives an account the address the project issues, by the names the account has at this moment. again says
// that a name the address was made of has changed.
func (s *Service) issueNow(ctx context.Context, userID string, again bool) error {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return errors.New("issuing an address to an account: it is not there")
	}
	return s.issue(ctx, u, policy.AddressDomain, again)
}
