package family

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// Child returns a child's account to its guardian, as it is kept.
func (s *Service) Child(ctx context.Context, childID string, given StepUp) (identity.User, error) {
	child, err := s.mayAct(ctx, viewChild, childID, given)
	if err != nil {
		return identity.User{}, err
	}
	var kept identity.User
	err = s.within(ctx, viewChild, child.ID, func(ctx context.Context, child *identity.User) (_ map[string]any, err error) {
		kept, err = s.heldNow(ctx, child.ID)
		return nil, err
	})
	if err != nil {
		return identity.User{}, err
	}
	if err := s.Fill(ctx, &kept); err != nil {
		return identity.User{}, err
	}
	return kept, nil
}

// heldNow reads an account again that the transaction has locked. The names that come with a lock are from before it
// was had.
func (s *Service) heldNow(ctx context.Context, childID string) (identity.User, error) {
	child, err := s.Users.Get(ctx, childID)
	if err != nil {
		return identity.User{}, fmt.Errorf("reading a child: %w", err)
	}
	if child == nil {
		return identity.User{}, errors.New("reading a child: the account is gone while it was locked")
	}
	return *child, nil
}

// SetPassword gives a child a password the guardian chose, and signs the child out everywhere, so a device the
// guardian wants locked out is. It also ends a lock from wrong guesses: a child without an address has no other way
// back in. A passkey the child has stays.
//
// The hash is made before the transaction, as that is slow.
func (s *Service) SetPassword(ctx context.Context, childID, password string, given StepUp) error {
	child, err := s.mayAct(ctx, setPassword, childID, given)
	if err != nil {
		return err
	}
	if err := s.Credentials.Fit(ctx, password, identity.Name{Kind: identity.KindUsername, Value: child.Username}); err != nil {
		return err
	}
	hash, err := s.Credentials.Hash(ctx, password)
	if err != nil {
		return fmt.Errorf("hashing the password of a child: %w", err)
	}
	err = s.within(ctx, setPassword, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		if err := s.Credentials.SetPassword(ctx, child.ID, hash); err != nil {
			return nil, fmt.Errorf("setting the password of a child: %w", err)
		}
		_, err := s.signOut(ctx, child.ID, "password_changed")
		return nil, err
	})
	if err != nil {
		return err
	}
	s.changed(ctx, "child_password_set", child.ID)
	return nil
}

// signOut ends every session of a child in the name of the guardian, and says how many there were. why is one of
// identity.EndReasons.
func (s *Service) signOut(ctx context.Context, childID, why string) (int, error) {
	ended, err := s.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, childID, identity.End{Why: why, By: identity.CallerOf(ctx).By()})
	if err != nil {
		return 0, fmt.Errorf("ending the sessions of a child: %w", err)
	}
	return ended, nil
}

// changed says in the log that a guardian changed a child's account.
func (s *Service) changed(ctx context.Context, what, childID string) {
	observability.LoggerFor(ctx, s.Log).Info(what, refusal.UserID(childID),
		zap.String("guardian_user_id", identity.CallerOf(ctx).UserID))
}

// SetUsername gives a child another name to sign in with. The child stays signed in and keeps every place, as the
// name is the same identifier under another value. The name it has now is taken as it is, whatever the rules for new
// names say today.
func (s *Service) SetUsername(ctx context.Context, childID, username string, given StepUp) (identity.User, error) {
	child, err := s.mayAct(ctx, setUsername, childID, given)
	if err != nil {
		return identity.User{}, err
	}
	name := identity.Name{Kind: identity.KindUsername, Value: strings.ToLower(strings.TrimSpace(username))}
	if child.Username == "" || name.Value != child.Username {
		if name, err = s.newUsername(ctx, username); err != nil {
			return identity.User{}, err
		}
	}
	var named identity.User
	renamed := false
	err = s.within(ctx, setUsername, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		now, err := s.heldNow(ctx, child.ID)
		if err != nil {
			return nil, err
		}
		if now.Username == name.Value {
			named = now
			return map[string]any{"username": name.Value, "unchanged": true}, nil
		}
		if err := s.rename(ctx, now, name); err != nil {
			return nil, err
		}
		named, err = s.heldNow(ctx, child.ID)
		renamed = true
		return map[string]any{"previous_username": now.Username, "username": name.Value}, err
	})
	if err != nil {
		return identity.User{}, err
	}
	if renamed {
		s.changed(ctx, "child_renamed", child.ID)
	}
	if err := s.Fill(ctx, &named); err != nil {
		return identity.User{}, err
	}
	return named, nil
}

// rename gives a child a username in place of the one it has. One who signed up by an address or a number, and has no
// username yet, gets it as one more name. That takes an account that is on, as every new way in does.
func (s *Service) rename(ctx context.Context, child identity.User, name identity.Name) error {
	if child.Username != "" {
		return usernameTaken(s.Names.RenameUsername(ctx, child.ID, name.Value))
	}
	if !identity.IsActiveStatus(child.Status) {
		return statusUnsuited(child.Status)
	}
	_, err := s.Accounts.Add(ctx, child.ID, name, identity.ForSignIn)
	return usernameTaken(err)
}

// RevokeSessions signs a child out everywhere, such as when a tablet was lost. None open is no refusal.
func (s *Service) RevokeSessions(ctx context.Context, childID string, given StepUp) error {
	child, err := s.mayAct(ctx, revokeSessions, childID, given)
	if err != nil {
		return err
	}
	err = s.within(ctx, revokeSessions, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		ended, err := s.signOut(ctx, child.ID, "signed_out_everywhere")
		return map[string]any{"sessions": ended}, err
	})
	if err != nil {
		return err
	}
	s.changed(ctx, "child_signed_out", child.ID)
	return nil
}

// Deactivate switches a child's account off and signs it out. Its guardian can switch it on again. The child's places in
// companies stay as they are: an account that is off enters none of them.
//
// One that is off already is signed out again: whatever session is open all the same should not be.
func (s *Service) Deactivate(ctx context.Context, childID, reason string, given StepUp) error {
	reason, err := reasonGiven(reason)
	if err != nil {
		return err
	}
	child, err := s.mayAct(ctx, deactivate, childID, given)
	if err != nil {
		return err
	}
	err = s.within(ctx, deactivate, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		change, err := off(child.Status)
		if err != nil {
			return nil, err
		}
		details := map[string]any{"reason": reason}
		if !change {
			details["unchanged"] = true
		} else if err := s.moveHeld(ctx, child, identity.StatusDeactivated, s.now()); err != nil {
			return nil, err
		}
		_, err = s.signOut(ctx, child.ID, "account_suspended")
		return details, err
	})
	if err != nil {
		return err
	}
	s.changed(ctx, "child_switched_off", child.ID)
	return nil
}

// Reactivate switches a child's account on again. It never opens one that waits for consent: only a consent does.
func (s *Service) Reactivate(ctx context.Context, childID string, given StepUp) error {
	child, err := s.mayAct(ctx, reactivate, childID, given)
	if err != nil {
		return err
	}
	err = s.within(ctx, reactivate, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		change, err := on(child.Status)
		if err != nil {
			return nil, err
		}
		if !change {
			return map[string]any{"unchanged": true}, nil
		}
		return nil, s.moveHeld(ctx, child, identity.StatusActive, s.now())
	})
	if err != nil {
		return err
	}
	s.changed(ctx, "child_switched_on", child.ID)
	return nil
}

// off says whether switching an account off changes anything, and refuses one that is in another state than on or off.
// A status is compared in any case and as it is otherwise: one with a space around it is none that anybody writes.
func off(status string) (change bool, err error) {
	switch {
	case strings.EqualFold(status, identity.StatusDeactivated):
		return false, nil
	case identity.IsActiveStatus(status):
		return true, nil
	default:
		return false, statusUnsuited(status)
	}
}

// on says the same for switching it on.
func on(status string) (change bool, err error) {
	switch {
	case identity.IsActiveStatus(status):
		return false, nil
	case strings.EqualFold(status, identity.StatusDeactivated):
		return true, nil
	case strings.EqualFold(status, identity.StatusPendingParentalConsent):
		return false, errConsentRequired
	default:
		return false, statusUnsuited(status)
	}
}

func statusUnsuited(status string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ChildStatusUnsuited, "account is "+status)
}

// DeleteChild erases a child's account with everything that is only its own. The consent and the audit list stay, as
// they are the evidence. The same call again answers the same, for the guardian who deleted it.
//
// Of two calls at once the second waits for the account, finds none, and is refused as for any other account. Sent
// again, it is answered from the receipt.
func (s *Service) DeleteChild(ctx context.Context, childID string, given StepUp) error {
	childID, err := childNamed(childID)
	if err != nil {
		return err
	}
	deleted, err := s.Guardians.Deleted(ctx, identity.CallerOf(ctx).UserID, childID)
	if err != nil {
		return fmt.Errorf("reading whether a guardian deleted a child: %w", err)
	}
	if deleted {
		return s.deletedBefore(ctx, childID, given)
	}
	if _, err := s.mayAct(ctx, deleteChild, childID, given); err != nil {
		return err
	}
	err = s.within(ctx, deleteChild, childID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		return nil, s.erase(ctx, child)
	})
	if err != nil {
		return err
	}
	s.changed(ctx, "child_deleted", childID)
	return nil
}

// erase deletes a child of the caller's in the transaction that has both accounts locked, and keeps a receipt of it. The
// ties and the identity checks go with the account, by their foreign keys.
func (s *Service) erase(ctx context.Context, child *identity.User) error {
	guardianID := identity.CallerOf(ctx).UserID
	guardian, err := s.Users.Get(ctx, guardianID)
	if err != nil {
		return fmt.Errorf("reading a guardian: %w", err)
	}
	if !mayDelete(guardian, child) {
		return errNotGuardian
	}
	if err := s.Guardians.AddDeletion(ctx, guardianID, child.ID, s.now()); err != nil {
		return fmt.Errorf("keeping that a guardian deleted a child: %w", err)
	}
	return s.Accounts.Close(ctx, child.ID, "account_closed")
}

// deletedBefore answers a guardian who deleted this child already. It still asks for the step-up, so nobody at an
// unlocked screen learns that there was a child. An account that is there all the same is a fault of ours, as an id is
// given once.
func (s *Service) deletedBefore(ctx context.Context, childID string, given StepUp) error {
	child, err := s.Users.Get(ctx, childID)
	if err != nil {
		return fmt.Errorf("reading a child: %w", err)
	}
	if child != nil {
		return errors.New("a child has an account and a receipt of its deletion")
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	if _, _, err := s.guardianFor(ctx, rules, deleteChild, childID, given); err != nil {
		return err
	}
	return s.auditAbout(ctx, deleteChild.audit, childID, true, map[string]any{"completion_replayed": true})
}

// mayDelete says whether a guardian may delete this account: both are people's, neither was merged away, and the
// child's is on, switched off by whomever, or waiting to be deleted. One that waits for consent is not the guardian's
// yet.
func mayDelete(guardian, child *identity.User) bool {
	if !lastingHuman(guardian) || !identity.IsActiveStatus(guardian.Status) || !lastingHuman(child) {
		return false
	}
	return identity.IsActiveStatus(child.Status) || strings.EqualFold(child.Status, identity.StatusDeactivated) ||
		strings.EqualFold(child.Status, identity.StatusSuspended) || strings.EqualFold(child.Status, identity.StatusPendingDeletion)
}

// lastingHuman says whether an account is a person's own that was neither made without a name nor merged away.
func lastingHuman(u *identity.User) bool {
	return u != nil && !u.IsAnonymous && !u.IsNonHumanIdentity() && u.MergedIntoUserID == ""
}
