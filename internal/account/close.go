package account

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// Close closes an account: it ends its sessions, its places and everything only it could use, and deletes it. why is
// one of identity.EndReasons.
//
// It refuses to leave a company without an owner, unless a company took back the only ways in: nobody could ever come
// back to such an account, and an owner who cannot sign in governs nothing.
func (s *Service) Close(ctx context.Context, userID, why string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.lockToClose(ctx, userID)
		if err != nil || u == nil {
			return err // Closing twice is closing once.
		}
		if err := s.notLastAdmin(ctx, u.ID); err != nil {
			return err
		}
		alone, err := s.ownsAlone(ctx, *u)
		if err != nil {
			return err
		}
		if len(alone) > 0 {
			if why != whyTakenBack {
				return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner,
					"This account is the only owner of a company. Make somebody else its owner first.")
			}
			// Staff give the company an owner.
			observability.LoggerFor(ctx, s.d.Log).Warn("account_closed_last_owner",
				zap.String("user_id", u.ID), zap.Strings("tenant_ids", alone))
		}
		return s.purge(ctx, *u, why, identity.CallerOf(ctx).By())
	})
}

// lockToClose locks an account that is to be closed until the transaction ends, and returns it as it is then, or nil
// where there is none. The children it looks after are locked with it in one go, as closing it may close theirs to them:
// whoever locks one after the other may wait for somebody who waits for them.
//
// A company that takes an address back has the accounts locked before it knows which of them to close, so there the
// children come after. Should one of them be held by somebody who waits for the guardian, the database ends one of the
// two, which is then to be tried again.
func (s *Service) lockToClose(ctx context.Context, userID string) (*identity.User, error) {
	children, err := s.d.Family.ChildrenOf(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading whom an account that is closed looks after: %w", err)
	}
	locked, err := s.Lock(ctx, append(children, userID)...)
	if err != nil {
		return nil, err
	}
	for i := range locked {
		if locked[i].ID == userID {
			return &locked[i], nil
		}
	}
	return nil, nil //nolint:nilnil // An account that is gone is no fault, and each caller says what it means to them.
}

// notLastAdmin refuses to take the last person out of use who is a platform admin, whoever asks and whatever for. Nobody
// else could give the role to somebody, and the server's secret makes no second first admin. The caller has the account
// locked.
func (s *Service) notLastAdmin(ctx context.Context, userID string) error {
	last, err := s.admins.IsLast(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading whether an account is the last platform admin: %w", err)
	}
	if last {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlatformAdminLast,
			"This account is the last person who is a platform admin. Give the role to another person first.")
	}
	return nil
}

// ownsAlone returns the companies that would have no owner without this account, which can sign in or waits to be
// deleted. Each company it has a place in is locked until the transaction ends, in the order of their ids: of two owners
// who go at once the second sees the first gone. The caller has the account locked.
func (s *Service) ownsAlone(ctx context.Context, u identity.User) ([]string, error) {
	projectID := identity.ProjectOf(ctx).ID
	ids, err := s.d.Places.TenantIDs(ctx, projectID, identity.Places{UserID: u.ID})
	if err != nil {
		return nil, fmt.Errorf("reading where an account has a place: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := s.d.Companies.Lock(ctx, ids...); err != nil {
		return nil, fmt.Errorf("locking the companies an account has a place in: %w", err)
	}
	if !identity.StatusCanSignIn(u.Status) {
		return nil, nil // Whoever cannot sign in owns nothing any more.
	}
	var alone []string
	for _, id := range ids {
		owners, err := s.d.Places.Owners(ctx, projectID, id, s.now())
		if err != nil {
			return nil, fmt.Errorf("reading who owns a company: %w", err)
		}
		if slices.ContainsFunc(owners, func(owner string) bool { return owner != u.ID }) {
			continue
		}
		place, err := s.d.Places.Get(ctx, projectID, id, u.ID)
		if err != nil {
			return nil, fmt.Errorf("reading the place of an account in a company: %w", err)
		}
		if place != nil && place.Role == identity.RoleOwner && place.Status == identity.PlaceActive {
			alone = append(alone, id)
		}
	}
	return alone, nil
}

// purge deletes an account and everything that names it, and tells whoever keeps something under its id. by is who
// asked for it. The caller has the account and its companies locked, and has refused what is to be refused.
//
// The non-human identities it owns stay as they are, now nobody's: the time for finding them another owner runs from
// then on. What the audit list has of the account stays too. A child it looks
// after is left as when a guardian takes their consent back.
func (s *Service) purge(ctx context.Context, u identity.User, why, by string) error {
	projectID := identity.ProjectOf(ctx).ID
	if why != whyTakenBack { // Whoever took the address back tells of it.
		if err := s.d.Teller.Tell(ctx, tellClosed, identity.Told{UserID: u.ID}); err != nil {
			return fmt.Errorf("telling that an account is closed: %w", err)
		}
	}
	if err := s.d.Family.LeaveChildren(ctx, u.ID); err != nil {
		return fmt.Errorf("leaving the children an account looks after: %w", err)
	}
	if err := s.stopForGood(ctx, u); err != nil {
		return err
	}
	if err := s.endPlaces(ctx, u.ID); err != nil {
		return err
	}
	if _, err := s.d.Ending.Sessions(ctx, projectID, u.ID, identity.End{Why: why, By: by}); err != nil {
		return fmt.Errorf("ending the sessions of an account that is closed: %w", err)
	}
	rows, err := s.Of(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := s.endHanging(ctx, rows); err != nil {
		return err
	}
	if err := s.dropAttached(ctx, u.ID); err != nil {
		return err
	}
	if err := s.d.Languages.Forget(ctx, u.ID); err != nil {
		return fmt.Errorf("forgetting the language of an account that is closed: %w", err)
	}
	if err := s.writeClosed(ctx, u, why, by); err != nil {
		return err
	}
	if err := s.deleteLocked(ctx, u.ID, ""); err != nil {
		return err
	}
	if err := s.d.NonHumans.Erased(ctx, u.ID); err != nil {
		return fmt.Errorf("telling that the owner of non-human identities is gone: %w", err)
	}
	return nil
}

// stopForGood puts an account out of use before its places end: an owner who can sign in does not leave a company
// without one, and one who cannot may.
func (s *Service) stopForGood(ctx context.Context, u identity.User) error {
	if u.Status == identity.StatusDeactivated {
		return nil
	}
	stopped, err := s.d.Users.SetStatus(ctx, u.ID, u.Status, identity.StatusDeactivated, s.now())
	if err != nil {
		return fmt.Errorf("putting an account that is closed out of use: %w", err)
	}
	if !stopped {
		return errors.New("putting an account that is closed out of use: it changed although it is locked")
	}
	return nil
}

// endPlaces ends every place of an account, in the order of the companies' ids.
func (s *Service) endPlaces(ctx context.Context, userID string) error {
	ids, err := s.d.Places.TenantIDs(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: userID})
	if err != nil {
		return fmt.Errorf("reading where an account has a place: %w", err)
	}
	for _, id := range ids {
		if err := s.d.Members.End(ctx, id, userID); err != nil {
			return fmt.Errorf("ending a place of an account that is closed: %w", err)
		}
	}
	return nil
}

// dropAttached deletes the phones and addresses that were attached to an account a company made.
func (s *Service) dropAttached(ctx context.Context, userID string) error {
	_, err := s.d.Attaching.Drop(ctx, identity.Dropped{ProjectID: identity.ProjectOf(ctx).ID, UserID: userID})
	if err != nil {
		return fmt.Errorf("deleting what was attached to an account: %w", err)
	}
	return nil
}

// writeClosed keeps that an account was closed, and tells the project's listeners: user.deactivated is what one takes
// access away on, user.deleted what it deletes on. They hear nothing of an account they were never told of.
func (s *Service) writeClosed(ctx context.Context, u identity.User, why, by string) error {
	err := s.auditAbout(ctx, identity.AuditEvent{EventType: auditDeleted, Actor: by, Target: u.ID, Success: true},
		map[string]string{"why": why})
	if err != nil {
		return err
	}
	if u.IsAnonymous || neverSetUp(u) {
		return nil
	}
	err = s.d.Events.Write(ctx,
		identity.Event{Type: eventDeactivated, UserID: u.ID}, identity.Event{Type: eventDeleted, UserID: u.ID})
	if err != nil {
		return fmt.Errorf("writing that an account is closed: %w", err)
	}
	return nil
}

// neverSetUp says whether an account somebody made for a person still waits for that person for the first time.
func neverSetUp(u identity.User) bool {
	return u.Status == identity.StatusInvited && u.SetUpAtMs == 0
}

// deleteLocked deletes an account that is locked, with every row that is its own. status is the one it must have,
// empty for any.
func (s *Service) deleteLocked(ctx context.Context, userID, status string) error {
	deleted, err := s.d.Users.Delete(ctx, userID, status)
	if err != nil {
		return fmt.Errorf("deleting an account: %w", err)
	}
	if !deleted {
		return errors.New("deleting an account: it changed although it is locked")
	}
	return nil
}

// Unmake deletes an account that was made and never set up. It writes no event, as none said that it was made. The
// caller has it locked, and any other account is a fault.
func (s *Service) Unmake(ctx context.Context, userID string) error {
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || !neverSetUp(*u) {
		return errors.New("deleting an account that was never set up: it is not one")
	}
	if err := s.dropAttached(ctx, u.ID); err != nil {
		return err
	}
	return s.deleteLocked(ctx, u.ID, identity.StatusInvited)
}
