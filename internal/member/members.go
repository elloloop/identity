package member

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Place returns somebody's place in a company, whatever its state, or nil when they have none.
func (s *Service) Place(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	return s.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
}

// Member returns one place as the company's list shows it, with the address it hangs on. That there is none is an
// error, as whoever asks has just read or written it.
func (s *Service) Member(ctx context.Context, tenantID, userID string) (store.Member, error) {
	project := identity.ProjectOf(ctx)
	members, err := s.d.Memberships.List(ctx, project.ID, tenantID, userID)
	if err != nil {
		return store.Member{}, fmt.Errorf("reading a member: %w", err)
	}
	if len(members) != 1 {
		return store.Member{}, fmt.Errorf("account %s has %d places in company %s", userID, len(members), tenantID)
	}
	return asListed(members[0], project.Ways.AddressesListed), nil
}

// asListed leaves out of a member what the project shows nobody.
func asListed(m store.Member, listed bool) store.Member {
	if !listed {
		m.Through, m.AskedThrough = "", ""
	}
	return m
}

// SuspendMember stops somebody's place in a company until a person lifts it, also where the directory switched them off
// before. Their role, their address and their other companies stay as they are. An account the company made is signed
// out everywhere, as nothing else opens it.
func (s *Service) SuspendMember(ctx context.Context, tenantID, userID string) (store.Member, error) {
	if err := notThemself(ctx, userID); err != nil {
		return store.Member{}, err
	}
	var member store.Member
	err := s.changes(ctx, func(ctx context.Context) error {
		u, err := s.lockAccount(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil {
			return placeUnknown()
		}
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		if err := s.stillOver(ctx, tenantID, "", userID); err != nil {
			return err
		}
		if err := s.Stop(ctx, tenantID, userID); err != nil {
			return err
		}
		if u.ManagedByTenantID == tenantID {
			if err := s.shutMade(ctx, userID, identity.CallerOf(ctx).By()); err != nil {
				return err
			}
		}
		member, err = s.Member(ctx, tenantID, userID)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

// RestoreMember lets somebody in again after a suspension or a pause, with the role and duties they had. Where they
// asked to come back by another address, the place moves to it, and the company's rule is asked whether it takes it.
//
// A person's word stands over the directory's: whom that switched off comes back whole, with the names it had switched
// off and what hung on them elsewhere.
func (s *Service) RestoreMember(ctx context.Context, tenantID, userID string) (store.Member, error) {
	if err := notThemself(ctx, userID); err != nil {
		return store.Member{}, err
	}
	var member store.Member
	err := s.changes(ctx, func(ctx context.Context) error {
		u, err := s.lockAccount(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil {
			return placeUnknown()
		}
		if err := s.reopen(ctx, tenantID, *u); err != nil {
			return err
		}
		member, err = s.Member(ctx, tenantID, userID)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

// reopen opens the place of an account that its caller has locked. Nobody else can move the place meanwhile, so the
// address it comes back on is the same before and after the company is locked.
func (s *Service) reopen(ctx context.Context, tenantID string, u identity.User) error {
	before, err := s.Place(ctx, tenantID, u.ID)
	if err != nil {
		return fmt.Errorf("reading a place: %w", err)
	}
	if before == nil {
		return placeUnknown()
	}
	var switchedOn []identity.Identifier
	if before.Status == identity.PlaceSuspended {
		if switchedOn, err = s.switchOn(ctx, tenantID, u); err != nil {
			return err
		}
	}
	ids, err := s.d.People.Of(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading the names of an account: %w", err)
	}
	on, err := s.comesBackOn(ctx, *before, ids)
	if err != nil {
		return err
	}
	var domain string
	if on != nil {
		domain = on.Domain
	}
	if len(switchedOn) > 0 {
		// Places elsewhere open too, so all these companies are locked at once, in the one order.
		controller, err := s.controller(ctx, domain)
		if err != nil {
			return err
		}
		if err := s.lockPlacesOf(ctx, u.ID, givenIDs(tenantID, controllerID(controller))...); err != nil {
			return err
		}
	}
	h, err := s.hold(ctx, tenantID, domain)
	if err != nil {
		return err
	}
	place, err := s.lockPlace(ctx, tenantID, u.ID)
	if err != nil {
		return err
	}
	switch {
	case !takesPart(place):
		return placeUnknown()
	case place.Status == identity.PlaceActive:
		return nil
	}
	if err := s.stillOver(ctx, tenantID, "", u.ID); err != nil {
		return err
	}
	if err := s.ownerIsIn(ctx, tenantID, u); err != nil {
		return err
	}
	if on != nil && on.ID != place.IdentifierID && !on.Stands(h.controls) {
		// The domain it stood by went to another company before this one was held.
		return companyChanging()
	}
	if on == nil && len(ids) == 0 && place.IdentifierID == "" { // An identity that is no person belongs by no address.
		on = &identity.Identifier{}
	}
	next, err := back(*place, on, h.rule, s.now())
	if err != nil {
		return err
	}
	if next.Status == identity.PlaceActive {
		if err := s.takes(ctx, h, next, ids); err != nil {
			return err
		}
	}
	if err := s.rewrite(ctx, next, place.Status); err != nil {
		return err
	}
	change, details := changeRestored, map[string]string(nil)
	if next.Status == identity.PlacePaused {
		// Whoever keeps a list of members from the events must not take it for an open one.
		change, details = changePaused, map[string]string{"reason": next.PausedReason, "from": place.Status}
	}
	if err := s.news(ctx, place, next, change, details); err != nil {
		return err
	}
	return s.openElsewhere(ctx, tenantID, switchedOn)
}

// switchOn makes those names of an account sign in again that are the company's and that its directory switched off. It
// returns them. The account is locked.
func (s *Service) switchOn(ctx context.Context, tenantID string, u identity.User) ([]identity.Identifier, error) {
	ids, err := s.d.People.Of(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the domains of a company: %w", err)
	}
	ours := companysOwn(u, ids, domains, tenantID)
	if len(ours) == 0 {
		return nil, nil
	}
	on, err := s.d.People.PutBack(ctx, u.ID, identifierIDs(ours))
	if err != nil {
		return nil, fmt.Errorf("switching on the names of an account: %w", err)
	}
	return on, nil
}

// openElsewhere opens the places in every other company that were paused because one of these names was switched off.
func (s *Service) openElsewhere(ctx context.Context, tenantID string, on []identity.Identifier) error {
	for _, i := range on {
		if _, err := s.Restore(ctx, identity.Places{IdentifierID: i.ID, NotTenantID: tenantID}, pausedSwitched); err != nil {
			return err
		}
	}
	return nil
}

// ownerIsIn refuses to let in a non-human identity whose owner is out, as an admin's word alone does not do that.
func (s *Service) ownerIsIn(ctx context.Context, tenantID string, u identity.User) error {
	if !u.IsNonHumanIdentity() || u.OwnerUserID == "" {
		return nil
	}
	owner, err := s.Place(ctx, tenantID, u.OwnerUserID)
	if err != nil {
		return fmt.Errorf("reading the place of an owner: %w", err)
	}
	if owner == nil || owner.Status != identity.PlaceActive {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberOwnerOut,
			"Its owner has no active place in this organization.")
	}
	return nil
}

// back works out the place somebody has after being let in again. on is what it hangs on then, nil where nothing they
// have can carry it, and one without an id for an identity that is no person.
//
// Lifting a suspension leaves a place paused that was paused before it, as the reason for that still holds. Otherwise
// it is open, on the address its holder asked to come back by, or else on the one it had. Where its end has come, the
// days of the company's rule begin again.
func back(place identity.TenantMembership, on *identity.Identifier, rule identity.TenantRule, nowMs int64) (identity.TenantMembership, error) {
	next := place
	next.SuspendedBy, next.UpdatedAtMs = "", nowMs
	if place.Status == identity.PlaceSuspended && place.PausedReason != "" {
		next.Status = identity.PlacePaused
		return next, nil
	}
	if on == nil {
		return identity.TenantMembership{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressGone,
			"The address they belonged by is not theirs any more. They choose another one first.")
	}
	next.IdentifierID, next.Status, next.AskedIdentifierID, next.PausedReason = on.ID, identity.PlaceActive, "", ""
	if pastEnd(place, nowMs) {
		countsFromMs := int64(0)
		if place.Role == identity.RoleGuest {
			countsFromMs = nowMs
		}
		next = endingAt(next, guestEnd(rule, place.Role, 0, nowMs), countsFromMs)
	}
	return next, nil
}

// comesBackOn returns the identifier a place hangs on once it is open again: the one its holder asked to come back by,
// or else the one it had. It is nil where it can hang on neither.
func (s *Service) comesBackOn(ctx context.Context, place identity.TenantMembership, ids []identity.Identifier) (*identity.Identifier, error) {
	if asked := carrier(ids, place.AskedIdentifierID); asked != nil {
		stands, err := s.stands(ctx, *asked)
		if err != nil {
			return nil, err
		}
		if stands {
			return asked, nil
		}
	}
	return hangsOn(ids, place.IdentifierID), nil
}

// hangsOn returns the identifier a place can hang on now, by its id: one that signs in, or that was never proved yet,
// as the work address of somebody without a mailbox. It is nil for one that is gone, switched off or only offered.
func hangsOn(ids []identity.Identifier, id string) *identity.Identifier {
	i := slices.IndexFunc(ids, func(i identity.Identifier) bool {
		return i.ID == id && (i.State == identity.IdentifierActive || i.State == identity.IdentifierUnproved)
	})
	if i < 0 {
		return nil
	}
	return &ids[i]
}

// RemoveMember takes somebody out of a company, or lets them leave it by themselves, and answers what ended with it.
// Somebody who is not in it is already out: the answer is then of nothing.
func (s *Service) RemoveMember(ctx context.Context, tenantID, userID string) (identity.Taken, error) {
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return identity.Taken{}, fmt.Errorf("reading an account: %w", err)
	}
	if u == nil {
		return identity.Taken{}, nil
	}
	caller := identity.CallerOf(ctx)
	if caller.UserID == userID && u.ManagedByTenantID == tenantID {
		return identity.Taken{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberMadeByTenant,
			"This organization made your account, so only its admins can take you out of it.")
	}
	theirs, err := s.isTheirs(ctx, tenantID, *u)
	if err != nil {
		return identity.Taken{}, err
	}
	if !theirs {
		return identity.Taken{}, s.keepOut(ctx, tenantID, *u)
	}
	return s.person(ctx, tenantID, userID, takenRemoved, caller.By(), func(ctx context.Context) error {
		return s.mayRemove(ctx, tenantID, userID)
	})
}

// mayRemove refuses a caller who lost the right to take somebody out since the call was let in. Whoever leaves by
// themself needs none.
func (s *Service) mayRemove(ctx context.Context, tenantID, userID string) error {
	if identity.CallerOf(ctx).UserID == userID {
		return nil
	}
	return s.stillOver(ctx, tenantID, "", userID)
}

// keepOut records that a company removed somebody who has nothing in it, so that its domain does not let them in once
// they have an address there.
func (s *Service) keepOut(ctx context.Context, tenantID string, u identity.User) error {
	return s.changes(ctx, func(ctx context.Context) error {
		if _, err := s.d.People.Lock(ctx, u.ID); err != nil {
			return fmt.Errorf("locking an account: %w", err)
		}
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		if err := s.mayRemove(ctx, tenantID, u.ID); err != nil {
			return err
		}
		theirs, err := s.isTheirs(ctx, tenantID, u)
		if err != nil {
			return err
		}
		if theirs { // They came in a moment ago, and there is something to end now.
			return companyChanging()
		}
		if err := s.d.MemberRemovals.Record(ctx, identity.ProjectOf(ctx).ID, tenantID, u.ID, s.now()); err != nil {
			return fmt.Errorf("keeping that a company removed somebody: %w", err)
		}
		return nil
	})
}

// isTheirs says whether a company has anything of an account's to end: a place, an address on its domains, or the
// account itself.
func (s *Service) isTheirs(ctx context.Context, tenantID string, u identity.User) (bool, error) {
	if u.ManagedByTenantID == tenantID {
		return true, nil
	}
	place, err := s.Place(ctx, tenantID, u.ID)
	if err != nil {
		return false, fmt.Errorf("reading a place: %w", err)
	}
	if place != nil {
		return true, nil
	}
	names, err := s.oursOf(ctx, tenantID, u.ID)
	return len(names) > 0, err
}

// lockAccount locks an account until the transaction ends, or returns nil where there is none.
func (s *Service) lockAccount(ctx context.Context, userID string) (*identity.User, error) {
	accounts, err := s.d.People.Lock(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("locking an account: %w", err)
	}
	if len(accounts) == 0 {
		return nil, nil //nolint:nilnil // No account is an answer, and no failure.
	}
	return &accounts[0], nil
}

// notThemself refuses a call that only somebody else may make about a member.
func notThemself(ctx context.Context, userID string) error {
	if identity.CallerOf(ctx).UserID == userID {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.MemberIsCaller, "You cannot do this to your own place.")
	}
	return nil
}
