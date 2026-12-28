package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// held is what a change to a place read and keeps as it is until its transaction ends.
type held struct {
	company identity.Tenant
	rule    identity.TenantRule
	// controller is the other company that verified the domain of the address the place is to hang on, or nil.
	controller *identity.Controller
	// controls is the id of whichever company verified that domain, this one too, or empty.
	controls string
}

// Join gives somebody a place in a company. Joining twice is joining once, and never lowers a role. A place that was
// paused comes back with what it had, on the new address. One an admin suspended stays suspended. Somebody the company
// removed, or whose place reached its end, is let in again by anything but its domain. One who was suspended by a person
// when their place ended is let in by a person only, not by the company's directory or its own sign-in.
func (s *Service) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	return s.give(ctx, p, false)
}

// give is Join. closedToo gives a place in a company that is suspended too, which only the product's staff do, so that
// it has somebody to answer for it before it opens again.
func (s *Service) give(ctx context.Context, p identity.NewPlace, closedToo bool) (identity.TenantMembership, error) {
	if p.TenantID == "" || p.UserID == "" || p.Source == "" || p.Role == "" {
		return identity.TenantMembership{}, errors.New("a place to give lacks its company, its account, its source or its role")
	}
	hold := s.hold
	if closedToo {
		hold = s.holdAny
	}
	var given identity.TenantMembership
	err := s.changes(ctx, func(ctx context.Context) error {
		domain, err := s.comer(ctx, p)
		if err != nil {
			return err
		}
		h, err := hold(ctx, p.TenantID, domain)
		if err != nil {
			return err
		}
		if err := s.letIn(ctx, h, p); err != nil {
			return err
		}
		given, err = s.place(ctx, h, p)
		return err
	})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	return given, nil
}

// comer locks the account that gets a place, and returns the domain of the address the place is to hang on. A place of
// a non-human identity hangs on none.
func (s *Service) comer(ctx context.Context, p identity.NewPlace) (domain string, err error) {
	ids, err := s.holdHuman(ctx, p.UserID)
	if err != nil || p.IdentifierID == "" {
		return "", err
	}
	at := slices.IndexFunc(ids, func(i identity.Identifier) bool { return i.ID == p.IdentifierID })
	if at < 0 {
		return "", errors.New("a place was to hang on an identifier that is not the account's")
	}
	if state := ids[at].State; state != identity.IdentifierActive && state != identity.IdentifierUnproved {
		return "", fmt.Errorf("a place was to hang on an identifier that is %s", state)
	}
	return ids[at].Domain, nil
}

// holdHuman locks an account and returns its live identifiers. An account that was merged into another gets nothing
// any more: whoever holds it has the other.
func (s *Service) holdHuman(ctx context.Context, userID string) ([]identity.Identifier, error) {
	people, err := s.d.People.Lock(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("locking an account: %w", err)
	}
	if len(people) == 0 {
		return nil, errors.New("there is no account for a place to be of")
	}
	if people[0].MergedIntoUserID != "" {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountMerged,
			"This account was merged into another one.")
	}
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	return ids, nil
}

// letIn refuses a place that the company's rule, the company that controls the address, or an admin's earlier word
// does not let somebody have.
func (s *Service) letIn(ctx context.Context, h held, p identity.NewPlace) error {
	if p.Role == identity.RoleGuest && !h.rule.GuestsAllowed {
		return guestsNotTaken()
	}
	if !letElsewhere(h.controller, p.TenantID) {
		return notLetElsewhere()
	}
	removal, err := s.removal(ctx, p.TenantID, p.UserID)
	switch {
	case err != nil:
		return err
	case removal == nil:
		return nil
	case p.Source == sourceDomain:
		return identity.Refuse(connect.CodePermissionDenied, refusal.MemberRemoved,
			"This organization removed this account, so its domain alone does not let it in. Ask one of its admins for an invitation.")
	case removal.NeedsAdmin && (p.Source == identity.ByDirectory || p.Source == identity.BySignIn):
		return adminsWordOnly()
	}
	return nil
}

// removal returns what a company keeps of somebody it removed and did not let in since, or nil.
func (s *Service) removal(ctx context.Context, tenantID, userID string) (*store.MemberRemoval, error) {
	removal, err := s.d.MemberRemovals.Of(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("reading who a company removed: %w", err)
	}
	return removal, nil
}

// place writes the place p gives, over the one there is. The account and the company are held, so nobody else can have
// added one meanwhile.
func (s *Service) place(ctx context.Context, h held, p identity.NewPlace) (identity.TenantMembership, error) {
	was, err := s.lockPlace(ctx, p.TenantID, p.UserID)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	now := s.now()
	next, change, err := joined(was, p, guestEnd(h.rule, p.Role, p.EndsAtMs, now), now)
	if err != nil || change == "" {
		return next, err
	}
	projectID := identity.ProjectOf(ctx).ID
	if change == changeJoined || next.Role != was.Role {
		next.RoleGrantedBy = identity.CallerOf(ctx).By()
	}
	if was == nil {
		next.ProjectID = projectID
		added, err := s.d.Memberships.Insert(ctx, next)
		if err != nil {
			return identity.TenantMembership{}, fmt.Errorf("adding a place in a company: %w", err)
		}
		if !added {
			return identity.TenantMembership{}, errors.New("somebody got a place in a company while their account was held")
		}
	} else if err := s.rewrite(ctx, next, was.Status); err != nil {
		return identity.TenantMembership{}, err
	}
	if p.Source != sourceDomain {
		if _, err := s.d.MemberRemovals.Clear(ctx, projectID, p.TenantID, p.UserID); err != nil {
			return identity.TenantMembership{}, fmt.Errorf("forgetting that a company removed somebody: %w", err)
		}
	}
	var details map[string]string
	switch change {
	case changeRole:
		details = roleFromTo(*was, next)
		if err := s.recheck(ctx, next); err != nil {
			return identity.TenantMembership{}, err
		}
	case changeMoved:
		details = movedFromTo(*was, next)
	}
	return next, s.news(ctx, was, next, change, details)
}

// Move makes a place hang on another of the person's own addresses. Whoever calls it has decided that the place may
// move: the person where the company's rule takes the address, or the company that gave it.
//
// A suspended place moves too, and stays suspended: a directory changes the address of somebody it switched off, and
// the new one is switched off with it.
func (s *Service) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	return s.changes(ctx, func(ctx context.Context) error {
		ids, err := s.holdHuman(ctx, userID)
		if err != nil {
			return err
		}
		to := carrier(ids, identifierID)
		if to == nil {
			return addressNotOwn()
		}
		h, err := s.hold(ctx, tenantID, to.Domain)
		if err != nil {
			return err
		}
		place, err := s.lockPlace(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if place == nil || place.Status != identity.PlaceActive && place.Status != identity.PlaceSuspended {
			return placeUnknown()
		}
		if on := *to; !on.Stands(h.controls) {
			// One that is switched off carries a place that is suspended, where it stood before.
			on.State = identity.IdentifierActive
			if place.Status != identity.PlaceSuspended || to.State != identity.IdentifierSuspended || !on.Stands(h.controls) {
				return addressNotOwn()
			}
		}
		if !letElsewhere(h.controller, tenantID) {
			return notLetElsewhere()
		}
		if place.IdentifierID == to.ID && place.AskedIdentifierID == "" {
			return nil
		}
		next := *place
		next.IdentifierID, next.AskedIdentifierID, next.UpdatedAtMs = to.ID, "", s.now()
		if err := s.rewrite(ctx, next, place.Status); err != nil {
			return err
		}
		return s.news(ctx, place, next, changeMoved, movedFromTo(*place, next))
	})
}

// Pause stops every active place that which names, and says how many it stopped. Each keeps its role, its duties and
// its source, so that it comes back as it was. The last active owner of a company is never paused: that place goes on
// without its address until its holder moves it to another.
func (s *Service) Pause(ctx context.Context, which identity.Places, reason string) (int, error) {
	return s.each(ctx, which, reason, func(ctx context.Context, places []identity.TenantMembership) (int, error) {
		paused := 0
		for _, place := range places {
			if place.Status != identity.PlaceActive {
				continue
			}
			done, err := s.pause(ctx, place, reason)
			if err != nil {
				return 0, err
			}
			if done {
				paused++
			}
		}
		return paused, nil
	})
}

// pause pauses one active place, and says no where its holder is the last owner of the company.
func (s *Service) pause(ctx context.Context, place identity.TenantMembership, reason string) (bool, error) {
	last, err := s.lastOwner(ctx, place)
	if err != nil {
		return false, err
	}
	if last {
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.d.Log).Info("last_owner_not_paused", zap.String("reason", reason),
				zap.String("tenant_id", place.TenantID), zap.String("user_id", place.UserID))
		})
		return false, nil
	}
	was := place.Status
	place.Status, place.PausedReason, place.UpdatedAtMs = identity.PlacePaused, reason, s.now()
	if err := s.rewrite(ctx, place, was); err != nil {
		return false, err
	}
	if err := s.shut(ctx, place, shutPaused); err != nil {
		return false, err
	}
	return true, s.news(ctx, &place, place, changePaused, map[string]string{"reason": reason})
}

// pauseGone pauses every place that hangs on an identifier which an account lost by what was done at one company, there
// and elsewhere, and says how many.
func (s *Service) pauseGone(ctx context.Context, tenantID, identifierID string) (int, error) {
	here, err := s.Pause(ctx, identity.Places{IdentifierID: identifierID, TenantID: tenantID}, pausedTakenBack)
	if err != nil {
		return 0, err
	}
	elsewhere, err := s.Pause(ctx, identity.Places{IdentifierID: identifierID, NotTenantID: tenantID}, pausedTakenBack)
	return here + elsewhere, err
}

// Restore opens again the places that which names and that were paused for this reason, and says how many. A place whose
// address does not sign in now stays paused, and so does one its holder moved to another address meanwhile.
//
// What the pause ended stays ended: visits and app sessions begin again when the person enters.
func (s *Service) Restore(ctx context.Context, which identity.Places, reason string) (int, error) {
	return s.each(ctx, which, reason, func(ctx context.Context, places []identity.TenantMembership) (int, error) {
		restored := 0
		of := map[string][]identity.Identifier{}
		for _, place := range places {
			if place.Status != identity.PlacePaused || place.PausedReason != reason {
				continue
			}
			ids, read := of[place.UserID]
			if !read {
				var err error
				if ids, err = s.d.People.Of(ctx, place.UserID); err != nil {
					return 0, fmt.Errorf("reading the identifiers of an account: %w", err)
				}
				of[place.UserID] = ids
			}
			done, err := s.restore(ctx, place, ids)
			if err != nil {
				return 0, err
			}
			if done {
				restored++
			}
		}
		return restored, nil
	})
}

// restore opens one paused place, and says no where it stays paused. One that reached its end meanwhile is paused for
// that from now on, so that nobody opens it with the address.
func (s *Service) restore(ctx context.Context, place identity.TenantMembership, ids []identity.Identifier) (bool, error) {
	signsIn := func(i identity.Identifier) bool {
		return i.ID == place.IdentifierID && i.State == identity.IdentifierActive
	}
	if place.IdentifierID != "" && !slices.ContainsFunc(ids, signsIn) {
		return false, nil
	}
	now := s.now()
	ended := pastEnd(place, now)
	if ended && place.PausedReason == pausedEnded {
		return false, nil
	}
	was, change, details := place.Status, changeRestored, map[string]string(nil)
	if ended {
		place.PausedReason = pausedEnded
		change, details = changePaused, map[string]string{"reason": pausedEnded}
	} else {
		place.Status, place.PausedReason = identity.PlaceActive, ""
	}
	place.UpdatedAtMs = now
	if err := s.rewrite(ctx, place, was); err != nil {
		return false, err
	}
	return !ended, s.news(ctx, &place, place, change, details)
}

// each runs do in a transaction with the places that which names, all locked, and returns the number it answers. Their
// companies are locked first, so the number of owners of each cannot change. A caller that holds the person's account
// knows that no place was added between the two reads. Without it, a place in a company that is not held is left out.
//
// The company that which leaves out is the one the call was made for. The others learn what became of a place of
// theirs, and not who called, from where or why: that is written as work nobody asked for.
func (s *Service) each(ctx context.Context, which identity.Places, reason string,
	do func(ctx context.Context, places []identity.TenantMembership) (int, error),
) (int, error) {
	if !slices.Contains([]string{pausedTakenBack, pausedSwitched, pausedNotTaken, pausedEnded}, reason) {
		return 0, fmt.Errorf("a place is not paused for %q", reason)
	}
	if which.NotTenantID != "" {
		ctx = identity.WithCaller(ctx, identity.Caller{})
	}
	changed := 0
	err := s.changes(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		companies, err := s.d.Memberships.TenantIDs(ctx, projectID, which)
		if err != nil {
			return fmt.Errorf("reading which companies places are in: %w", err)
		}
		if len(companies) == 0 {
			return nil
		}
		if _, err := s.d.Companies.Lock(ctx, companies...); err != nil {
			return fmt.Errorf("locking companies: %w", err)
		}
		places, err := s.d.Memberships.Lock(ctx, projectID, which)
		if err != nil {
			return fmt.Errorf("locking places: %w", err)
		}
		changed, err = do(ctx, slices.DeleteFunc(places, func(place identity.TenantMembership) bool {
			return !slices.Contains(companies, place.TenantID)
		}))
		return err
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// End ends a place for good. The row goes, and what is kept is that somebody was removed, and whether only an admin's
// word brings them back. They are in none of the company's groups any more, so whoever comes back begins without them.
// The last active owner of a company stays, unless the account can sign in no more, as when it is being closed. Ending
// a place that is not there is no error.
//
// What the person's non-human identities may do in the company ends with it. The keys they added to its own identities
// are revoked here only where the account can sign in no more. Otherwise whoever ends the place calls NonHumans.Left
// in the same transaction, as only they are told how many.
func (s *Service) End(ctx context.Context, tenantID, userID string) error {
	return s.changes(ctx, func(ctx context.Context) error {
		people, err := s.d.People.Lock(ctx, userID)
		if err != nil {
			return fmt.Errorf("locking an account: %w", err)
		}
		companies, err := s.d.Companies.Lock(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		if len(people) == 0 || len(companies) == 0 {
			return nil
		}
		rule, err := s.d.Rules.Hold(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("holding the rule of a company: %w", err)
		}
		place, err := s.lockPlace(ctx, tenantID, userID)
		if err != nil || place == nil {
			return err
		}
		return s.end(ctx, rule, *place, people[0])
	})
}

func (s *Service) end(ctx context.Context, rule identity.TenantRule, place identity.TenantMembership, u identity.User) error {
	signsIn := identity.StatusCanSignIn(u.Status)
	if err := s.keepsOwner(ctx, place); err != nil {
		return err
	}
	change := changeRemoved
	switch {
	case !signsIn:
		// The account is closed, which is no company's doing: whoever closed it may belong to another one.
		change, ctx = changeClosed, identity.WithCaller(ctx, identity.Caller{})
	case identity.CallerOf(ctx).UserID == u.ID:
		change = changeLeft
	}
	// Who is told, and at which address, is read from the place, so the news comes before it goes.
	if err := s.news(ctx, &place, place, change, nil); err != nil {
		return err
	}
	deleted, err := s.d.Memberships.Delete(ctx, place.ProjectID, place.ID)
	if err != nil {
		return fmt.Errorf("deleting a place: %w", err)
	}
	if !deleted {
		return errors.New("a place went while it was held")
	}
	if signsIn {
		if err := s.keepRemoved(ctx, rule, place); err != nil {
			return err
		}
	}
	if err := s.shut(ctx, place, shutLeft); err != nil {
		return err
	}
	if err := s.d.AppLines.DropHuman(ctx, place.TenantID, place.UserID); err != nil {
		return fmt.Errorf("taking somebody off the apps of a company: %w", err)
	}
	if err := s.d.Groups.LeaveAll(ctx, place.TenantID, place.UserID); err != nil {
		return fmt.Errorf("taking somebody out of the groups of a company: %w", err)
	}
	if err := s.d.Asks.TakeBack(ctx, place.UserID, place.TenantID); err != nil {
		return fmt.Errorf("taking back what somebody asked a company for: %w", err)
	}
	if err := s.recheck(ctx, place); err != nil {
		return err
	}
	return s.leaves(ctx, place, u)
}

// keepRemoved keeps that the place of somebody who can sign in ended. It is asked before they are out of the company's
// groups.
func (s *Service) keepRemoved(ctx context.Context, rule identity.TenantRule, place identity.TenantMembership) error {
	needsAdmin, err := s.needsAdmin(ctx, rule, place)
	if err != nil {
		return err
	}
	record := s.d.MemberRemovals.Record
	if needsAdmin {
		record = s.d.MemberRemovals.RecordNeedsAdmin
	}
	if err := record(ctx, place.ProjectID, place.TenantID, place.UserID, s.now()); err != nil {
		return fmt.Errorf("keeping that a company removed somebody: %w", err)
	}
	return nil
}

// needsAdmin says whether only an admin's word brings somebody back whose place ends now: a person has them suspended, or
// they are in a group, made by hand, that the company's rule names. They would shake off either by leaving and coming
// back otherwise. A group of the company's directory does not count, as the directory puts them in it again.
func (s *Service) needsAdmin(ctx context.Context, rule identity.TenantRule, place identity.TenantMembership) (bool, error) {
	if place.Status == identity.PlaceSuspended && place.SuspendedBy != identity.SuspendedByDirectory {
		return true, nil
	}
	ruled, err := door.GroupsRuled(rule)
	if err != nil {
		return false, fmt.Errorf("reading the groups a company has rules for: %w", err)
	}
	if len(ruled) == 0 {
		return false, nil
	}
	groups, err := s.d.Groups.OfUser(ctx, place.UserID)
	if err != nil {
		return false, fmt.Errorf("reading the groups an account is in: %w", err)
	}
	return slices.ContainsFunc(groups, func(group store.Group) bool {
		return group.TenantID == place.TenantID && !group.ByDirectory && slices.Contains(ruled, group.ID)
	}), nil
}

// leaves ends what somebody whose place ended had running in the company without them. For a non-human identity that
// is its own sessions there.
func (s *Service) leaves(ctx context.Context, place identity.TenantMembership, u identity.User) error {
	if u.IsNonHumanIdentity() {
		if err := s.d.NonHumans.Stopped(ctx, place.TenantID, place.UserID); err != nil {
			return fmt.Errorf("ending what a non-human identity did in a company: %w", err)
		}
		return nil
	}
	if err := s.d.NonHumans.Owned(ctx, place.TenantID, place.UserID); err != nil {
		return fmt.Errorf("stopping the non-human identities of somebody who left: %w", err)
	}
	if identity.StatusCanSignIn(u.Status) {
		return nil
	}
	if _, err := s.d.NonHumans.Left(ctx, place.TenantID, place.UserID); err != nil {
		return fmt.Errorf("revoking the keys of an account that is closed: %w", err)
	}
	return nil
}

// Stop suspends one place on a person's word and keeps all it had. Only a person opens it again, and never the
// company's directory. Stopping one that a person stopped changes nothing.
func (s *Service) Stop(ctx context.Context, tenantID, userID string) error {
	return s.stop(ctx, tenantID, userID, identity.SuspendedByPerson)
}

// stop suspends one place on the word of by, a person or the company's directory. A place that was paused keeps why it
// was, so that lifting the suspension leaves it paused.
func (s *Service) stop(ctx context.Context, tenantID, userID, by string) error {
	return s.changes(ctx, func(ctx context.Context) error {
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		place, err := s.lockPlace(ctx, tenantID, userID)
		switch {
		case err != nil:
			return err
		case !takesPart(place):
			return placeUnknown()
		case place.Status == identity.PlaceSuspended:
			return s.stopToo(ctx, *place, by)
		}
		if err := s.keepsOwner(ctx, *place); err != nil {
			return err
		}
		next := *place
		next.Status, next.SuspendedBy, next.UpdatedAtMs = identity.PlaceSuspended, by, s.now()
		if err := s.rewrite(ctx, next, place.Status); err != nil {
			return err
		}
		if err := s.shut(ctx, next, shutSuspended); err != nil {
			return err
		}
		return s.news(ctx, place, next, changeSuspended, nil)
	})
}

// stopToo keeps that a person suspended somebody whom the directory had suspended already, so that the directory does not
// let them in again. Any other suspension of a suspended place changes nothing. The place stays as shut as it was, so
// only the audit list hears of it.
func (s *Service) stopToo(ctx context.Context, place identity.TenantMembership, by string) error {
	if by != identity.SuspendedByPerson || place.SuspendedBy != identity.SuspendedByDirectory {
		return nil
	}
	place.SuspendedBy, place.UpdatedAtMs = by, s.now()
	if err := s.rewrite(ctx, place, place.Status); err != nil {
		return err
	}
	return s.news(ctx, &place, place, changeSuspendedToo, nil)
}

// SetRole gives a place another role, or an admin's place other duties: none are all of them. The last active owner
// keeps the role. What the old role alone opened ends. A place that is suspended or paused gets the role and stays as
// it is.
//
// It works in a company that is suspended too, as the product's staff put owners right there.
func (s *Service) SetRole(ctx context.Context, tenantID, userID, role string, duties []string) (identity.TenantMembership, error) {
	duties, err := readRole(role, duties)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	var given identity.TenantMembership
	err = s.changes(ctx, func(ctx context.Context) error {
		h, err := s.holdAny(ctx, tenantID, "")
		if err != nil {
			return err
		}
		place, err := s.lockPlace(ctx, tenantID, userID)
		switch {
		case err != nil:
			return err
		case !takesPart(place):
			return placeUnknown()
		case place.Role == role && slices.Equal(slices.Sorted(slices.Values(place.Duties)), duties):
			given = *place
			return nil
		}
		if role != identity.RoleOwner {
			if err := s.keepsOwner(ctx, *place); err != nil {
				return err
			}
		}
		now := s.now()
		given = *place
		given.Role, given.Duties, given.RoleGrantedBy = role, duties, identity.CallerOf(ctx).By()
		given.UpdatedAtMs = now
		switch {
		case place.Role == role:
		case role != identity.RoleGuest && place.Role != identity.RoleGuest:
		case role == identity.RoleGuest && !h.rule.GuestsAllowed:
			return guestsNotTaken()
		case role == identity.RoleGuest:
			given = endingAt(given, guestEnd(h.rule, role, 0, now), now)
		default:
			given = endingAt(given, 0, 0)
		}
		if err := s.rewrite(ctx, given, place.Status); err != nil {
			return err
		}
		return s.roleChanged(ctx, *place, given)
	})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	return given, nil
}

// readRole returns duties sorted, each once. A role or a duty nobody knows is a fault, as the caller has read the
// request.
func readRole(role string, duties []string) ([]string, error) {
	if !slices.Contains(ranks, role) {
		return nil, fmt.Errorf("there is no role %q in a company", role)
	}
	if len(duties) > 0 && role != identity.RoleAdmin {
		return nil, fmt.Errorf("duties were given with the role %s", role)
	}
	known := []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}
	read := make([]string, 0, len(duties))
	for _, duty := range known {
		if slices.Contains(duties, duty) {
			read = append(read, duty)
		}
	}
	if slices.ContainsFunc(duties, func(duty string) bool { return !slices.Contains(known, duty) }) {
		return nil, errors.New("an admin was given a duty that is none")
	}
	slices.Sort(read)
	return read, nil
}

// roleChanged ends what the old role alone opened, and writes the news.
func (s *Service) roleChanged(ctx context.Context, was, place identity.TenantMembership) error {
	if was.Role == identity.RoleOwner {
		if err := s.d.Rules.Leaves(ctx, place.TenantID, place.UserID); err != nil {
			return fmt.Errorf("taking an owner off those who come in past a rule: %w", err)
		}
	}
	// The keys of somebody who is out already enter nothing, and the company's admins were told.
	if place.Status == identity.PlaceActive && tendsIdentities(was) && !tendsIdentities(place) {
		if err := s.d.NonHumans.Stopped(ctx, place.TenantID, place.UserID); err != nil {
			return fmt.Errorf("stopping the keys of somebody without the duty: %w", err)
		}
	}
	if err := s.recheck(ctx, place); err != nil {
		return err
	}
	return s.news(ctx, &was, place, changeRole, roleFromTo(was, place))
}

// tendsIdentities says whether a place lets its holder add keys to the company's own non-human identities.
func tendsIdentities(place identity.TenantMembership) bool {
	return place.Role == identity.RoleOwner ||
		place.Role == identity.RoleAdmin && (len(place.Duties) == 0 || slices.Contains(place.Duties, identity.DutyNonHuman))
}

// recheck ends the app sessions of somebody that would not open now that their place, their role or their groups are
// others.
func (s *Service) recheck(ctx context.Context, place identity.TenantMembership) error {
	if _, err := s.d.Apps.Recheck(ctx, place.ProjectID, place.UserID, shutChanged); err != nil {
		return fmt.Errorf("asking the apps of somebody again: %w", err)
	}
	return nil
}

// Hold keeps a company and its rule as they are until the transaction ends, and returns the rule. It refuses a company
// that is suspended or not there. The non-human area brings an identity into a company under it.
func (s *Service) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	h, err := s.hold(ctx, tenantID, "")
	return h.rule, err
}

// Removed says whether a company took somebody out and has not let them in since.
func (s *Service) Removed(ctx context.Context, tenantID, userID string) (bool, error) {
	return s.d.MemberRemovals.Has(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
}

// hold is holdAny for a change that a suspended company must not get: nobody comes into one. It is refused in the words
// for a company that is not there.
func (s *Service) hold(ctx context.Context, tenantID, domain string) (held, error) {
	h, err := s.holdAny(ctx, tenantID, domain)
	if err != nil {
		return held{}, err
	}
	if h.company.Status == companySuspended {
		return held{}, companyUnknown()
	}
	return h, nil
}

// holdAny locks a company, and the one that controls domain where that is another, each with its rule, and returns
// them. What it returns stays true until the transaction ends.
func (s *Service) holdAny(ctx context.Context, tenantID, domain string) (held, error) {
	before, err := s.controller(ctx, domain)
	if err != nil {
		return held{}, err
	}
	ids := []string{tenantID}
	if before != nil && before.TenantID != tenantID {
		ids = append(ids, before.TenantID)
	}
	companies, err := s.d.Companies.Lock(ctx, ids...)
	if err != nil {
		return held{}, fmt.Errorf("locking companies: %w", err)
	}
	at := slices.IndexFunc(companies, func(company identity.Tenant) bool { return company.ID == tenantID })
	if at < 0 {
		return held{}, companyUnknown()
	}
	// The companies come in the order of their ids, which is the one their rules are held in too.
	rules := make(map[string]identity.TenantRule, len(companies))
	for _, company := range companies {
		if rules[company.ID], err = s.d.Rules.Hold(ctx, company.ID); err != nil {
			return held{}, fmt.Errorf("holding the rule of a company: %w", err)
		}
	}
	now, err := s.controller(ctx, domain)
	if err != nil {
		return held{}, err
	}
	if controllerID(now) != controllerID(before) {
		// The domain went to another company meanwhile, and that one is not locked.
		return held{}, companyChanging()
	}
	h := held{company: companies[at], rule: rules[tenantID], controls: controllerID(now)}
	if now != nil && now.TenantID != tenantID {
		other := *now
		other.Rule = rules[now.TenantID]
		h.controller = &other
	}
	return h, nil
}

// controller returns the company that verified a domain, or nil.
func (s *Service) controller(ctx context.Context, domain string) (*identity.Controller, error) {
	if domain == "" {
		return nil, nil //nolint:nilnil // A place without an address on a domain is under no other company.
	}
	c, err := s.d.Rules.Controller(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("reading who controls a domain: %w", err)
	}
	return c, nil
}

// stands says whether an identifier counts as its account's now, by the company that controls its domain.
func (s *Service) stands(ctx context.Context, i identity.Identifier) (bool, error) {
	c, err := s.controller(ctx, i.Domain)
	return err == nil && i.Stands(controllerID(c)), err
}

func controllerID(c *identity.Controller) string {
	if c == nil {
		return ""
	}
	return c.TenantID
}

// lockPlace locks somebody's place in a company, whatever its state, and returns it, or nil without one. The company
// is locked before.
func (s *Service) lockPlace(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	places, err := s.d.Memberships.Lock(ctx, identity.ProjectOf(ctx).ID, identity.Places{TenantID: tenantID, UserID: userID})
	if err != nil {
		return nil, fmt.Errorf("locking a place: %w", err)
	}
	if len(places) == 0 {
		return nil, nil //nolint:nilnil // Somebody without a place in the company is an answer.
	}
	return &places[0], nil
}

// takesPart says whether a place is one the company's people see: one that waits or lapsed is not.
func takesPart(place *identity.TenantMembership) bool {
	return place != nil && place.Status != identity.PlacePending && place.Status != identity.PlaceInactive
}

// rewrite writes a changed place over the one that was read with the status was.
func (s *Service) rewrite(ctx context.Context, place identity.TenantMembership, was string) error {
	written, err := s.d.Memberships.Update(ctx, place, was)
	if err != nil {
		return fmt.Errorf("changing a place: %w", err)
	}
	if !written {
		return companyChanging()
	}
	return nil
}

// lastOwner says whether a company would have nobody to answer for it without this place. The company is locked.
func (s *Service) lastOwner(ctx context.Context, place identity.TenantMembership) (bool, error) {
	if place.Status != identity.PlaceActive || place.Role != identity.RoleOwner {
		return false, nil
	}
	owners, err := s.d.Memberships.Owners(ctx, place.ProjectID, place.TenantID, s.now())
	if err != nil {
		return false, fmt.Errorf("reading the owners of a company: %w", err)
	}
	return onlyOwner(owners, place.UserID), nil
}

// keepsOwner refuses a change that takes the last owner from a company.
func (s *Service) keepsOwner(ctx context.Context, place identity.TenantMembership) error {
	last, err := s.lastOwner(ctx, place)
	if err != nil {
		return err
	}
	if last {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner,
			"An organization always has an owner who can sign in, and this is the last one. Make somebody else an owner first.")
	}
	return nil
}

// shut ends what a place opened, when the place stops: visits, app sessions, the way in past the company's rule, and
// what the person's keys and non-human identities did there. why is a reason an app session keeps. It is called once
// the place was written or deleted, as whoever reads it then has to find it so.
//
// The person's session and every other company stay as they are. A token of this company runs out within its few
// minutes. For somebody who left, the keys are not stopped but revoked, which End and its callers see to.
func (s *Service) shut(ctx context.Context, place identity.TenantMembership, why string) error {
	which := identity.Which{ProjectID: place.ProjectID, TenantID: place.TenantID, UserID: place.UserID}
	if _, err := s.d.Apps.End(ctx, which, why); err != nil {
		return fmt.Errorf("ending the app sessions of a place: %w", err)
	}
	if _, err := s.d.Visits.EndPlace(ctx, place.ID); err != nil {
		return fmt.Errorf("ending the visits of a place: %w", err)
	}
	if place.Role == identity.RoleOwner {
		if err := s.d.Rules.Leaves(ctx, place.TenantID, place.UserID); err != nil {
			return fmt.Errorf("taking an owner off those who come in past a rule: %w", err)
		}
	}
	if why == shutLeft {
		return nil
	}
	if err := s.d.NonHumans.Stopped(ctx, place.TenantID, place.UserID); err != nil {
		return fmt.Errorf("stopping what somebody's keys and identities did in a company: %w", err)
	}
	return nil
}

// news writes the event of a changed place, where there is one, and its line in the company's audit list. was is the
// place before, or nil for a new one. The messages that go with an event are sent by Events.
func (s *Service) news(
	ctx context.Context, was *identity.TenantMembership, place identity.TenantMembership, change string, details map[string]string,
) error {
	event, line, err := placeNews(was, place, change, details)
	if err != nil {
		return err
	}
	if event.Type != "" {
		if err := s.d.Events.Write(ctx, event); err != nil {
			return fmt.Errorf("writing the event of a place: %w", err)
		}
	}
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of a place: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("member_changed", zap.String("change", change),
			zap.String("tenant_id", place.TenantID), zap.String("user_id", place.UserID),
			zap.String("role", place.Role), zap.String("status", place.Status))
	})
	return nil
}

// placeEvents are the events a product hears of a changed place, by the change. It hears nothing of any other.
var placeEvents = map[string]string{
	changeJoined:    "member.joined",
	changePaused:    "member.paused",
	changeRestored:  "member.restored",
	changeSuspended: "member.suspended",
	changeRemoved:   "member.removed",
	changeLeft:      "member.removed",
	changeClosed:    "member.ended",
}

// placeNews says what a changed place is told as: the event a product hears, with an empty type where it hears nothing,
// and the line of the company's audit list. Neither has an address: an identifier is named by its id.
func placeNews(
	was *identity.TenantMembership, place identity.TenantMembership, change string, details map[string]string,
) (identity.Event, identity.AuditEvent, error) {
	kind := placeEvents[change]
	if change == changePaused && details["reason"] == pausedEnded {
		kind = "member.ended"
	}
	changes, err := placeChanges(was, place, change)
	if err != nil {
		return identity.Event{}, identity.AuditEvent{}, err
	}
	said := map[string]any{}
	for name, value := range details {
		said[name] = value
	}
	said["change"], said["role"], said["status"] = change, place.Role, place.Status
	if len(changes) > 0 {
		said["changes"] = changes
	}
	written, err := json.Marshal(said)
	if err != nil {
		return identity.Event{}, identity.AuditEvent{}, fmt.Errorf("writing what became of a place: %w", err)
	}
	return identity.Event{
		Type: kind, ProjectID: place.ProjectID, TenantID: place.TenantID, UserID: place.UserID, Role: place.Role,
	}, identity.AuditEvent{
		ProjectID: place.ProjectID, TenantID: place.TenantID, EventType: "member_changed", Target: place.UserID,
		Success: true, Details: written,
	}, nil
}

// placeChanges lists what a change did to the settings of a place, by the names of the contract. The address it hangs on
// is only named, never shown. A place that somebody comes back to begins anew.
func placeChanges(was *identity.TenantMembership, place identity.TenantMembership, change string) ([]identity.AuditChange, error) {
	before, after := map[string]any(nil), placeSettings(place)
	if was != nil {
		before = placeSettings(*was)
	}
	switch change {
	case changeJoined:
		before = nil
	case changeRemoved, changeLeft, changeClosed:
		after = nil
	}
	changes, err := identity.ChangesBetween(before, after, "through")
	if err != nil {
		return nil, fmt.Errorf("listing what changed of a place: %w", err)
	}
	return changes, nil
}

func placeSettings(place identity.TenantMembership) map[string]any {
	settings := map[string]any{"role": place.Role}
	if place.Role == identity.RoleAdmin {
		settings["duties"] = place.Duties
	}
	if place.EndsAtMs != 0 {
		settings["ends_at"] = time.UnixMilli(place.EndsAtMs).UTC().Format(time.RFC3339Nano)
	}
	if place.IdentifierID != "" {
		settings["through"] = place.IdentifierID
	}
	return settings
}

// movedFromTo and roleFromTo are what the audit list says of a place that hangs on another identifier, and of one with
// another role.
func movedFromTo(was, place identity.TenantMembership) map[string]string {
	return map[string]string{"from": was.IdentifierID, "to": place.IdentifierID}
}

func roleFromTo(was, place identity.TenantMembership) map[string]string {
	return map[string]string{"from": was.Role, "to": place.Role, "duties": strings.Join(place.Duties, ",")}
}

// joined works out the place somebody has after being given p, from the one they have now, and which change that is. An
// empty change says that nothing is different. endsAtMs is the end a guest gets.
//
// The project of a new place, and who gave a role, are for the caller to fill in.
func joined(place *identity.TenantMembership, p identity.NewPlace, endsAtMs, nowMs int64) (identity.TenantMembership, string, error) {
	switch {
	case place == nil:
		return newlyBegun(identity.TenantMembership{ID: identity.NewID(), CreatedAtMs: nowMs}, p, endsAtMs, nowMs), changeJoined, nil
	case !takesPart(place):
		return newlyBegun(*place, p, endsAtMs, nowMs), changeJoined, nil
	case place.Status == identity.PlaceSuspended:
		return identity.TenantMembership{}, "", identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended,
			"This account is suspended in this organization, and only one of its admins can lift that.")
	case place.Status == identity.PlaceActive && !pastEnd(*place, nowMs):
		next, change := keptOn(*place, p, nowMs)
		return next, change, nil
	case p.Source == sourceDomain && (place.PausedReason == pausedEnded || pastEnd(*place, nowMs)):
		return identity.TenantMembership{}, "", identity.Refuse(connect.CodePermissionDenied, refusal.MemberEnded,
			"The place of this account in this organization has ended. Ask one of its admins to renew it.")
	default:
		return cameBack(*place, p, endsAtMs, nowMs), changeRestored, nil
	}
}

// newlyBegun is a place that begins now. place has what stays of an earlier one: its id and its first date.
func newlyBegun(place identity.TenantMembership, p identity.NewPlace, endsAtMs, nowMs int64) identity.TenantMembership {
	return withEnd(identity.TenantMembership{
		ID: place.ID, ProjectID: place.ProjectID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: append([]string{}, p.Duties...),
		CreatedAtMs: place.CreatedAtMs, UpdatedAtMs: nowMs,
	}, p, endsAtMs, nowMs)
}

// cameBack is a place that was paused, or was over without having been paused yet, and is active again.
//
// An end that an admin set by hand stays where the person comes back by the company's domain, as nobody of the company
// was asked.
func cameBack(place identity.TenantMembership, p identity.NewPlace, endsAtMs, nowMs int64) identity.TenantMembership {
	place = ontoIdentifier(raisedBy(place, p), p)
	place.Status, place.PausedReason, place.UpdatedAtMs = identity.PlaceActive, "", nowMs
	if p.Source == sourceDomain && place.EndsAtMs > 0 && place.EndCountsFromMs == 0 {
		return place
	}
	return withEnd(place, p, endsAtMs, nowMs)
}

// keptOn is a place that is active and stays so. Only an invitation moves it, to the address it was accepted by, and
// its end stays but for a guest who becomes more.
func keptOn(place identity.TenantMembership, p identity.NewPlace, nowMs int64) (identity.TenantMembership, string) {
	next := raisedBy(place, p)
	if p.Source == sourceInvited && p.IdentifierID != "" {
		next = ontoIdentifier(next, p)
	}
	change := changeMoved
	switch {
	case next.Role != place.Role:
		change = changeRole
		if place.Role == identity.RoleGuest {
			next = endingAt(next, 0, 0)
		}
	case next.IdentifierID == place.IdentifierID && next.AskedIdentifierID == place.AskedIdentifierID && next.Source == place.Source:
		return place, ""
	}
	next.UpdatedAtMs = nowMs
	return next, change
}

// raisedBy gives a place the role of p where that is higher, with the duties p has for it.
func raisedBy(place identity.TenantMembership, p identity.NewPlace) identity.TenantMembership {
	if role := higherRole(place.Role, p.Role); role != place.Role {
		place.Role, place.Duties = role, append([]string{}, p.Duties...)
	}
	return place
}

// ontoIdentifier makes a place hang on the identifier of p. One that came from the company's domain ends when its
// address leaves the domain, so it comes from p now.
func ontoIdentifier(place identity.TenantMembership, p identity.NewPlace) identity.TenantMembership {
	place.IdentifierID, place.AskedIdentifierID = p.IdentifierID, ""
	if place.Source == sourceDomain {
		place.Source = p.Source
	}
	return place
}

// withEnd gives a place that begins, or begins again, its end: a guest's is endsAtMs, and nobody else has one. The
// days of the company's rule count from now unless p names the moment.
//
// A place that begins again keeps its first date, so its row does not say that a named moment is less than two weeks
// from now. It is marked as told then, as nobody is told that so short a place ends.
func withEnd(place identity.TenantMembership, p identity.NewPlace, endsAtMs, nowMs int64) identity.TenantMembership {
	switch {
	case place.Role != identity.RoleGuest:
		return endingAt(place, 0, 0)
	case p.EndsAtMs == 0:
		return endingAt(place, endsAtMs, nowMs)
	}
	place = endingAt(place, endsAtMs, 0)
	if endsAtMs-nowMs < toldFromMs {
		place.EndsToldAtMs = nowMs
	}
	return place
}

// pastEnd says whether a place has reached its end.
func pastEnd(place identity.TenantMembership, nowMs int64) bool {
	return place.EndsAtMs > 0 && place.EndsAtMs <= nowMs
}

// onlyOwner says whether a company would have no owner without this one. owners is what Memberships.Owners returned:
// active places of people who can sign in.
func onlyOwner(owners []string, userID string) bool {
	return len(owners) > 0 && !slices.ContainsFunc(owners, func(owner string) bool { return owner != userID })
}

// ranks are the roles in a company, the lowest first.
var ranks = []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}

// higherRole returns the higher of two roles. A word that is no role is lower than any.
func higherRole(a, b string) string {
	if slices.Index(ranks, b) > slices.Index(ranks, a) {
		return b
	}
	return a
}

// letElsewhere says whether the company that controls an address lets it be used in another company. A rule nobody can
// read lets nothing through.
func letElsewhere(c *identity.Controller, tenantID string) bool {
	if c == nil {
		return true
	}
	switch c.Rule.GuestsElsewhere {
	case identity.GuestsElsewhereAnywhere:
		return true
	case identity.GuestsElsewhereNamed:
		return slices.Contains(c.Rule.GuestsElsewhereTenantIDs, tenantID)
	default:
		return false
	}
}

// dayMs is how long a day of a company's rule is.
const dayMs = 24 * 60 * 60 * 1000

// guestEnd says when a new place ends by itself, 0 for never: for a guest the moment asked for, also where the days of
// the company's rule are over before it, or else after those days.
func guestEnd(rule identity.TenantRule, role string, askedMs, nowMs int64) int64 {
	switch {
	case role != identity.RoleGuest:
		return 0
	case askedMs > 0:
		return askedMs
	case rule.GuestsEndAfterDays > 0:
		return nowMs + int64(rule.GuestsEndAfterDays)*dayMs
	default:
		return 0
	}
}

// ourDomain returns the domain of an address where the company verified it, and the domain it stands for where it is an
// alias. Both are empty where it is not the company's. A subdomain is another domain.
func ourDomain(domains []identity.Domain, address string) (domain, standsFor string) {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return "", ""
	}
	name := emailaddr.CanonicalizeDomain(address[at+1:])
	ours := slices.IndexFunc(domains, func(d identity.Domain) bool { return d.Domain == name && d.Status == domainVerified })
	if ours < 0 {
		return "", ""
	}
	main := slices.IndexFunc(domains, func(d identity.Domain) bool { return d.ID == domains[ours].AliasOfDomainID })
	if main < 0 {
		return name, ""
	}
	return name, domains[main].Domain
}

func companyUnknown() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "You are not a member of this organization.")
}

func placeUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.MemberUnknown, "This organization has no such member.")
}

// adminsWordOnly refuses somebody whose place ended in a way that only an admin's word undoes (needsAdmin), and whom no
// admin has let in since.
func adminsWordOnly() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended,
		"This account comes back to this organization only when one of its admins lets it in. Ask one of them for a new invitation.")
}

func guestsNotTaken() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.GuestsNotTaken, "This organization takes no guests.")
}

func notLetElsewhere() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere,
		"The organization this address belongs to does not let it be used here. Use another address.")
}

func companyChanging() error {
	return identity.Refuse(connect.CodeAborted, refusal.TenantConcurrentChange,
		"Somebody else is changing this organization. Try again.")
}

// changes runs do in a transaction, and from the beginning again where it met another change.
func (s *Service) changes(ctx context.Context, do func(ctx context.Context) error) error {
	return s.d.DB.Change(ctx, companyChanging(), do)
}
