package merging

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// sourceDirectory is the source of a place that a company's directory keeps.
const sourceDirectory = "directory"

// roles are the roles of a place, the higher after the lower.
var roles = []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}

// adminDuties are what an admin may be kept to, in the order they are listed everywhere.
var adminDuties = []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}

var errPlaceMoved = errors.New("a place changed while it was locked")

// moveWhatHangs moves the places with what hangs on them: what companies wrote of the person, their groups and apps, and
// the non-human identities. It returns the places as movePlaces does, and how many identities changed hands.
//
// The places come last. One that stops reads the list of those who come in past the rule, and ends what goes on with the
// keys its holder added, so both have to name the survivor by then.
func (s *Service) moveWhatHangs(ctx context.Context, survivorID, otherID string, mine, theirs []identity.TenantMembership) (places []identity.TenantMembership, nonHumans int, err error) {
	if err := s.leaveBehind(ctx, mine, theirs); err != nil {
		return nil, 0, err
	}
	if err := s.moveRecords(ctx, survivorID, otherID); err != nil {
		return nil, 0, err
	}
	if nonHumans, err = s.moveNonHumans(ctx, survivorID, otherID); err != nil {
		return nil, 0, err
	}
	if places, err = s.movePlaces(ctx, survivorID, otherID, mine, theirs); err != nil {
		return nil, 0, err
	}
	if err := s.stayShut(ctx, survivorID, places); err != nil {
		return nil, 0, err
	}
	return places, nonHumans, nil
}

// movePlaces gives the survivor the other's place in every company, and joins the two where they had one each. It
// returns the places as they are now, one for each company of the other.
func (s *Service) movePlaces(ctx context.Context, survivorID, otherID string, mine, theirs []identity.TenantMembership) ([]identity.TenantMembership, error) {
	project, now := identity.ProjectOf(ctx).ID, s.now()
	places := make([]identity.TenantMembership, 0, len(theirs))
	var alone []string
	for _, their := range theirs {
		at := slices.IndexFunc(mine, func(m identity.TenantMembership) bool { return m.TenantID == their.TenantID })
		if at < 0 {
			alone = append(alone, their.TenantID)
			their.UserID, their.UpdatedAtMs = survivorID, now
			places = append(places, their)
			continue
		}
		place, err := s.join(ctx, mine[at], their, now)
		if err != nil {
			return nil, err
		}
		places = append(places, place)
	}
	if err := s.d.Merges.MovePlaces(ctx, project, otherID, survivorID, alone, now); err != nil {
		return nil, fmt.Errorf("moving places: %w", err)
	}
	for _, their := range theirs {
		// Every visit by a place of the other was made in a session of theirs, and those end with this merge.
		if _, err := s.d.Visits.EndPlace(ctx, their.ID); err != nil {
			return nil, fmt.Errorf("ending the visits of a place that moved: %w", err)
		}
	}
	return places, nil
}

// leaveBehind takes what hung on a place that is not in use, where the same person has one in that company that is: the
// company's groups, and the lines that open its apps to them by name. Moved to the other account they would open again
// what the company had closed. It comes before the records move, as then nobody could tell whose they were.
//
// Where the company's rule names one of those groups, only an admin lets the person in again, as when they leave: they
// would come in by the rule for everybody from then on.
func (s *Service) leaveBehind(ctx context.Context, mine, theirs []identity.TenantMembership) error {
	now := s.now()
	for _, their := range theirs {
		at := slices.IndexFunc(mine, func(m identity.TenantMembership) bool { return m.TenantID == their.TenantID })
		if at < 0 {
			continue
		}
		worse, better := mine[at], their
		switch a, b := standing(worse, now), standing(better, now); {
		case a == b:
			continue
		case a > b:
			worse, better = better, worse
		}
		loses, err := s.losesRule(ctx, worse, better.UserID)
		if err != nil {
			return err
		}
		if loses {
			if err := s.d.MemberRemovals.RecordNeedsAdmin(ctx, worse.ProjectID, worse.TenantID, worse.UserID, now); err != nil {
				return fmt.Errorf("keeping that only an admin lets somebody in again: %w", err)
			}
		}
		if err := s.d.Groups.LeaveAll(ctx, worse.TenantID, worse.UserID); err != nil {
			return fmt.Errorf("leaving the groups of a tenant: %w", err)
		}
		if err := s.d.AppLines.DropHuman(ctx, worse.TenantID, worse.UserID); err != nil {
			return fmt.Errorf("taking somebody off the apps of a tenant: %w", err)
		}
	}
	return nil
}

// losesRule says whether who has a place is in a group that the company's rule names, and their other account is not. A
// group that the company's directory sends counts too. The directory says what changes, so after a merge it would not
// put them in again by itself.
func (s *Service) losesRule(ctx context.Context, place identity.TenantMembership, otherID string) (bool, error) {
	rule, err := s.d.Rules.Of(ctx, place.TenantID)
	if err != nil {
		return false, fmt.Errorf("reading the rule of a tenant: %w", err)
	}
	ruled, err := door.GroupsRuled(rule)
	if err != nil {
		return false, fmt.Errorf("reading the groups a tenant has rules for: %w", err)
	}
	if len(ruled) == 0 {
		return false, nil
	}
	groups, err := s.d.Groups.OfUser(ctx, place.UserID)
	if err != nil {
		return false, fmt.Errorf("reading the groups an account is in: %w", err)
	}
	kept, err := s.d.Groups.OfUser(ctx, otherID)
	if err != nil {
		return false, fmt.Errorf("reading the groups an account is in: %w", err)
	}
	return slices.ContainsFunc(groups, func(group store.Group) bool {
		return slices.Contains(ruled, group.ID) && !slices.Contains(kept, group)
	}), nil
}

// stayShut suspends the survivor in every company that one of the two accounts left in a way that only an admin undoes,
// such as while suspended, and writes that into places too. Leaving washes nothing off, and a second account must not
// either: whoever left with the one would be in again by the other.
//
// From then on the place says it, and the admin who lifts the suspension lifts all of it, so what the company kept of
// the leaving goes. A place that waits opens nothing yet. It stays as it is, and so does what the company kept, as
// whoever opens the place goes by that.
func (s *Service) stayShut(ctx context.Context, survivorID string, places []identity.TenantMembership) error {
	project := identity.ProjectOf(ctx).ID
	tenantIDs, err := s.d.Merges.NeedingAdmin(ctx, project, survivorID)
	if err != nil {
		return fmt.Errorf("reading the tenants that only an admin lets somebody in again: %w", err)
	}
	for _, tenantID := range tenantIDs {
		place, err := s.d.Memberships.Get(ctx, project, tenantID, survivorID)
		if err != nil {
			return fmt.Errorf("reading the place of somebody whom only an admin lets in again: %w", err)
		}
		if place == nil || place.Status == identity.PlacePending || place.Status == identity.PlaceInactive {
			continue
		}
		if owns(*place) {
			if err := s.keepsOwner(ctx, joined{place: *place, stop: true}, s.now()); err != nil {
				return err
			}
		}
		if err := s.d.Places.Stop(ctx, tenantID, survivorID); err != nil {
			return fmt.Errorf("suspending somebody whom only an admin lets in again: %w", err)
		}
		if _, err := s.d.MemberRemovals.Clear(ctx, project, tenantID, survivorID); err != nil {
			return fmt.Errorf("forgetting that only an admin lets somebody in again: %w", err)
		}
		at := slices.IndexFunc(places, func(p identity.TenantMembership) bool { return p.TenantID == tenantID })
		if at >= 0 {
			places[at].Status, places[at].SuspendedBy = identity.PlaceSuspended, identity.SuspendedByPerson
		}
	}
	return nil
}

// join makes one place of the two one person has in a company, and returns it as it is then. The survivor's row stays,
// and with it the visits their sessions have there.
func (s *Service) join(ctx context.Context, mine, their identity.TenantMembership, nowMs int64) (identity.TenantMembership, error) {
	j := joinPlaces(mine, their, nowMs)
	was, err := s.d.Memberships.Delete(ctx, their.ProjectID, their.ID)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("deleting the place of an account that goes: %w", err)
	}
	if !was {
		return identity.TenantMembership{}, errPlaceMoved
	}
	written, err := s.d.Memberships.Update(ctx, j.place, mine.Status)
	if err != nil {
		return identity.TenantMembership{}, fmt.Errorf("writing a place made of two: %w", err)
	}
	if !written {
		return identity.TenantMembership{}, errPlaceMoved
	}
	if owns(mine) || owns(their) || losesOwner(mine, their, j.place) {
		if err := s.keepsOwner(ctx, j, nowMs); err != nil {
			return identity.TenantMembership{}, err
		}
	}
	if j.stop {
		if err := s.d.Places.Stop(ctx, j.place.TenantID, j.place.UserID); err != nil {
			return identity.TenantMembership{}, fmt.Errorf("suspending a place made of two: %w", err)
		}
		j.place.Status = identity.PlaceSuspended
		if j.place.SuspendedBy == identity.SuspendedByDirectory {
			// Stop is a person's word, and this place was the directory's to suspend and is its to open again.
			if written, err = s.d.Memberships.Update(ctx, j.place, identity.PlaceSuspended); err != nil {
				return identity.TenantMembership{}, fmt.Errorf("writing who suspended a place made of two: %w", err)
			}
			if !written {
				return identity.TenantMembership{}, errPlaceMoved
			}
		}
	}
	if !owns(j.place) {
		if err := s.d.Rules.Leaves(ctx, j.place.TenantID, j.place.UserID); err != nil {
			return identity.TenantMembership{}, fmt.Errorf("taking somebody off those who come in past a rule: %w", err)
		}
	}
	return j.place, nil
}

// owns says whether a place is an active owner's.
func owns(place identity.TenantMembership) bool {
	return place.Role == identity.RoleOwner && place.Status == identity.PlaceActive
}

// losesOwner says whether one of two places was an owner's, in use or not, and the one made of them is none.
func losesOwner(mine, their, now identity.TenantMembership) bool {
	return (mine.Role == identity.RoleOwner || their.Role == identity.RoleOwner) && now.Role != identity.RoleOwner
}

// keepsOwner refuses a merge that would leave a company without an owner who can use it, which no admin could do
// either. The place is written by now, and whoever is about to be suspended counts no more.
func (s *Service) keepsOwner(ctx context.Context, j joined, nowMs int64) error {
	owners, err := s.d.Memberships.Owners(ctx, j.place.ProjectID, j.place.TenantID, nowMs)
	if err != nil {
		return fmt.Errorf("reading the owners of a tenant: %w", err)
	}
	if j.stop {
		owners = slices.DeleteFunc(owners, func(id string) bool { return id == j.place.UserID })
	}
	if len(owners) == 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MergeLastOwner,
			"One of the two places is not in use, and joining them would leave the tenant without an owner.")
	}
	return nil
}

// joined is one place made of two. stop says that it must be suspended, which is done by whoever may end what it
// opened.
type joined struct {
	place identity.TenantMembership
	stop  bool
}

// joinPlaces makes one place of two that one person had in a company. It never gives more than one of the two allowed.
//
// A suspension wins, as somebody a company shut out by one address does not come back in by another. After that the
// place that is in use wins over one that is not, and comes with the address it is in use by.
func joinPlaces(mine, theirs identity.TenantMembership, nowMs int64) joined {
	j := joined{place: mine}
	// A place that waits or lapsed opened nothing, so there is nothing to end where it becomes suspended.
	opened := func(place identity.TenantMembership) bool {
		return place.Status == identity.PlaceActive || place.Status == identity.PlacePaused
	}
	switch {
	case mine.Status == identity.PlaceSuspended && opened(theirs):
		// What the other opened there ends as it does with any suspension: keys they added to the company's own
		// identities are the survivor's now. Only a place that is not suspended yet can be suspended.
		j.stop, j.place.Status = true, theirs.Status
	case mine.Status == identity.PlaceSuspended:
	case theirs.Status == identity.PlaceSuspended:
		if j.stop = opened(mine); !j.stop {
			j.place.Status = identity.PlaceSuspended
		}
	case standing(theirs, nowMs) > standing(mine, nowMs):
		j.place.Status, j.place.PausedReason = theirs.Status, theirs.PausedReason
		j.place.IdentifierID, j.place.AskedIdentifierID = theirs.IdentifierID, theirs.AskedIdentifierID
	}
	j.place.SuspendedBy = suspendedBy(mine, theirs)
	given := granted(mine, theirs, nowMs)
	j.place.Role, j.place.Duties, j.place.RoleGrantedBy = given.Role, given.Duties, given.RoleGrantedBy
	j.place.EndsAtMs, j.place.EndCountsFromMs, j.place.EndsToldAtMs = given.EndsAtMs, given.EndCountsFromMs, given.EndsToldAtMs
	if theirs.Source == sourceDirectory {
		j.place.Source = sourceDirectory // The directory goes on changing it.
	}
	j.place.UpdatedAtMs = nowMs
	return j
}

// suspendedBy is who suspended a place made of two, and empty where neither was suspended. A person's word counts before
// the directory's, which would otherwise let in again somebody whom an admin shut out.
func suspendedBy(mine, theirs identity.TenantMembership) (by string) {
	for _, place := range []identity.TenantMembership{mine, theirs} {
		switch {
		case place.Status != identity.PlaceSuspended:
		case place.SuspendedBy != identity.SuspendedByDirectory:
			return identity.SuspendedByPerson
		default:
			by = identity.SuspendedByDirectory
		}
	}
	return by
}

// How much a place is worth to who has it, the better after the worse.
const (
	standsNot   = iota // it waits for something or lapsed, and everywhere counts as none
	standsStill        // it is paused, or its end has come: only its company opens it again
	standsInUse        // it is active, or an admin suspended it, who sees what it is when they lift that
)

// standing is how much a place is worth now.
func standing(place identity.TenantMembership, nowMs int64) int {
	over := place.EndsAtMs != 0 && place.EndsAtMs <= nowMs
	switch {
	case place.Status == identity.PlaceSuspended, place.Status == identity.PlaceActive && !over:
		return standsInUse
	case place.Status == identity.PlaceActive, place.Status == identity.PlacePaused:
		return standsStill
	}
	return standsNot
}

// granted is the place whose role, duties and end the joined one has. They go together: a role somebody had for a week
// does not become theirs for good because they had a lower one with no end.
//
// A place that is not in use gives nothing to one that is. Its company let that role go by one address, and hears
// nothing of the two becoming one. Of two that are paused for different reasons the survivor's counts, as each is opened
// again for its own.
func granted(mine, theirs identity.TenantMembership, nowMs int64) identity.TenantMembership {
	switch a, b := standing(mine, nowMs), standing(theirs, nowMs); {
	case b > a:
		return theirs
	case b < a || mine.PausedReason != theirs.PausedReason:
		return mine
	}
	switch a, b := slices.Index(roles, mine.Role), slices.Index(roles, theirs.Role); {
	case b > a:
		return theirs
	case b < a:
		return mine
	case endsLater(theirs, mine):
		return theirs
	case endsLater(mine, theirs):
		return mine
	}
	mine.Duties = bothDuties(mine.Duties, theirs.Duties)
	return mine
}

// endsLater says whether one place ends after another. 0 is no end, and so the latest.
func endsLater(place, than identity.TenantMembership) bool {
	return than.EndsAtMs != 0 && (place.EndsAtMs == 0 || place.EndsAtMs > than.EndsAtMs)
}

// bothDuties is what somebody may do who has the duties of two places with one role. None means all of them, so it is
// none where either has all.
func bothDuties(mine, theirs []string) (duties []string) {
	if len(mine) == 0 || len(theirs) == 0 {
		return nil
	}
	for _, duty := range adminDuties {
		if slices.Contains(mine, duty) || slices.Contains(theirs, duty) {
			duties = append(duties, duty)
		}
	}
	return duties
}
