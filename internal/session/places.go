package session

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Places says what a session opens: every company of the caller's with what each still asks for, and the same for
// their own space. They come by name and then by id.
func (s *Service) Places(ctx context.Context, sid string) (places []identity.Place, own identity.Missing, err error) {
	in, err := s.opens(ctx, sid)
	if err != nil {
		return nil, nil, err
	}
	return in.Places, in.Own, nil
}

// Mine is the caller's companies and what their own space still asks for, ready to show. An account whose every way is
// one company's has no such steps, as that space is the company's to open.
func (s *Service) Mine(ctx context.Context) ([]identity.Place, []identity.Step, error) {
	in, err := s.opens(ctx, identity.CallerOf(ctx).SID)
	if err != nil {
		return nil, nil, err
	}
	return in.Places, in.OwnSteps, nil
}

// opens says what a session opens, in the words its sign-in was answered in, so the first screen and every later one
// tell the same. All its doors are read in one statement, and how its companies and those its steps name are shown in
// one or two more, so a list of many companies costs no more than a list of one.
func (s *Service) opens(ctx context.Context, sid string) (identity.SignedIn, error) {
	all, err := s.d.Visitors.Everywhere(ctx, sid)
	if err != nil {
		return identity.SignedIn{}, fmt.Errorf("reading the places of a session: %w", err)
	}
	if len(all) == 0 {
		return identity.SignedIn{}, s.over(ctx, nil)
	}
	if session := all[0].Session; session.RevokedAtMs != 0 {
		return identity.SignedIn{}, s.over(ctx, &session)
	}
	if all, err = s.completed(ctx, all, s.now()); err != nil {
		return identity.SignedIn{}, err
	}
	if err := s.placed(ctx, all[0]); err != nil {
		return identity.SignedIn{}, err
	}
	set, err := s.settings(ctx)
	if err != nil {
		return identity.SignedIn{}, err
	}
	return s.shown(ctx, set, all)
}

// mayKnowPlace says whether a session may be told that the person has a place in a company. own says that the person's
// own space is open, and then it may be told of each.
//
// Else it is told of those that hang on an address it has proved, of the company whose domain such an address is on, and
// of the company that attached the login or whose password or passkey it came in with, as such a proof is made with no
// address of the person's. So whoever runs the mail of one company does not learn where else somebody works, nor in how
// many places.
func mayKnowPlace(v store.Visiting, own bool) bool {
	if own {
		return true
	}
	return slices.ContainsFunc(v.Proofs, func(p identity.SessionProof) bool {
		named := nameProved(p)
		if slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool { return i.ID == named }) {
			here := v.Membership.TenantID
			return named == v.Membership.IdentifierID || here != "" && v.ControlledBy[named] == here
		}
		return companyShown(v, p) == v.Membership.TenantID
	})
}

// placeOf is one company of the caller's, as their list tells of it, without how the company is shown. It can be entered
// now exactly where it is neither suspended nor paused and nothing is missing, which is where admit lets the session in.
//
// A place whose end has come, or whose address is gone, reads as paused from that moment, also before the sweep has
// paused its row. Where nothing the person proves would open an active place, such as from a network the company does
// not take, what is missing is a step that nothing meets.
func placeOf(v store.Visiting) identity.Place {
	row := v.Membership
	place := identity.Place{
		TenantID:        v.Tenant.ID,
		Role:            row.Role,
		Through:         throughOf(v),
		Door:            door.Closed(v.Visitor),
		EndsAtMs:        row.EndsAtMs,
		LastEnteredAtMs: v.Tenant.LastInAtMs,
	}
	switch row.Status {
	case identity.PlaceSuspended:
		place.Suspended = true
		return place
	case identity.PlacePaused:
		place.Paused, place.PausedReason = true, row.PausedReason
		return place
	}
	switch place.Door {
	case "":
		place.Missing = door.New().Company(v.Visitor)
		if len(place.Missing) > 0 {
			place.Door = door.MoreProofNeeded
		}
	case door.Ended:
		place.Paused, place.PausedReason = true, identity.PausedEnded
	case door.AddressGone:
		place.Paused, place.PausedReason = true, whyGone(v)
	default:
		place.Missing = door.Never()
	}
	if door.IsNever(place.Missing) {
		place.Shut = door.NoWay
		if place.Door == door.OtherNetwork {
			place.Shut = door.OtherNetwork
		}
	}
	return place
}

// throughOf is the address, the number or the name a place hangs on, as the company's own list has it. It is empty where the
// project lists nobody's address, where only a digest of it is kept, where it was taken back, and for a place that
// hangs on none.
func throughOf(v store.Visiting) string {
	if !v.Project.AddressesListed {
		return ""
	}
	for _, i := range v.Identifiers {
		if i.ID == v.Membership.IdentifierID {
			return nameOf(i).value
		}
	}
	return ""
}

// whyGone says why the address an active place hangs on lets nobody in, in the word the row gets when it is paused for
// it.
func whyGone(v store.Visiting) string {
	for _, i := range v.Identifiers {
		if i.ID != v.Membership.IdentifierID {
			continue
		}
		switch i.State {
		case identity.IdentifierSuspended:
			return identity.PausedSwitchedOff
		case identity.IdentifierTakenBack:
			return identity.PausedTakenBack
		default:
			return identity.PausedNotTaken
		}
	}
	return identity.PausedTakenBack
}
