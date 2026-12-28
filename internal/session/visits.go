package session

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

const (
	// memberChanged is the line a company's audit list has for each person whose visits somebody ended.
	memberChanged = "member_changed"
	// visitsEnded is what such a line says was done, and the name it says how many under.
	visitsEnded = "visits_ended"
)

// Used says that a session was at work in a company, so its visit does not run idle while an app of that company is in
// use. It refuses where the session or the visit is over and nothing proved since opens the door. Where the network of
// the company matters is for its caller to say: the call may come from the app's own server. tenantID is empty for what
// belongs to no company, and then only the session is asked.
//
// A refusal has written nothing, so its caller may go on in the same transaction and shut what hung on the visit. The
// caller may hold the account, the rule, the place and the session, as they are taken in that order, and must hold no
// app session yet.
func (s *Service) Used(ctx context.Context, sid, tenantID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		for range timesDecided {
			done, err := s.usedOnce(ctx, sid, tenantID)
			if err != nil || done {
				return err
			}
		}
		return errVisitChanges
	})
}

// usedOnce moves a visit on, or enters where the door is open, and says whether the visit was still as it was read.
func (s *Service) usedOnce(ctx context.Context, sid, tenantID string) (bool, error) {
	v, err := s.live(ctx, sid, tenantID)
	if err != nil {
		return false, err
	}
	v.Visitor = door.Anywhere(v.Visitor)
	if tenantID != "" && !door.Inside(v.Visitor) {
		// An app may be the first thing somebody opens there. A refusal is not in the audit list, as an app asks again
		// every few minutes.
		set, err := s.settings(ctx)
		if err != nil {
			return false, err
		}
		a, err := admit(*v, set, false)
		if err != nil {
			return false, err
		}
		return s.write(ctx, a)
	}
	if err := s.hold(ctx, v.Account.ID, sid); err != nil {
		return false, err
	}
	if tenantID == "" {
		return true, nil
	}
	inside, err := s.d.Visits.Use(ctx, sid, tenantID, v.NowMs)
	if err != nil {
		return false, fmt.Errorf("writing when a visit was last used: %w", err)
	}
	return inside, nil
}

// EndVisits makes the people of a company meet its rule afresh before they enter again: one of them, or everybody the
// caller stands over where userID is empty. It returns how many sessions were inside. Nothing else of theirs ends, and
// a token that is out already lives its few minutes. That the caller stands over the one they name is the gate's to
// say.
//
// No session's row is held: a renewal at the same moment finds its visit changed, reads again, and is asked for a new
// proof.
func (s *Service) EndVisits(ctx context.Context, tenantID, userID string) (int, error) {
	userIDs := []string{userID}
	if userID == "" {
		var err error
		if userIDs, err = s.everybody(ctx, tenantID); err != nil {
			return 0, err
		}
	}
	var inside []store.VisitEnded
	err := s.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
		if inside, err = s.d.Visits.EndIn(ctx, tenantID, userIDs, s.now()); err != nil {
			return fmt.Errorf("ending the visits to a company: %w", err)
		}
		return s.tellVisitsEnded(ctx, tenantID, inside)
	})
	if err != nil {
		return 0, err
	}
	return len(inside), nil
}

// everybody are the people of a company that the caller stands over. Who was only invited, or asked to come in, was
// never inside.
func (s *Service) everybody(ctx context.Context, tenantID string) ([]string, error) {
	places, err := s.d.Places.List(ctx, identity.ProjectOf(ctx).ID, tenantID, "")
	if err != nil {
		return nil, fmt.Errorf("reading the people of a company: %w", err)
	}
	places = slices.DeleteFunc(places, func(place store.Member) bool { return place.Status == identity.PlacePending })
	callerID := identity.CallerOf(ctx).UserID
	at := slices.IndexFunc(places, func(place store.Member) bool { return place.UserID == callerID })
	if at < 0 { // They lost their place since the gate let them in.
		return nil, nil
	}
	return s.reached(&places[at], places), nil
}

// tellVisitsEnded closes the apps of a company for those whose visits to it ended, and writes a line for each of them.
// Nobody is sent a message, as they are asked again when they next come.
func (s *Service) tellVisitsEnded(ctx context.Context, tenantID string, inside []store.VisitEnded) error {
	if len(inside) == 0 {
		return nil
	}
	sessions := make(map[string]int, len(inside))
	for _, visit := range inside {
		sessions[visit.UserID]++
	}
	projectID := identity.ProjectOf(ctx).ID
	lines := make([]identity.AuditEvent, 0, len(sessions))
	for _, userID := range slices.Sorted(maps.Keys(sessions)) {
		which := identity.Which{ProjectID: projectID, TenantID: tenantID, UserID: userID}
		if _, err := s.d.Apps.End(ctx, which, appsVisits); err != nil {
			return fmt.Errorf("ending what somebody opened in a company: %w", err)
		}
		details, err := json.Marshal(map[string]any{"what": visitsEnded, visitsEnded: sessions[userID]})
		if err != nil {
			return fmt.Errorf("writing the details of an audit line: %w", err)
		}
		lines = append(lines, identity.AuditEvent{
			EventType: memberChanged, TenantID: tenantID, Target: userID, Success: true, Details: details,
		})
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing that visits ended: %w", err)
	}
	return nil
}

// reached are the people of a company that somebody's call for everybody means: those they stand over, in the order of
// their accounts' ids. The caller is one of them only where StandsOver says so, and without a place they reach nobody.
func (s *Service) reached(by *store.Member, places []store.Member) []string {
	if by == nil {
		return nil
	}
	var userIDs []string
	for _, place := range places {
		if s.d.StandsOver(by.Role, by.Duties, place.Role, place.Duties) {
			userIDs = append(userIDs, place.UserID)
		}
	}
	slices.Sort(userIDs)
	return slices.Compact(userIDs)
}

// EndPlace ends every visit that hangs on one place in a company, in the caller's transaction, and says how many
// sessions were inside. The app sessions there are the caller's to end, as it knows why the place went.
func (s *Service) EndPlace(ctx context.Context, membershipID string) (int, error) {
	if !store.Inside(ctx) {
		return 0, fmt.Errorf("ending the visits of a place: %w", errNotInside)
	}
	inside, err := s.d.Visits.EndPlace(ctx, membershipID, s.now())
	if err != nil {
		return 0, fmt.Errorf("ending the visits of a place: %w", err)
	}
	return len(inside), nil
}
