package member

import (
	"context"
	"fmt"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

const (
	// endsSoonMs is how long before a guest's place ends they are told.
	endsSoonMs = 7 * dayMs
	// toldFromMs is for how long a place is given at least for its guest to be told that it ends. Whoever is given one for
	// less has just heard of it.
	toldFromMs = 14 * dayMs
	// toldAtOnce is how many guests of one company one transaction tells, so none holds many places for long.
	toldAtOnce = 100

	endsSoon      = "member.ends_soon"
	placeEndsSoon = "place_ends_soon"
)

// endingAt gives a place another end. Whoever was told that the one before was near is told again of this one, and
// everything that moves an end goes through here for that. The same end again changes nothing of it.
func endingAt(place identity.TenantMembership, endsAtMs, countsFromMs int64) identity.TenantMembership {
	if place.EndsAtMs != endsAtMs {
		place.EndsToldAtMs = 0
	}
	place.EndsAtMs, place.EndCountsFromMs = endsAtMs, countsFromMs
	return place
}

// SweepEndingSoon tells the guests of the project of the context whose place ends within a week, each once, and says
// how many. An end that moves is told again. A place that was given for less than two weeks ends without it.
//
// Nobody is told who could not come in anyway: they are once their place, their account or their company is open again,
// if that is before the end. A company that fails is passed over, as SweepEnded does.
func (s *Service) SweepEndingSoon(ctx context.Context) (int, error) {
	companies, err := s.d.Memberships.EndingTenantIDs(ctx, identity.ProjectOf(ctx).ID, near(s.now()), sweptAtOnce)
	if err != nil {
		return 0, fmt.Errorf("finding places that end soon: %w", err)
	}
	told, err := s.companyByCompany(ctx, companies, "place_ends_not_told", s.tellEnding)
	if err != nil {
		return told, fmt.Errorf("telling that places end soon: %w", err)
	}
	return told, nil
}

// near is which ends are told of at a moment.
func near(nowMs int64) store.EndsSoon {
	return store.EndsSoon{AfterMs: nowMs, UntilMs: nowMs + endsSoonMs, LastsMs: toldFromMs}
}

// tellEnding tells guests of one company that their place ends. Of two servers at once the second waits for the
// company, and finds nobody who is still to be told.
func (s *Service) tellEnding(ctx context.Context, tenantID string) (int, error) {
	told := 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		now := s.now()
		places, err := s.d.Memberships.LockEnding(ctx, identity.ProjectOf(ctx).ID, tenantID, near(now), toldAtOnce)
		if err != nil {
			return fmt.Errorf("locking the places that end soon: %w", err)
		}
		for _, place := range places {
			if err := s.tellEnd(ctx, place, now); err != nil {
				return err
			}
		}
		told = len(places)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return told, nil
}

// tellEnd writes that the holder of a place was told of its end, with the event and the message that tell it. All
// three are there, or none is. The place reads as unchanged to its company, as nothing of it is different.
func (s *Service) tellEnd(ctx context.Context, place store.EndingPlace, nowMs int64) error {
	place.EndsToldAtMs = nowMs
	if err := s.rewrite(ctx, place.TenantMembership, place.Status); err != nil {
		return err
	}
	event := identity.Event{
		ID: identity.NewID(), Type: endsSoon, ProjectID: place.ProjectID, TenantID: place.TenantID, UserID: place.UserID,
		Role: place.Role, Address: place.Address, Count: daysUntil(place.EndsAtMs, nowMs),
	}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing that a place ends soon: %w", err)
	}
	err := s.d.Teller.Tell(ctx, placeEndsSoon, identity.Told{
		ProjectID: event.ProjectID, EventID: event.ID, UserID: event.UserID, TenantID: event.TenantID,
		Fields: map[string]string{
			"count": strconv.Itoa(event.Count), "until": strconv.FormatInt(place.EndsAtMs, 10),
		},
	})
	if err != nil {
		return fmt.Errorf("telling somebody that their place ends soon: %w", err)
	}
	return nil
}

// daysUntil is in how many days a moment to come is. A day that has begun counts.
func daysUntil(atMs, nowMs int64) int { return int((atMs - nowMs + dayMs - 1) / dayMs) }
